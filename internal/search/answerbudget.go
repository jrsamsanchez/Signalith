// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// What OpenSearch answers a search is read whole and then built into
// values several times its size, and one search can read many answers:
// a subsearch, append, join or map each read their own. So the bytes a
// search reads are held to two budgets (DATA-05):
//
//   - one per request (MaxRequestAnswers): every answer a search reads,
//     its subsearches' included, draws from it, and so do the panels of
//     one dashboard run or the cells of one notebook run (WithRequestBudget);
//   - one for the whole server (MaxAnswersInFlight): the bytes all
//     running searches, background ones included, have read and still
//     hold. A search that would go past it waits its turn, as for a slot.
//
// MaxStoreAnswer still caps any one answer.

// MaxRequestAnswers caps the bytes of all the answers one request reads.
const MaxRequestAnswers = 128 << 20

// MaxAnswersInFlight caps the bytes of answers all running searches hold.
const MaxAnswersInFlight = 512 << 20

// requestBudget is what is left of one request's MaxRequestAnswers, and
// what it holds of the server's.
type requestBudget struct {
	left atomic.Int64
	held atomic.Int64
	// pool is the server's budget it draws from; user and background
	// say whose share of it.
	pool       *answerPool
	user       string
	background bool
}

type requestBudgetKey struct{}

// WithRequestBudget returns ctx with a budget of answer bytes that every
// search run with it shares, and the function that gives back what they
// held of the server's budget once their results are no longer needed. A
// ctx that has one already keeps it.
func WithRequestBudget(ctx context.Context) (context.Context, func()) {
	if _, ok := ctx.Value(requestBudgetKey{}).(*requestBudget); ok {
		return ctx, func() {}
	}
	bg, _ := ctx.Value(backgroundKey{}).(bool)
	user, _ := ctx.Value(userKey{}).(string)
	b := &requestBudget{pool: answersInFlight, user: user, background: bg}
	// Never more than its share of the server's: a request alone can
	// always read all it may, and never waits on itself.
	b.left.Store(min(maxRequestAnswers, b.pool.share(bg)))
	return context.WithValue(ctx, requestBudgetKey{}, b), func() { b.pool.release(b.held.Swap(0), user, bg) }
}

func requestBudgetFrom(ctx context.Context) *requestBudget {
	b, _ := ctx.Value(requestBudgetKey{}).(*requestBudget)
	return b
}

// maxRequestAnswers and answersInFlight are the budgets, smaller in tests.
var (
	maxRequestAnswers int64 = MaxRequestAnswers
	answersInFlight         = &answerPool{size: poolSize(memoryLimit())}
)

// errRequestFull is a request that has read all its budget allows.
var errRequestFull = errors.New("the request has read all the answers it may")

// poolSize is MaxAnswersInFlight, or an eighth of the memory the server
// may use when that is smaller, so a small server is not asked to hold
// more than it has (DATA-05). It never goes below MinAnswersInFlight.
func poolSize(limit int64) int64 {
	size := int64(MaxAnswersInFlight)
	if limit > 0 {
		size = min(size, max(limit/8, MinAnswersInFlight))
	}
	return size
}

// MinAnswersInFlight is the smallest server budget of answers.
const MinAnswersInFlight = 64 << 20

// answerPool is the server's budget of answer bytes held. A quarter is
// kept for background searches (detections), so users' searches cannot
// hold them up, and one user may hold at most half of the rest, so one
// user (or one stolen sign-in) cannot hold up everyone else.
//
// A search that finds no room waits in line. Background searches are
// served first, then searches that already hold bytes, then the rest,
// each in the order they asked. Searches that hold bytes and wait on each
// other would wait for good, so when every one of them reading in a share
// waits, the last to wait gives up its answer (errStuck): an event search
// then reads fewer events, which frees what that answer held.
type answerPool struct {
	mu      sync.Mutex
	size    int64
	used    int64
	waiting []*poolWaiter
	users   map[string]int64
	scopes  map[string]*poolScope
}

// poolScope counts the readers of one share (background, users, one
// user) that hold bytes, and how many of them wait.
type poolScope struct {
	reading, waiting int
}

type poolWaiter struct {
	n          int64
	user       string
	background bool
	holds      bool // it holds bytes of an answer it is reading
	granted    bool
	ready      chan struct{}
}

// errStuck is an answer given up because it waited for room too long,
// most often on other searches that wait too.
var errStuck = &stuckError{}

type stuckError struct{}

func (*stuckError) Error() string        { return ErrBusy.Error() }
func (*stuckError) Is(target error) bool { return target == ErrBusy }

func (p *answerPool) usersLimit() int64 { return p.size - p.size/4 }

// perUser is how much of the pool one user's searches may hold.
func (p *answerPool) perUser() int64 { return p.usersLimit() / 2 }

// share is the most one request may hold.
func (p *answerPool) share(background bool) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if background {
		return p.size / 4
	}
	return p.perUser()
}

func (p *answerPool) limit(background bool) int64 {
	if background {
		return p.size
	}
	return p.usersLimit()
}

// fits reports whether n more bytes fit; with nothing held, anything
// does, so an answer larger than the pool can still be read alone.
func (p *answerPool) fits(n int64, user string, background bool) bool {
	if p.used+n > p.limit(background) && p.used > 0 {
		return false
	}
	if background || user == "" {
		return true
	}
	held := p.users[user]
	return held+n <= p.perUser() || held == 0
}

func scopesOf(user string, background bool) []string {
	switch {
	case background:
		return []string{"background"}
	case user == "":
		return []string{"users"}
	}
	return []string{"users", "user:" + user}
}

func (p *answerPool) scope(name string) *poolScope {
	if p.scopes == nil {
		p.scopes = map[string]*poolScope{}
	}
	sc := p.scopes[name]
	if sc == nil {
		sc = &poolScope{}
		p.scopes[name] = sc
	}
	return sc
}

// startReading and doneReading count a reader that holds bytes of the
// answer it is reading.
func (p *answerPool) startReading(user string, background bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, name := range scopesOf(user, background) {
		p.scope(name).reading++
	}
}

func (p *answerPool) doneReading(user string, background bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, name := range scopesOf(user, background) {
		sc := p.scope(name)
		sc.reading--
		if sc.reading <= 0 && sc.waiting <= 0 {
			delete(p.scopes, name)
		}
	}
}

// allWait reports whether every reader holding bytes in one of the
// scopes waits, with one more waiting.
func (p *answerPool) allWait(scopes []string, more int) bool {
	for _, name := range scopes {
		if sc := p.scopes[name]; sc != nil && sc.reading > 0 && sc.waiting+more >= sc.reading {
			return true
		}
	}
	return false
}

func (p *answerPool) setWaiting(w *poolWaiter, d int) {
	if !w.holds {
		return
	}
	for _, name := range scopesOf(w.user, w.background) {
		p.scope(name).waiting += d
	}
}

// ahead reports whether a waiter would be served before a search asking
// now: one waiting for the pool, not only for its user's share.
func (p *answerPool) ahead(background, holds bool) bool {
	for _, w := range p.waiting {
		if w.background == background && (w.holds || !holds) && !p.fits(w.n, "", w.background) {
			return true
		}
	}
	return false
}

func (p *answerPool) take(n int64, user string, background bool) {
	p.used += n
	if !background && user != "" {
		if p.users == nil {
			p.users = map[string]int64{}
		}
		p.users[user] += n
	}
}

// grant serves the waiting searches in turn. One that does not fit the
// pool holds up those after it; one held back only by its user's share
// does not. p.mu is held.
func (p *answerPool) grant() {
	serve := func(w *poolWaiter) bool {
		if !p.fits(w.n, w.user, w.background) {
			// Past the pool (not only its user's share): those after
			// it wait too.
			return p.fits(w.n, "", w.background)
		}
		p.take(w.n, w.user, w.background)
		p.setWaiting(w, -1)
		w.granted = true
		close(w.ready)
		return true
	}
	for _, class := range []func(*poolWaiter) bool{
		func(w *poolWaiter) bool { return w.background },
		func(w *poolWaiter) bool { return !w.background && w.holds },
		func(w *poolWaiter) bool { return !w.background && !w.holds },
	} {
		for _, w := range p.waiting {
			if !w.granted && class(w) && !serve(w) {
				break
			}
		}
	}
	p.waiting = slices.DeleteFunc(p.waiting, func(w *poolWaiter) bool { return w.granted })
}

// stuckWait is how long a search waits for room when every search reading
// in its share waits too.
const stuckWait = time.Second

// reserve takes n bytes of the pool, waiting in line until wait has passed
// or ctx ends; it fails with ErrBusy. holds says the caller already holds
// bytes of the answer it is reading: it then fails with errStuck, after
// stuckWait if all those reading in its share wait too.
func (p *answerPool) reserve(ctx context.Context, n int64, wait time.Duration, user string, background, holds bool) error {
	p.mu.Lock()
	if !p.ahead(background, holds) && p.fits(n, user, background) {
		p.take(n, user, background)
		p.mu.Unlock()
		return nil
	}
	timeout := ErrBusy
	if holds {
		timeout = errStuck
		if p.allWait(scopesOf(user, background), 1) {
			wait = min(wait, stuckWait)
		}
	}
	if wait <= 0 {
		p.mu.Unlock()
		return timeout
	}
	w := &poolWaiter{n: n, user: user, background: background, holds: holds, ready: make(chan struct{})}
	p.waiting = append(p.waiting, w)
	p.setWaiting(w, 1)
	p.mu.Unlock()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var err error
	select {
	case <-w.ready:
		return nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = timeout
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if w.granted {
		// Served as it gave up: it keeps the room.
		return nil
	}
	p.setWaiting(w, -1)
	p.waiting = slices.DeleteFunc(p.waiting, func(x *poolWaiter) bool { return x == w })
	// Those behind it may fit now.
	p.grant()
	return err
}

// inUse is how many bytes of the pool are taken.
func (p *answerPool) inUse() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used
}

func (p *answerPool) release(n int64, user string, background bool) {
	if n <= 0 {
		return
	}
	p.mu.Lock()
	p.used = max(0, p.used-n)
	if !background && user != "" {
		if left := p.users[user] - n; left > 0 {
			p.users[user] = left
		} else {
			delete(p.users, user)
		}
	}
	p.grant()
	p.mu.Unlock()
}

// fetchGate gives one answer room as it is read (store.ReadGate), from the
// request's budget and from the server's pool, so both hold what searches
// have read, not what they might read, and searches running at once in
// one request (a dashboard's panels) cannot together read past it.
type fetchGate struct {
	ctx    context.Context
	wait   time.Duration
	budget *requestBudget
	taken  int64
}

func (g *fetchGate) Take(n int64) (int64, error) {
	b := g.budget
	got := b.take(n)
	if got <= 0 {
		return 0, errRequestFull
	}
	if err := b.pool.reserve(g.ctx, got, g.wait, b.user, b.background, g.taken > 0); err != nil {
		b.left.Add(got)
		return 0, err
	}
	if g.taken == 0 {
		b.pool.startReading(b.user, b.background)
	}
	g.taken += got
	return got, nil
}

// done gives back what the answer took and did not keep (it kept kept
// bytes), to the request and to the pool.
func (g *fetchGate) done(kept int64) {
	b := g.budget
	kept = min(kept, g.taken)
	if g.taken > 0 {
		b.pool.doneReading(b.user, b.background)
	}
	b.pool.release(g.taken-kept, b.user, b.background)
	b.left.Add(g.taken - kept)
	b.held.Add(kept)
}

// take takes up to n bytes of what is left of the request's budget.
func (b *requestBudget) take(n int64) int64 {
	for {
		left := b.left.Load()
		got := min(n, left)
		if got <= 0 {
			return 0
		}
		if b.left.CompareAndSwap(left, left-got) {
			return got
		}
	}
}
