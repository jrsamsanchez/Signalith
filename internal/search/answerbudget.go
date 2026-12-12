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
	b := &requestBudget{}
	b.left.Store(maxRequestAnswers)
	return context.WithValue(ctx, requestBudgetKey{}, b), func() { answersInFlight.release(b.held.Swap(0)) }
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

// answerPool is the server's budget of answer bytes held. A search that
// finds it full waits in line: the first to ask is the first served, and
// a quarter is kept for background searches (detections), which have a
// line of their own, so users' searches cannot hold them up.
type answerPool struct {
	mu      sync.Mutex
	size    int64
	used    int64
	waiting []*poolWaiter
}

type poolWaiter struct {
	n          int64
	background bool
	granted    bool
	ready      chan struct{}
}

func (p *answerPool) limit(background bool) int64 {
	if background {
		return p.size
	}
	return p.size - p.size/4
}

// fits reports whether n more bytes fit; with nothing held, anything
// does, so an answer larger than the pool can still be read alone.
func (p *answerPool) fits(n int64, background bool) bool {
	return p.used+n <= p.limit(background) || p.used == 0
}

// queued reports whether a search of this kind is already waiting.
func (p *answerPool) queued(background bool) bool {
	for _, w := range p.waiting {
		if w.background == background {
			return true
		}
	}
	return false
}

// grant serves the waiting searches in the order they came, background
// ones first; one that does not fit holds up those of its kind behind it.
// p.mu is held.
func (p *answerPool) grant() {
	for _, bg := range []bool{true, false} {
		for _, w := range p.waiting {
			if w.background != bg {
				continue
			}
			if !p.fits(w.n, bg) {
				break
			}
			p.used += w.n
			w.granted = true
			close(w.ready)
		}
	}
	p.waiting = slices.DeleteFunc(p.waiting, func(w *poolWaiter) bool { return w.granted })
}

// reserve takes n bytes of the pool, waiting in line until wait has passed
// or ctx ends; it fails with ErrBusy.
func (p *answerPool) reserve(ctx context.Context, n int64, wait time.Duration, background bool) error {
	p.mu.Lock()
	if !p.queued(background) && p.fits(n, background) {
		p.used += n
		p.mu.Unlock()
		return nil
	}
	if wait <= 0 {
		p.mu.Unlock()
		return ErrBusy
	}
	w := &poolWaiter{n: n, background: background, ready: make(chan struct{})}
	p.waiting = append(p.waiting, w)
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
		err = ErrBusy
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if w.granted {
		// Served as it gave up: it keeps the room.
		return nil
	}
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

func (p *answerPool) release(n int64) {
	if n <= 0 {
		return
	}
	p.mu.Lock()
	p.used = max(0, p.used-n)
	p.grant()
	p.mu.Unlock()
}

// fetchGate gives one answer room as it is read (store.ReadGate), from the
// request's budget and from the server's pool, so both hold what searches
// have read, not what they might read, and searches running at once in
// one request (a dashboard's panels) cannot together read past it.
type fetchGate struct {
	ctx        context.Context
	wait       time.Duration
	background bool
	budget     *requestBudget
	taken      int64
}

func (g *fetchGate) Take(n int64) (int64, error) {
	got := g.budget.take(n)
	if got <= 0 {
		return 0, errRequestFull
	}
	if err := answersInFlight.reserve(g.ctx, got, g.wait, g.background); err != nil {
		g.budget.left.Add(got)
		return 0, err
	}
	g.taken += got
	return got, nil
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
