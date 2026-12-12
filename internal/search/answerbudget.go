// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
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
	answersInFlight         = &answerPool{size: MaxAnswersInFlight}
)

// answerPool is the server's budget of answer bytes held.
type answerPool struct {
	mu   sync.Mutex
	size int64
	used int64
}

// poolWait is how often a search waiting for the pool looks again.
const poolWait = 25 * time.Millisecond

// reserve takes n bytes of the pool, waiting until wait has passed or ctx
// ends; it fails with ErrBusy.
func (p *answerPool) reserve(ctx context.Context, n int64, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		p.mu.Lock()
		if p.used+n <= p.size || p.used == 0 {
			p.used += n
			p.mu.Unlock()
			return nil
		}
		p.mu.Unlock()
		if time.Now().After(deadline) {
			return ErrBusy
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poolWait):
		}
	}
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
	p.mu.Unlock()
}
