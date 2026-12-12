// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/search"
)

type fewerRunner struct{}

func (fewerRunner) Execute(ctx context.Context, q *query.Query) (*search.Result, error) {
	return &search.Result{Kind: "events", Matched: 160, ReadFewer: 6, Truncated: true,
		Rows: []search.Row{{"host": "kiosk-07", "count": 1}}}, nil
}

// DATA-05: a rule with commands whose events were too large to read
// together still runs, and its run says it read only some of them.
func TestReadFewerIsNotedOnTheRun(t *testing.T) {
	lib := OnlyRules(t, &Detection{ID: "big-events", Title: "Big", Query: "user=root | head 160", Enabled: true, Schedule: "5m", Lookback: "10m"})
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, fewerRunner{}, clock)
	s.RunDue(context.Background())
	clock.Add(5 * time.Minute)
	s.RunDue(context.Background())
	st := mustState(t, s, "big-events")
	if !strings.Contains(st.Partial, "newest 6 of 160") || st.LastError != "" {
		t.Errorf("partial %q, error %q", st.Partial, st.LastError)
	}
}

// pagesOfFew gives matched events a few at a time, from q.From on, as a
// search does whose events are too large to read together.
type pagesOfFew struct {
	matched int
	asked   []int
}

func (p *pagesOfFew) Execute(ctx context.Context, q *query.Query) (*search.Result, error) {
	p.asked = append(p.asked, q.From)
	res := &search.Result{Kind: "events", Matched: int64(p.matched), Truncated: true}
	for i := q.From; i < min(q.From+3, p.matched); i++ {
		res.Rows = append(res.Rows, search.Row{"host": fmt.Sprintf("h%d", i), "_time": t0.Add(-time.Duration(i) * time.Second).Format(time.RFC3339)})
	}
	res.ReadFewer = len(res.Rows)
	return res, nil
}

// A rule with no commands pages on past a search that read fewer events
// (DATA-02 paging with DATA-05's read-fewer), and is whole once the pages
// have read them all.
func TestReadFewerPagesOn(t *testing.T) {
	r := &pagesOfFew{matched: 12}
	lib := OnlyRules(t, &Detection{ID: "big-events", Title: "Big", Query: "user=root", Enabled: true, Schedule: "5m", Lookback: "10m"})
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, r, clock)
	s.RunDue(context.Background())
	clock.Add(5 * time.Minute)
	s.RunDue(context.Background())
	st := mustState(t, s, "big-events")
	if st.Partial != "" || st.LastError != "" {
		t.Errorf("partial %q, error %q, pages from %v", st.Partial, st.LastError, r.asked)
	}
	if fmt.Sprint(r.asked[len(r.asked)-4:]) != "[0 3 6 9]" {
		t.Errorf("pages from %v", r.asked)
	}
}
