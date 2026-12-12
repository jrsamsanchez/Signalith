// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/search"
)

type fewerRunner struct{}

func (fewerRunner) Execute(ctx context.Context, q *query.Query) (*search.Result, error) {
	return &search.Result{Kind: "events", Matched: 160, ReadFewer: 6, Truncated: true,
		Rows: []search.Row{{"host": "kiosk-07"}}}, nil
}

// DATA-05: a rule with no commands whose events were too large to read
// together still runs, and its run says it read only some of them.
func TestReadFewerIsNotedOnTheRun(t *testing.T) {
	lib := OnlyRules(t, &Detection{ID: "big-events", Title: "Big", Query: "user=root", Enabled: true, Schedule: "5m", Lookback: "10m"})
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
