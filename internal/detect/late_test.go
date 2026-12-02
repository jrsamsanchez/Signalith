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

// With a settle delay a slot runs only once it has passed, so events
// sent in the window's last seconds are stored first (DET3-04).
func TestSlotsWaitForTheSettle(t *testing.T) {
	lib := OnlyRules(t, &Detection{ID: "rule-s", Title: "S", Query: "user=s", Enabled: true, Schedule: "5m", Lookback: "5m"})
	run := &recRunner{}
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, run, clock)
	s.Settle = DefaultSettle
	S := 5 * time.Minute
	s.RunDue(context.Background())
	next := NextSlot("rule-s", S, SlotAt("rule-s", S, t0.Add(-DefaultSettle)))
	clock.t = next.Add(DefaultSettle - time.Second)
	s.RunDue(context.Background())
	if w := run.windows("user=s"); len(w) != 0 {
		t.Fatalf("ran before the settle: %+v", w)
	}
	clock.t = next.Add(DefaultSettle)
	s.RunDue(context.Background())
	w := run.windows("user=s")
	if len(w) != 2 || !w[1].to.Equal(next) {
		t.Fatalf("after the settle: %+v", w)
	}
	// The first search counts what arrived late during the slot, the
	// second the window, less what arrived after the slot.
	if !strings.Contains(w[0].key, "signalith_received>=") || !w[0].to.Equal(next.Add(-S)) || !w[0].from.Equal(next.Add(-LateHorizon)) {
		t.Errorf("late count: %+v", w[0])
	}
	if !strings.Contains(w[1].key, "NOT signalith_received>="+next.Format(time.RFC3339)) {
		t.Errorf("window: %+v", w[1])
	}
	if st := mustState(t, s, "rule-s"); st.LagMS != 0 {
		t.Errorf("lag counted from the slot's end, not when it was due: %d ms", st.LagMS)
	}
}

// Late events found widen the run back to the oldest of them.
func TestRunTakesLateEvents(t *testing.T) {
	lib := OnlyRules(t, &Detection{ID: "rule-l", Title: "L", Query: "user=l", Enabled: true, Schedule: "5m", Lookback: "5m"})
	S := 5 * time.Minute
	slot := NextSlot("rule-l", S, SlotAt("rule-l", S, t0.Add(-DefaultSettle)))
	oldest := slot.Add(-47*time.Minute - 13*time.Second)
	run := &recRunner{rows: map[string][]search.Row{"min(_time)": {{"count": int64(3), "oldest": oldest.Format(time.RFC3339Nano)}}}}
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, run, clock)
	s.Settle = DefaultSettle
	s.RunDue(context.Background())
	clock.t = slot.Add(DefaultSettle)
	s.RunDue(context.Background())
	w := run.windows("user=l")
	if len(w) != 2 || !w[1].from.Equal(oldest.Truncate(time.Minute)) || !w[1].to.Equal(slot) {
		t.Fatalf("searched %+v", w)
	}
	if st := mustState(t, s, "rule-l"); st.LastLateEvents != 3 || st.LateEvents != 3 {
		t.Errorf("state %+v", st)
	}
}

func TestLateReady(t *testing.T) {
	for q, want := range map[string]bool{
		"user=a": true,
		"datamodel=Authentication | stats count by src":   true,
		"user=a | join user [search index=signalith-x-*]": false,
		"| tstats count from datamodel=Authentication":    true, // a search and stats
		"user=a | append [search user=b]":                 false,
		"user=a [search user=b | fields user]":            false,
		"| inputlookup owners":                            false,
	} {
		pq, err := query.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := lateReady(pq); got != want {
			t.Errorf("lateReady(%s) = %v", q, got)
		}
	}
}

func TestTimeOf(t *testing.T) {
	at := time.Date(2026, 3, 1, 2, 3, 4, 0, time.UTC)
	for _, v := range []any{at.Format(time.RFC3339), float64(at.Unix()), at.Unix(), "1772330584"} {
		if got, ok := timeOf(v); !ok || !got.Equal(at) {
			t.Errorf("timeOf(%v) = %v %v", v, got, ok)
		}
	}
	if _, ok := timeOf(nil); ok {
		t.Error("nil is no time")
	}
}
