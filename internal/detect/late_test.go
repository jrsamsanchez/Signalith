// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/ingest"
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
	if !strings.Contains(w[0].key, "signalith_stored>=") || !w[0].to.Equal(next.Add(-S)) || !w[0].from.Equal(next.Add(-LateHorizon)) {
		t.Errorf("late count: %+v", w[0])
	}
	if !strings.Contains(w[1].key, "NOT signalith_stored>="+ingest.FormatStored(next)) {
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

// spanRunner answers a counting rule's late-event probe with spans and
// each span's search with a row, and records the searches.
type spanRunner struct {
	mu    sync.Mutex
	spans []time.Time
	calls []call
}

func (r *spanRunner) Execute(ctx context.Context, q *query.Query) (*search.Result, error) {
	key := q.String()
	from, _ := time.Parse(time.RFC3339, q.Earliest)
	to, _ := time.Parse(time.RFC3339, q.Latest)
	r.mu.Lock()
	r.calls = append(r.calls, call{key, from, to})
	r.mu.Unlock()
	switch {
	case strings.Contains(key, "| bin "):
		var rows []search.Row
		for _, s := range r.spans {
			rows = append(rows, search.Row{"_time": s.Unix(), "count": int64(3)})
		}
		return &search.Result{Kind: "table", Rows: rows}, nil
	case strings.Contains(key, "signalith_stored<"):
		return &search.Result{Kind: "table", Rows: []search.Row{{"host": "laptop", "count": int64(3)}}}, nil
	}
	return &search.Result{Kind: "table"}, nil
}

// A rule that counts counts its late events by their own time, a window's
// length at a time, not added up with its window's or each other
// (review of DET3-01), and keys each span's findings by its end, so a run
// of the slot again raises no more.
func TestCountingRuleCountsLateEventsBySpan(t *testing.T) {
	lib := OnlyRules(t, &Detection{ID: "rule-c", Title: "C $host$", Query: "user=c | stats count by host | where count>=3",
		Enabled: true, Schedule: "5m", Lookback: "5m"})
	S := 5 * time.Minute
	slot := NextSlot("rule-c", S, SlotAt("rule-c", S, t0.Add(-DefaultSettle)))
	a := slot.Add(-3 * time.Hour).Truncate(S)
	b := slot.Add(-time.Hour).Truncate(S)
	run := &spanRunner{spans: []time.Time{b, a}}
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, run, clock)
	s.Settle = DefaultSettle
	s.RunDue(context.Background())
	clock.t = slot.Add(DefaultSettle)
	s.RunDue(context.Background())

	var window, spans []call
	for _, c := range run.calls {
		switch {
		case strings.Contains(c.key, "| bin "):
		case strings.Contains(c.key, "signalith_stored<"):
			spans = append(spans, c)
		case strings.Contains(c.key, "user=c") && c.to.Equal(slot):
			window = append(window, c)
		}
	}
	if len(window) != 1 || !window[0].from.Equal(slot.Add(-S)) {
		t.Errorf("the window's search was widened: %+v", window)
	}
	if len(spans) != 2 || !spans[0].from.Equal(a) || !spans[0].to.Equal(a.Add(S)) || !spans[1].from.Equal(b) || !spans[1].to.Equal(b.Add(S)) {
		t.Fatalf("late spans searched %+v", spans)
	}
	list, _, err := s.Findings.Search(context.Background(), findings.Filter{DetectionID: "rule-c", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("%d findings, want one per span", len(list))
	}
	ids := map[string]bool{SlotFindingID("rule-c", list[0].GroupKey, a.Add(S)): true, SlotFindingID("rule-c", list[0].GroupKey, b.Add(S)): true}
	for _, f := range list {
		if !ids[f.ID] {
			t.Errorf("finding %s is not keyed by its span's end", f.ID)
		}
	}
	if st := mustState(t, s, "rule-c"); st.LastLateEvents != 6 {
		t.Errorf("late events %d, want 6", st.LastLateEvents)
	}
}

// More spans than maxLateSpans: the oldest are searched as one.
func TestLateSpansAreCapped(t *testing.T) {
	lib := OnlyRules(t, &Detection{ID: "rule-m", Title: "M", Query: "user=m | stats count by host",
		Enabled: true, Schedule: "5m", Lookback: "5m"})
	S := 5 * time.Minute
	slot := NextSlot("rule-m", S, SlotAt("rule-m", S, t0.Add(-DefaultSettle)))
	var starts []time.Time
	for i := 2; i < maxLateSpans+12; i++ {
		starts = append(starts, slot.Add(-time.Duration(i)*S).Truncate(S))
	}
	run := &spanRunner{spans: starts}
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, run, clock)
	s.Settle = DefaultSettle
	s.RunDue(context.Background())
	clock.t = slot.Add(DefaultSettle)
	s.RunDue(context.Background())
	var spans []call
	for _, c := range run.calls {
		if strings.Contains(c.key, "signalith_stored<") && !strings.Contains(c.key, "| bin ") {
			spans = append(spans, c)
		}
	}
	oldest := starts[len(starts)-1]
	if len(spans) != maxLateSpans || !spans[0].from.Equal(oldest) || spans[0].to.Sub(spans[0].from) <= S {
		t.Errorf("%d span searches, first %+v", len(spans), spans[0])
	}
}

func TestCounts(t *testing.T) {
	for q, want := range map[string]bool{
		"user=a":              false,
		"user=a | table user": false,
		"user=a | stats count by host | where count>3": true,
		"user=a | eventstats count by host":            true,
		"user=a | timechart span=1m count":             true,
	} {
		pq, err := query.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := counts(pq); got != want {
			t.Errorf("counts(%s) = %v", q, got)
		}
	}
}

// A rule that counts by fields, without throttle.fields, groups its
// findings by those fields, so one ongoing activity is one finding, not
// one per count overlapping runs see (DET3-08).
func TestGroupKeyDefaultsToStatsBy(t *testing.T) {
	d := &Detection{ID: "st-a", Query: "marker=st | stats count by host | where count>0"}
	k1 := GroupKey(d, map[string]any{"host": "h1", "count": int64(1)})
	if k2 := GroupKey(d, map[string]any{"host": "h1", "count": int64(4)}); k1 != k2 {
		t.Error("the same host's counts are different groups")
	}
	if GroupKey(d, map[string]any{"host": "h2", "count": int64(1)}) == k1 {
		t.Error("two hosts are one group")
	}
	// A by-field the row no longer has (renamed): the whole row, never
	// every row in one group.
	r := &Detection{ID: "st-r", Query: "marker=st | stats count by host | rename host as h"}
	if GroupKey(r, map[string]any{"h": "h1", "count": int64(1)}) == GroupKey(r, map[string]any{"h": "h2", "count": int64(1)}) {
		t.Error("rows without the by-field share a group")
	}
	// Single events: the whole row, as before.
	e := &Detection{ID: "st-e", Query: "marker=st"}
	if GroupKey(e, map[string]any{"host": "h1", "user": "a"}) == GroupKey(e, map[string]any{"host": "h1", "user": "b"}) {
		t.Error("single events grouped")
	}
}
