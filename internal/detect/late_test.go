// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"errors"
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
	if len(w) != 2 || !w[0].to.Equal(next) {
		t.Fatalf("after the settle: %+v", w)
	}
	// The window, less what was written after the slot; then the
	// question which earlier windows events written since fall in.
	if !strings.Contains(w[0].key, "NOT signalith_stored>="+ingest.FormatStored(next)) {
		t.Errorf("window: %+v", w[0])
	}
	from := next.Add(-S - lateOverlap)
	if !strings.Contains(w[1].key, "signalith_stored>="+ingest.FormatStored(from)) || !w[1].to.Equal(next.Add(-S)) || !w[1].from.Equal(next.Add(-LateHorizon)) {
		t.Errorf("late question: %+v", w[1])
	}
	if st := mustState(t, s, "rule-s"); st.LagMS != 0 {
		t.Errorf("lag counted from the slot's end, not when it was due: %d ms", st.LagMS)
	}
}

// lateRunner answers the late question with buckets of late events, every
// other search of the rule with one row per host, and records the
// searches. failQuestion fails the late question.
type lateRunner struct {
	mu           sync.Mutex
	buckets      []time.Time
	failQuestion bool
	calls        []call
}

func (r *lateRunner) Execute(ctx context.Context, q *query.Query) (*search.Result, error) {
	key := q.String()
	from, _ := time.Parse(time.RFC3339, q.Earliest)
	to, _ := time.Parse(time.RFC3339, q.Latest)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call{key, from, to})
	if strings.Contains(key, "| bin ") {
		if r.failQuestion {
			return nil, errors.New("shard failed")
		}
		var rows []search.Row
		for _, b := range r.buckets {
			rows = append(rows, search.Row{"_time": b.Unix(), "count": int64(2)})
		}
		return &search.Result{Kind: "table", Rows: rows}, nil
	}
	if strings.Contains(key, "signalith_stored<") {
		// Counting those written since the last question: one each.
		return &search.Result{Kind: "table", Rows: []search.Row{{"count": int64(len(r.buckets))}}}, nil
	}
	return &search.Result{Kind: "table", Rows: []search.Row{{"host": "laptop", "count": int64(3)}}}, nil
}

func (r *lateRunner) searches() (question, other []call) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if strings.Contains(c.key, "| bin ") || strings.Contains(c.key, "signalith_stored<") {
			question = append(question, c)
		} else {
			other = append(other, c)
		}
	}
	return question, other
}

// lateSetup is a scheduler with one rule whose first slot after t0 has
// just run; slot is that slot.
func lateSetup(t *testing.T, d *Detection, run Runner) (*Scheduler, *fakeClock, time.Time) {
	t.Helper()
	lib := OnlyRules(t, d)
	S, _ := ParseDuration(d.Schedule)
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, run, clock)
	s.Settle = DefaultSettle
	s.RunDue(context.Background())
	slot := NextSlot(d.ID, S, SlotAt(d.ID, S, t0.Add(-DefaultSettle)))
	clock.t = slot.Add(DefaultSettle)
	return s, clock, slot
}

// Events written late make their earlier slots run again, each over its
// own window and with every event stored by now, and raise findings under
// those slots; a slot run again later raises nothing more (DET3-01).
func TestLateEventsRunTheirSlotsAgain(t *testing.T) {
	S := 5 * time.Minute
	d := &Detection{ID: "rule-c", Title: "C $host$", Query: "user=c | stats count by host | where count>=3", Enabled: true, Schedule: "5m", Lookback: "5m"}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	// Two minutes' events an hour back.
	b := slot.Add(-time.Hour).Truncate(time.Minute)
	run.buckets = []time.Time{b, b.Add(time.Minute)}
	s.RunDue(context.Background())
	_, other := run.searches()
	want := map[time.Time]bool{}
	for e := NextSlot(d.ID, S, SlotAt(d.ID, S, b)); e.Before(b.Add(2*time.Minute + S)); e = e.Add(S) {
		want[e] = true
	}
	var again []call
	for _, c := range other {
		if !c.to.Equal(slot) && !c.to.Before(slot.Add(-2*time.Hour)) {
			again = append(again, c)
		}
	}
	if len(again) != len(want) {
		t.Fatalf("ran %d earlier slots, want %d: %+v", len(again), len(want), again)
	}
	for _, c := range again {
		if !want[c.to] || !c.from.Equal(c.to.Add(-S)) || !strings.Contains(c.key, "NOT signalith_stored>="+ingest.FormatStored(slot)) {
			t.Errorf("ran %+v", c)
		}
	}
	list, _, err := s.Findings.Search(context.Background(), findings.Filter{DetectionID: d.ID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	keyed := 0
	for _, f := range list {
		for e := range want {
			if f.ID == SlotFindingID(d.ID, f.GroupKey, e) {
				keyed++
			}
		}
	}
	if keyed != len(want) {
		t.Errorf("%d findings keyed by the earlier slots, want %d", keyed, len(want))
	}
	st := mustState(t, s, d.ID)
	if st.LastLateEvents != 2 || len(st.LateSlots) != 0 || st.LateError != "" {
		t.Errorf("state %+v", st)
	}
	// Asked again (the next run's question overlaps): nothing more.
	n := len(list)
	clock.t = slot.Add(S + DefaultSettle)
	s.RunDue(context.Background())
	if list, _, _ = s.Findings.Search(context.Background(), findings.Filter{DetectionID: d.ID, Limit: 100}); len(list) != n+1 {
		t.Errorf("%d findings after the next slot, want %d (its own only)", len(list), n+1)
	}
}

// A question that fails (a failing shard) does not hold the window back:
// the run searches it and raises its findings, and the next run asks
// again from where this one asked (re-check 5b).
func TestLateQuestionFailingKeepsTheWindow(t *testing.T) {
	S := 5 * time.Minute
	d := &Detection{ID: "rule-f", Title: "F", Query: "user=f", Enabled: true, Schedule: "5m", Lookback: "5m"}
	run := &lateRunner{failQuestion: true}
	s, clock, slot := lateSetup(t, d, run)
	s.RunDue(context.Background())
	st := mustState(t, s, d.ID)
	if !st.LastSlot.Equal(slot) || st.LastFindings != 1 || st.LateError == "" || !st.LateFrom.Equal(slot.Add(-S-lateOverlap)) {
		t.Fatalf("state %+v", st)
	}
	run.failQuestion = false
	clock.t = slot.Add(S + DefaultSettle)
	s.RunDue(context.Background())
	q, _ := run.searches()
	last := q[len(q)-1]
	if !strings.Contains(last.key, "| bin ") || !strings.Contains(last.key, "signalith_stored>="+ingest.FormatStored(slot.Add(-S-lateOverlap))) {
		t.Errorf("the next question does not ask from where the failed one did: %s", last.key)
	}
	if st := mustState(t, s, d.ID); st.LateError != "" || !st.LateFrom.IsZero() {
		t.Errorf("state after %+v", st)
	}
}

// Past maxLateRuns slots, the rest wait in the run state and the next
// runs take them, oldest first; none is merged with another.
func TestLateSlotsWaitPastTheCap(t *testing.T) {
	S := time.Minute
	d := &Detection{ID: "rule-m", Title: "M $host$", Query: "user=m | stats count by host", Enabled: true, Schedule: "1m", Lookback: "1m"}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	for i := 3; i < 3+maxLateRuns+20; i++ {
		run.buckets = append(run.buckets, slot.Add(-time.Duration(i)*S).Truncate(S))
	}
	s.RunDue(context.Background())
	st := mustState(t, s, d.ID)
	if len(st.LateSlots) == 0 {
		t.Fatal("nothing waits")
	}
	waiting := len(st.LateSlots)
	run.buckets = nil
	clock.t = slot.Add(S + DefaultSettle)
	s.RunDue(context.Background())
	if st := mustState(t, s, d.ID); len(st.LateSlots) >= waiting {
		t.Errorf("waiting %d, then %d", waiting, len(st.LateSlots))
	}
	_, other := run.searches()
	for _, c := range other {
		if c.to.Sub(c.from) != S {
			t.Errorf("a search over more than one window: %+v", c)
		}
	}
}

// A rule that joins another search runs its earlier slots again too; its
// question asks about every event, as late events of either search change
// its rows (re-check 4c).
func TestJoinRulesTakeLateEvents(t *testing.T) {
	d := &Detection{ID: "rule-j", Title: "J", Query: "user=j | join user [search index=signalith-x-*]", Enabled: true, Schedule: "5m", Lookback: "5m"}
	run := &lateRunner{}
	s, _, slot := lateSetup(t, d, run)
	run.buckets = []time.Time{slot.Add(-time.Hour).Truncate(time.Minute)}
	s.RunDue(context.Background())
	q, other := run.searches()
	last := q[len(q)-1]
	if strings.Contains(last.key, "user=j") {
		t.Errorf("the question asks only about the rule's own search: %s", last.key)
	}
	again := 0
	for _, c := range other {
		if c.to.Before(slot) {
			again++
		}
	}
	if again == 0 {
		t.Error("no earlier slot ran again")
	}
}

func TestTakesLate(t *testing.T) {
	for q, want := range map[string]bool{
		"user=a":                        true,
		"user=a | join user [search *]": true,
		"| inputlookup owners":          false,
		"| makeresults":                 false,
	} {
		pq, err := query.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := takesLate(pq); got != want {
			t.Errorf("takesLate(%s) = %v", q, got)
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
