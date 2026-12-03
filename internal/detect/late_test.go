// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"slices"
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
	if !strings.Contains(w[1].key, "signalith_stored>="+ingest.FormatStored(from)) || !w[1].to.Equal(next.Add(-S)) || !w[1].from.Equal(next.Add(-S-LateHorizon)) {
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
	// rows, when set, answers the rule's own searches; fail fails those
	// it says.
	rows func(c call) []search.Row
	fail func(c call) bool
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
	if strings.Contains(key, "coalesce(") {
		return &search.Result{Kind: "table", Rows: []search.Row{{"sender": "noisy-token", "count": int64(99)}}}, nil
	}
	if strings.Contains(key, "signalith_stored<") {
		// Counting those written since the last question: one each.
		return &search.Result{Kind: "table", Rows: []search.Row{{"count": int64(len(r.buckets))}}}, nil
	}
	c := r.calls[len(r.calls)-1]
	if r.fail != nil && r.fail(c) {
		return nil, errors.New("shard failed")
	}
	if r.rows != nil {
		return &search.Result{Kind: "table", Rows: r.rows(c)}, nil
	}
	return &search.Result{Kind: "table", Rows: []search.Row{{"host": "laptop", "count": int64(3)}}}, nil
}

func (r *lateRunner) searches() (question, other []call) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if strings.Contains(c.key, "| bin ") || strings.Contains(c.key, "signalith_stored<") || strings.Contains(c.key, "coalesce(") {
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
// runs take them, newest first; none is merged with another.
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

// A rule that counts with no by fields has one group: a slot run again
// with more late events counted is the same finding, not one per count,
// and its risk is written once (re-check round 2, 2a).
func TestSlotRunAgainWithAnotherCountIsOneFinding(t *testing.T) {
	S := 5 * time.Minute
	d := &Detection{ID: "rule-n", Title: "N", Query: "user=n | stats count | where count>=1", Enabled: true, Schedule: "5m", Lookback: "5m"}
	run := &lateRunner{}
	n := int64(0)
	run.rows = func(call) []search.Row { n++; return []search.Row{{"count": n}} }
	s, clock, slot := lateSetup(t, d, run)
	b := slot.Add(-time.Hour).Truncate(S).Add(time.Minute)
	run.buckets = []time.Time{b}
	target := NextSlot(d.ID, S, SlotAt(d.ID, S, b))
	for i := range 6 {
		clock.t = slot.Add(time.Duration(i)*3*S + DefaultSettle)
		s.RunDue(context.Background())
	}
	list, _, err := s.Findings.Search(context.Background(), findings.Filter{DetectionID: d.ID, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	ran, raised := 0, 0
	_, other := run.searches()
	for _, c := range other {
		if c.to.Equal(target) {
			ran++
		}
	}
	for _, f := range list {
		if f.ID == SlotFindingID(d.ID, f.GroupKey, target) {
			raised++
		}
	}
	if ran < 2 || raised != 1 {
		t.Errorf("the slot ran again %d times and raised %d findings, want at least 2 and 1", ran, raised)
	}
	k1 := GroupKey(d, map[string]any{"count": int64(1)})
	if GroupKey(d, map[string]any{"count": int64(7)}) != k1 {
		t.Error("two counts of a rule without by fields are two groups")
	}
	top := &Detection{ID: "rule-t", Query: "user=t | top user"}
	if GroupKey(top, map[string]any{"user": "a", "count": 1}) != GroupKey(top, map[string]any{"user": "a", "count": 5}) {
		t.Error("top's counts of one value are two groups")
	}
}

// One event dated just before a long lookback's window runs two or three
// slots again, half the lookback apart, not every slot its window covers
// (round 2, 2b).
func TestOneOldEventRunsFewSlotsAgain(t *testing.T) {
	d := &Detection{ID: "rule-l", Title: "L", Query: "user=l | stats count by host", Enabled: true, Schedule: "5m", Lookback: "23h"}
	run := &lateRunner{}
	s, _, slot := lateSetup(t, d, run)
	run.buckets = []time.Time{slot.Add(-23*time.Hour - 30*time.Minute).Truncate(time.Minute)}
	s.RunDue(context.Background())
	_, other := run.searches()
	again := 0
	for _, c := range other {
		if c.to.Before(slot) {
			again++
		}
	}
	st := mustState(t, s, d.ID)
	if again == 0 || again+len(st.LateSlots) > 3 {
		t.Errorf("ran %d slots again and %d wait, want 1 to 3 in all", again, len(st.LateSlots))
	}
}

// A rule with a lookback of a day takes late events in the day before its
// window (round 2, 2c).
func TestDailyRuleTakesLateEvents(t *testing.T) {
	d := &Detection{ID: "rule-d", Title: "D", Query: "user=d | stats count by host", Enabled: true, Schedule: "1d", Lookback: "1d"}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	run.buckets = []time.Time{slot.Add(-6 * time.Hour).Truncate(time.Minute)}
	clock.t = slot.Add(24*time.Hour + DefaultSettle)
	s.RunDue(context.Background())
	_, other := run.searches()
	again := 0
	for _, c := range other {
		if c.to.Equal(slot) && c.from.Equal(slot.Add(-24*time.Hour)) {
			again++
		}
	}
	if again == 0 {
		t.Errorf("the day before did not run again: %+v", run.calls)
	}
}

// A sender of events dated over the last day makes a rule run slots again
// at most lateRunsPerHour an hour; the rest wait, the rule says it holds
// them back and who sent them, and writes the audit record once an hour.
// Slots waiting past the horizon are given up and counted (round 2, 1
// and 2b).
func TestLateRunsAreBounded(t *testing.T) {
	S := time.Minute
	d := &Detection{ID: "rule-b", Title: "B", Query: "user=b | stats count by host", Enabled: true, Schedule: "1m", Lookback: "1m"}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	var logged bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&logged, nil))
	for i := 3; i < 23*60; i += 2 {
		run.buckets = append(run.buckets, slot.Add(-time.Duration(i)*S).Truncate(S))
	}
	for i := range 50 {
		clock.t = slot.Add(time.Duration(i)*S + DefaultSettle)
		s.RunDue(context.Background())
	}
	_, other := run.searches()
	again := 0
	for _, c := range other {
		if c.to.Before(c.from.Add(S+time.Second)) && c.to.Before(slot.Add(-2*S)) {
			again++
		}
	}
	st := mustState(t, s, d.ID)
	if again > lateRunsPerHour || again == 0 {
		t.Errorf("ran %d slots again in 50 minutes, bound %d an hour", again, lateRunsPerHour)
	}
	if st.LateHeldAt.IsZero() || !strings.Contains(st.LateSenders, "noisy-token") || len(st.LateSlots) == 0 {
		t.Errorf("state %+v", st)
	}
	if c := strings.Count(logged.String(), LateAuditMessage); c != 1 || !strings.Contains(logged.String(), "audit=true") {
		t.Errorf("%d audit records:\n%s", c, logged.String())
	}
	rs := runStateOf(st)
	if rs.LateHeldAt.IsZero() || rs.LateSenders == "" {
		t.Errorf("run state %+v", rs)
	}
	// A day on, without the sender, what still waits is given up and
	// counted.
	run.buckets = nil
	waiting := len(st.LateSlots)
	clock.t = clock.t.Add(25 * time.Hour)
	s.RunDue(context.Background())
	st = mustState(t, s, d.ID)
	if st.LateExpired == 0 || int(st.LateExpired) > waiting || st.LateMissedAt.IsZero() {
		t.Errorf("given up %d of %d waiting; state %+v", st.LateExpired, waiting, st)
	}
}

// One slot that keeps failing to run again does not hold back the others
// (round 2, 1).
func TestFailingSlotDoesNotHoldBackOthers(t *testing.T) {
	S := 5 * time.Minute
	d := &Detection{ID: "rule-h", Title: "H $host$", Query: "user=h | stats count by host", Enabled: true, Schedule: "5m", Lookback: "5m"}
	run := &lateRunner{}
	s, _, slot := lateSetup(t, d, run)
	newest := slot.Add(-time.Hour).Truncate(S).Add(time.Minute)
	run.buckets = []time.Time{newest, newest.Add(-30 * time.Minute), newest.Add(-50 * time.Minute)}
	bad := NextSlot(d.ID, S, SlotAt(d.ID, S, newest))
	run.fail = func(c call) bool { return c.to.Equal(bad) }
	s.RunDue(context.Background())
	_, other := run.searches()
	ok := 0
	for _, c := range other {
		if c.to.Before(slot) && !c.to.Equal(bad) {
			ok++
		}
	}
	st := mustState(t, s, d.ID)
	if ok < 2 || !slices.ContainsFunc(st.LateSlots, func(w lateSlot) bool { return w.End.Equal(bad) }) || st.LateError == "" {
		t.Errorf("ran %d others; state %+v", ok, st)
	}
}

// A slot moved on without its run asking (a query error) leaves the next
// run asking from where it would have.
func TestSkippedSlotKeepsAsking(t *testing.T) {
	st := DetState{}
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	st.keepAsking(at, 5*time.Minute)
	st.keepAsking(at.Add(5*time.Minute), 5*time.Minute)
	if want := at.Add(-5*time.Minute - lateOverlap); !st.LateFrom.Equal(want) {
		t.Errorf("asks from %v, want %v", st.LateFrom, want)
	}
	w := lateWork{slots: []lateSlot{{End: at, Due: at.Add(time.Minute), Events: 3, Found: at}, {End: at.Add(time.Minute)}}}
	st.setLateWork(w)
	b, _ := json.Marshal(st)
	var back DetState
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if got := back.lateWork(); len(got.slots) != 2 || got.slots[0] != w.slots[0] || got.slots[1] != w.slots[1] {
		t.Errorf("round trip %+v", got)
	}
}

// The risk of a slot run again after UTC midnight is dated by the slot,
// so the risk store files it on the slot's day, where its first run
// wrote it, not on a second day (round 3 re-check, 1).
func TestLateRiskIsDatedBySlot(t *testing.T) {
	S := 5 * time.Minute
	d := &Detection{ID: "rule-r", Title: "R $host$", Query: "user=r | stats count by host", Enabled: true, Schedule: "5m", Lookback: "5m",
		Risk: &Risk{Score: 10, Objects: []RiskObject{{Field: "host", Type: "system"}}}}
	run := &lateRunner{}
	s, _, slot := lateSetup(t, d, run)
	mr := &memRisk{}
	s.Risk, s.Assets = mr, testAssets(t)
	// Late events of the evening before.
	b := slot.Add(-10 * time.Hour).Truncate(time.Minute)
	run.buckets = []time.Time{b}
	s.RunDue(context.Background())
	if b.YearDay() == slot.YearDay() {
		t.Fatal("the test needs the late events on the day before")
	}
	late := 0
	for _, e := range mr.events {
		if e.Time.Equal(slot) {
			continue
		}
		late++
		end := SlotAt(d.ID, S, e.Time)
		if !end.Equal(e.Time) || e.Time.YearDay() != b.YearDay() || e.ID != RiskEventID(d.ID, e.GroupKey, end, e.ObjectType, e.Object) {
			t.Errorf("late risk %+v not dated by its slot on %s", e, b.Format("2006-01-02"))
		}
	}
	if late == 0 {
		t.Error("no risk for the late slots")
	}
}

// Late events of one sender dated just before now cannot keep another's,
// further back, from ever running again: slots that did not run again
// lately go first (round 3 re-check, 2).
func TestLateBudgetIsFair(t *testing.T) {
	S := time.Minute
	d := &Detection{ID: "rule-fair", Title: "F $host$", Query: "user=fair | stats count by host", Enabled: true, Schedule: "1m", Lookback: "1m"}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	var junk, real []time.Time
	for i := 3; i < 150; i++ {
		junk = append(junk, slot.Add(-time.Duration(i)*S).Truncate(S))
	}
	realSlots := map[time.Time]bool{}
	for i := 180; i < 240; i++ {
		b := slot.Add(-time.Duration(i) * S).Truncate(S)
		real = append(real, b)
		realSlots[NextSlot(d.ID, S, SlotAt(d.ID, S, b))] = true
	}
	run.buckets = append(slices.Clone(junk), real...)
	for i := range 6 * 60 {
		if i == 1 {
			run.buckets = junk // the real backlog was written once
		}
		clock.t = slot.Add(time.Duration(i)*S + DefaultSettle)
		s.RunDue(context.Background())
		// The junk keeps coming, dated just before each run.
		for j := range junk {
			junk[j] = junk[j].Add(S)
		}
	}
	_, other := run.searches()
	ran := map[time.Time]bool{}
	for _, c := range other {
		if realSlots[c.to] {
			ran[c.to] = true
		}
	}
	if len(ran) != len(realSlots) {
		t.Errorf("%d of %d slots of the real late events ran again in 6 hours", len(ran), len(realSlots))
	}
}

// A slot run again further back than the throttle window of the group's
// last finding is raised, and leaves the newer claim in place (round 3
// re-check, 4).
func TestLateSlotBeyondTheThrottleIsRaised(t *testing.T) {
	S := 5 * time.Minute
	d := &Detection{ID: "rule-th", Title: "T $host$", Query: "user=th | stats count by host", Enabled: true, Schedule: "5m", Lookback: "5m",
		Throttle: Throttle{Fields: []string{"host"}, Window: "1h"}}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	s.RunDue(context.Background()) // the slot itself raises for laptop
	b := slot.Add(-3 * time.Hour).Truncate(time.Minute)
	run.buckets = []time.Time{b}
	clock.t = slot.Add(S + DefaultSettle)
	s.RunDue(context.Background())
	list, _, _ := s.Findings.Search(context.Background(), findings.Filter{DetectionID: d.ID, Limit: 100})
	var got []string
	oldRaised := false
	for _, f := range list {
		got = append(got, f.ID)
		for e := SlotAt(d.ID, S, b); e.Before(b.Add(3 * S)); e = e.Add(S) {
			oldRaised = oldRaised || f.ID == SlotFindingID(d.ID, f.GroupKey, e)
		}
	}
	// The slot's own finding, and one three hours back (the late
	// events fall in two slots, one holds the other); the next slot,
	// within the hour, is held.
	if !oldRaised || len(list) != 2 {
		t.Errorf("findings %v, want the slot's and the one 3 hours back", got)
	}
}

// Adjacent late slots of a throttled group that run again in different
// runs raise once, as they would in one run (round 4 re-check, 4).
func TestLateThrottleHoldsAcrossRuns(t *testing.T) {
	S := 5 * time.Minute
	d := &Detection{ID: "rule-tx", Title: "T $host$", Query: "user=tx | stats count by host", Enabled: true, Schedule: "5m", Lookback: "5m",
		Throttle: Throttle{Fields: []string{"host"}, Window: "1h"}}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	s.RunDue(context.Background()) // the slot itself raises
	b := slot.Add(-3 * time.Hour).Truncate(time.Minute)
	run.buckets = []time.Time{b}
	clock.t = slot.Add(S + DefaultSettle)
	s.RunDue(context.Background())
	// The next run finds late events in the slot after.
	run.buckets = []time.Time{b.Add(S)}
	clock.t = slot.Add(2*S + DefaultSettle)
	s.RunDue(context.Background())
	list, _, _ := s.Findings.Search(context.Background(), findings.Filter{DetectionID: d.ID, Limit: 100})
	if len(list) != 2 {
		var got []string
		for _, f := range list {
			got = append(got, f.ID)
		}
		t.Errorf("findings %v, want the slot's and one 3 hours back", got)
	}
	if st := mustState(t, s, d.ID); len(st.LateRaised) == 0 {
		t.Error("what late runs raised is not kept")
	}
}

// A rule that runs weekly asks back over its whole previous window.
func TestWeeklyRuleAsksBackItsWindow(t *testing.T) {
	d := &Detection{ID: "rule-w", Title: "W", Query: "user=w | stats count by host", Enabled: true, Schedule: "7d", Lookback: "7d"}
	run := &lateRunner{}
	s, clock, slot := lateSetup(t, d, run)
	clock.t = slot.Add(7*24*time.Hour + DefaultSettle)
	s.RunDue(context.Background())
	q, _ := run.searches()
	if len(q) == 0 {
		t.Fatal("no question")
	}
	last := q[len(q)-1]
	if !last.from.Equal(last.to.Add(-7 * 24 * time.Hour)) {
		t.Errorf("asks back from %v to %v", last.from, last.to)
	}
}

// A rule that runs once a day or less often, with no late events, says
// nothing about late events: it asks for every event written since its
// last run, and none goes unasked.
func TestDailyAndWeeklyRulesWithoutLateEventsSayNothing(t *testing.T) {
	for _, sched := range []string{"24h", "7d"} {
		t.Run(sched, func(t *testing.T) {
			d := &Detection{ID: "rule-q" + sched, Title: "Q", Query: "user=q | stats count by host", Enabled: true, Schedule: sched, Lookback: sched}
			S, _ := ParseDuration(sched)
			run := &lateRunner{}
			s, clock, slot := lateSetup(t, d, run)
			var logged bytes.Buffer
			s.Log = slog.New(slog.NewTextHandler(&logged, nil))
			for i := range 3 {
				clock.t = slot.Add(time.Duration(i)*S + DefaultSettle)
				s.RunDue(context.Background())
			}
			st := mustState(t, s, d.ID)
			if st.LateError != "" || !st.LateMissedAt.IsZero() {
				t.Errorf("late error %q, missed at %v", st.LateError, st.LateMissedAt)
			}
			if strings.Contains(logged.String(), LateAuditMessage) {
				t.Errorf("audit record without late events:\n%s", logged.String())
			}
			// Each question asks for what was written since the run
			// before, lateOverlap to spare.
			q, _ := run.searches()
			last := q[len(q)-1]
			from := writtenFrom(t, last.key)
			end := SlotAt(d.ID, S, clock.t.Add(-DefaultSettle))
			if !from.Equal(end.Add(-S - lateOverlap)) {
				t.Errorf("asks for events written from %v, want %v", from, end.Add(-S-lateOverlap))
			}
		})
	}
}

// writtenFrom is where the question key asks for events written from.
func writtenFrom(t *testing.T, key string) time.Time {
	t.Helper()
	m := regexp.MustCompile(`signalith_stored>="?([0-9TZ:.\-]+)"?`).FindStringSubmatch(key)
	if m == nil {
		t.Fatalf("no written time in %s", key)
	}
	at, err := time.Parse(time.RFC3339Nano, m[1])
	if err != nil {
		t.Fatalf("written time %q: %v", m[1], err)
	}
	return at
}

// One LateLimiter bounds every Scheduler given it together, past each
// one's own share.
func TestLateLimiterIsShared(t *testing.T) {
	l := NewLateLimiter(5)
	a, b := &Scheduler{LateLimiter: l}, &Scheduler{LateLimiter: l}
	n := 0
	for range 40 {
		if a.takeLate() {
			n++
		}
		if b.takeLate() {
			n++
		}
	}
	if n != 5+2*lateShare {
		t.Errorf("took %d, want %d", n, 5+2*lateShare)
	}
}

// A scheduler whose rules take every run of the shared limiter leaves
// another its own share.
func TestLateLimiterShareIsKept(t *testing.T) {
	l := NewLateLimiter(60)
	a, b := &Scheduler{LateLimiter: l}, &Scheduler{LateLimiter: l}
	for a.takeLate() {
	}
	n := 0
	for b.takeLate() {
		n++
	}
	if n != lateShare {
		t.Errorf("the other took %d, want its share %d", n, lateShare)
	}
}
