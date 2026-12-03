// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
)

// eventsAt are documents of events that happened at the times given.
func eventsAt(ts ...time.Time) []Doc {
	out := make([]Doc, len(ts))
	for i, t := range ts {
		out[i] = Doc{ID: fmt.Sprintf("e-%d", i), Source: json.RawMessage(fmt.Sprintf(`{"@timestamp":%q,"message":"x"}`, t.UTC().Format(time.RFC3339Nano)))}
	}
	return out
}

// firstOf is the first day of t's month.
func firstOf(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// monthName is the monthly index of cat for the month of t.
func monthName(cat string, t time.Time) string {
	return datamodel.MonthIndexName("signalith", cat, datamodel.MonthOf(t))
}

// The page counts the days a month of events really holds, from its
// oldest event to its newest, and its oldest day is its oldest event's;
// retention counts the month's age from its last day (AgeFromDay).
func TestOverviewCountsTheDaysAMonthHolds(t *testing.T) {
	f := newFixture(t, Config{Days: 90})
	now := f.m.now()
	thisMonth := monthName("endpoint", now)
	f.mem.AddIndex(thisMonth, GB, eventsAt(now.Add(-time.Hour))...)
	// A month whose events are from two days 3 days apart, 2 months ago.
	old := time.Date(now.Year(), now.Month()-2, 20, 9, 0, 0, 0, time.UTC)
	oldMonth := monthName("authentication", old)
	f.mem.AddIndex(oldMonth, GB, eventsAt(old, old.AddDate(0, 0, 3))...)
	// An empty month holds no day.
	f.mem.AddIndex(monthName("web", now), 1, eventsAt()...)
	// One whose events cannot be read counts every day, as before.
	unread := monthName("network_traffic", now)
	f.mem.AddIndex(unread, GB, testDocs(2)...)

	ov := f.m.Overview(context.Background())
	if ov.Error != "" {
		t.Fatal(ov.Error)
	}
	cats := map[string]CategoryView{}
	for _, c := range ov.Categories {
		cats[c.ID] = c
	}
	today := now.Format(time.DateOnly)
	if c := cats["endpoint"]; c.Days != 1 || c.OldestDay != today || c.NewestDay != today || c.AgeFromDay != firstOf(now).AddDate(0, 1, -1).Format(time.DateOnly) {
		t.Errorf("endpoint: %+v", c)
	}
	if c := cats["authentication"]; c.Days != 4 || c.OldestDay != old.Format(time.DateOnly) || c.NewestDay != old.AddDate(0, 0, 3).Format(time.DateOnly) ||
		c.AgeFromDay != firstOf(old).AddDate(0, 1, -1).Format(time.DateOnly) {
		t.Errorf("authentication: %+v", c)
	}
	if c := cats["web"]; c.Days != 0 || c.OldestDay != "" || c.AgeFromDay != "" {
		t.Errorf("web: %+v", c)
	}
	if c := cats["network_traffic"]; c.Days != now.Day() || c.OldestDay != time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Format(time.DateOnly) {
		t.Errorf("network_traffic: %+v", c)
	}
}

// countingRanges counts the reads of event ranges.
type countingRanges struct {
	*Memory
	reads atomic.Int32
}

func (c *countingRanges) EventRanges(ctx context.Context, indices []string) (map[string]EventRange, error) {
	c.reads.Add(int32(len(indices)))
	return c.Memory.EventRanges(ctx, indices)
}

// Event ranges are read again only after rangeTTL, or rangeKeep when the
// index's count of events did not change; a failed read leaves the month
// counted as before.
func TestEventRangesAreCached(t *testing.T) {
	f := newFixture(t, Config{Days: 90})
	cr := &countingRanges{Memory: f.mem}
	f.m.Cluster = cr
	clock := f.m.now()
	f.m.Now = func() time.Time { return clock }
	name := monthName("endpoint", clock)
	f.mem.AddIndex(name, GB, eventsAt(clock.Add(-time.Hour))...)
	f.mem.AddIndex(IndexName("signalith", "endpoint", dayAgo(40)), GB, testDocs(1)...)
	ctx := context.Background()
	f.m.Overview(ctx)
	f.m.Overview(ctx)
	if n := cr.reads.Load(); n != 1 {
		t.Fatalf("%d reads, want 1 (daily indices are never read)", n)
	}
	clock = clock.Add(rangeTTL + time.Second)
	f.m.Overview(ctx)
	if n := cr.reads.Load(); n != 1 {
		t.Fatalf("read again with an unchanged count: %d", n)
	}
	f.mem.AddDocs(name, eventsAt(clock.Add(-time.Minute))...)
	f.m.Overview(ctx)
	if n := cr.reads.Load(); n != 2 {
		t.Fatalf("not read again after new events: %d", n)
	}
	clock = clock.Add(rangeKeep)
	f.mem.Fail["ranges"] = errors.New("boom")
	ov := f.m.Overview(ctx)
	for _, c := range ov.Categories {
		if c.ID == "endpoint" && c.Days < clock.Day() {
			t.Errorf("after a failed read: %+v", c)
		}
	}
}

// The disk guard deletes this month's index of events once its newest
// event is older than min_days, as it would those days; one with recent
// events, or whose events could not be read, stays.
func TestPlanGuardDeletesThisMonthOnceItsNewestEventsAreOld(t *testing.T) {
	// testNow is 2026-10-12; min_days is 7.
	quiet := eventMonth("authentication", 10, 300) // newest event 10 days ago
	busy := eventMonth("endpoint", 10, 300)        // newest event today
	unknown := eventMonth("web", 10, 300)          // not read
	old := ix("authentication", 20, 100)           // a day 20 days ago
	snap := snapOf(old, quiet, busy, unknown)
	snap.Ranges = map[string]EventRange{
		quiet.Name: {Oldest: testNow.AddDate(0, 0, -11), Newest: testNow.AddDate(0, 0, -10)},
		busy.Name:  {Oldest: testNow.AddDate(0, 0, -11), Newest: testNow},
	}
	snap.Disk = &Disk{Node: "n", Total: 1000, Available: 0}
	s := Effective(Config{Days: 0}, Saved{})
	p := PlanIndices(snap, s)
	got := byIndex(p)
	if d := got[old.Name]; d.Rule != RuleGuard {
		t.Errorf("old day: %+v", d)
	}
	d := got[quiet.Name]
	if d.Action != ActionDelete || d.Rule != RuleGuard || !strings.Contains(d.Reason, "this month's events, the newest 10 days ago") ||
		!d.guardBefore.Equal(startOfDay(testNow).AddDate(0, 0, -7)) {
		t.Errorf("quiet month: %+v", d)
	}
	for _, n := range []string{busy.Name, unknown.Name} {
		if d := got[n]; d.Action != ActionKeep || d.Reason != "This month's events" {
			t.Errorf("%s: %+v", n, d)
		}
	}
	if p.Guard.MonthBytes != 600 {
		t.Errorf("guard %+v", p.Guard)
	}
}

// Close to the guard's limit, the page warns when most data is in this
// month's indices, which the guard cannot reach yet.
func TestPlanWarnsWhenTheGuardCannotReachThisMonth(t *testing.T) {
	busy := eventMonth("endpoint", 10, 700)
	snap := snapOf(ix("authentication", 20, 50), busy)
	snap.Ranges = map[string]EventRange{busy.Name: {Oldest: testNow.AddDate(0, 0, -11), Newest: testNow}}
	snap.Disk = &Disk{Node: "n", Total: 1000, Available: 200} // 80%, guard at 85%
	p := PlanIndices(snap, Effective(Config{Days: 0}, Saved{}))
	if p.Guard.State != GuardOK || p.Guard.MonthBytes != 700 {
		t.Fatalf("guard %+v", p.Guard)
	}
	if len(p.Notes) != 2 || !strings.Contains(p.Notes[0], "the guard could free only 50 B now") || !strings.Contains(p.Notes[0], "opensearch.monthly_indices") ||
		!strings.Contains(p.Notes[1], "events of endpoint go to daily indices from today") {
		t.Errorf("notes %q", p.Notes)
	}
	if len(p.CloseMonths) != 1 || p.CloseMonths[0] != busy.Name {
		t.Errorf("closes %v", p.CloseMonths)
	}
	// Far from the limit, or with enough in reach: no warning.
	snap.Disk.Available = 500
	if p := PlanIndices(snap, Effective(Config{Days: 0}, Saved{})); len(p.Notes) != 0 {
		t.Errorf("far from the limit: %q", p.Notes)
	}
	snap.Disk.Available = 200
	snap.Indices = append(snap.Indices, ix("authentication", 30, 900))
	if p := PlanIndices(snap, Effective(Config{Days: 0}, Saved{})); len(p.Notes) != 0 {
		t.Errorf("enough in reach: %q", p.Notes)
	}
}

// A run deletes this month's index of events for the guard only when a
// fresh read shows its newest event older than min_days: an event that
// arrived since the plan keeps it.
func TestGuardDeletesAQuietMonth(t *testing.T) {
	f := newFixture(t, Config{Days: 0})
	now := f.m.now()
	quiet := monthName("authentication", now)
	f.mem.AddIndex(quiet, 600*GB, eventsAt(now.AddDate(0, 0, -10))...)
	busy := monthName("endpoint", now)
	f.mem.AddIndex(busy, 300*GB, eventsAt(now.AddDate(0, 0, -10), now.Add(-time.Hour))...)
	f.mem.DiskTotal = 1000 * GB
	run, err := f.m.Run(context.Background(), TriggerGuard, "")
	if err != nil {
		t.Fatal(err)
	}
	if f.exists(quiet) || !f.exists(busy) || run.Deleted != 1 {
		t.Errorf("deleted %d; quiet kept %v, busy kept %v: %v", run.Deleted, f.exists(quiet), f.exists(busy), f.mem.Calls)
	}

	// The check itself, against what OpenSearch holds now.
	today := startOfDay(now)
	d := Decision{Index: busy, Category: "endpoint", Day: time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Format(time.DateOnly),
		Action: ActionDelete, Rule: RuleGuard, guardBefore: today.AddDate(0, 0, -7)}
	if act := f.m.apply(context.Background(), d, today); !strings.Contains(act.Error, "events of the last days") {
		t.Errorf("busy month: %+v", act)
	}
	f.mem.AddIndex(busy, GB, eventsAt(now.AddDate(0, 0, -9))...)
	if why := f.m.guardMonth(context.Background(), d, today); why != "" {
		t.Errorf("quiet now: %q", why)
	}
	for _, bad := range []Decision{
		{Index: d.Index, Category: d.Category, Day: d.Day, Action: ActionDelete, Rule: RuleKeepDays, guardBefore: d.guardBefore},
		{Index: d.Index, Category: d.Category, Day: d.Day, Action: ActionDelete, Rule: RuleGuard, guardBefore: today},
	} {
		if why := f.m.guardMonth(context.Background(), bad, today); why == "" {
			t.Errorf("allowed %+v", bad)
		}
	}
	f.mem.Fail["ranges"] = errors.New("boom")
	if why := f.m.guardMonth(context.Background(), d, today); !strings.Contains(why, "could not read") {
		t.Errorf("failed read: %q", why)
	}
}

func TestOpenSearchEventRanges(t *testing.T) {
	ctx := context.Background()
	old := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Millisecond)
	nw := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	s := newScripted(map[string][]answer{"POST /a,b/_search": {
		ok(fmt.Sprintf(`{"aggregations":{"indices":{"buckets":[{"key":"a","oldest":{"value":%d},"newest":{"value":%d}}]}}}`, old.UnixMilli(), nw.UnixMilli())),
		status(500),
	}})
	o := NewOpenSearch(s)
	got, err := o.EventRanges(ctx, []string{"a", "b"})
	if err != nil || !got["a"].Oldest.Equal(old) || !got["a"].Newest.Equal(nw) {
		t.Fatalf("EventRanges = %+v %v", got, err)
	}
	if r, ok := got["b"]; !ok || !r.Oldest.IsZero() {
		t.Errorf("an index without events: %+v %v", r, ok)
	}
	if _, err := o.EventRanges(ctx, []string{"a", "b"}); err == nil {
		t.Error("error ignored")
	}
	if got, err := o.EventRanges(ctx, nil); err != nil || len(got) != 0 {
		t.Errorf("none: %v %v", got, err)
	}
}

// lateEvent is a cluster where an event lands in an index just before its
// write block takes effect, not refreshed yet.
type lateEvent struct {
	*Memory
	at time.Time
}

func (l *lateEvent) BlockWrites(ctx context.Context, index string, block bool) error {
	if block && !l.at.IsZero() {
		l.Memory.AddUnrefreshed(index, eventsAt(l.at)...)
	}
	return l.Memory.BlockWrites(ctx, index, block)
}

// callsOn returns the calls on index, in order.
func callsOn(mem *Memory, index string) []string {
	var out []string
	for _, c := range mem.Calls {
		if op, ix, _ := strings.Cut(c, " "); ix == index {
			out = append(out, op)
		}
	}
	return out
}

// Before the guard deletes this month's index, it blocks its writes and
// refreshes it, then reads its newest event again: one that landed
// before the block keeps the index, which is made writable again.
func TestGuardBlocksThisMonthBeforeTheLastCheck(t *testing.T) {
	for _, late := range []bool{false, true} {
		f := newFixture(t, Config{Days: 0})
		now := f.m.now()
		le := &lateEvent{Memory: f.mem}
		f.m.Cluster = le
		quiet := monthName("authentication", now)
		f.mem.AddIndex(quiet, 600*GB, eventsAt(now.AddDate(0, 0, -10))...)
		f.mem.DiskTotal = 700 * GB
		if late {
			le.at = now.Add(-time.Minute)
		}
		run, err := f.m.Run(context.Background(), TriggerGuard, "")
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(callsOn(f.mem, quiet), ",")
		info, _, kept := f.mem.Index(quiet)
		switch {
		case !late && (got != "block=true,refresh,delete" || kept || run.Deleted != 1):
			t.Errorf("quiet: calls %s, kept %v, deleted %d", got, kept, run.Deleted)
		case late && (got != "block=true,refresh,block=false" || !kept || info.WriteBlocked || run.Deleted != 0):
			t.Errorf("late event: calls %s, kept %v, blocked %v, deleted %d", got, kept, info.WriteBlocked, run.Deleted)
		}
	}
}

// A block that cannot be set keeps the index; under OpenSearch's
// flood-stage block, which takes no writes either, the guard goes on.
func TestGuardMonthBlockFailures(t *testing.T) {
	f := newFixture(t, Config{Days: 0})
	now := f.m.now()
	quiet := monthName("authentication", now)
	f.mem.AddIndex(quiet, 600*GB, eventsAt(now.AddDate(0, 0, -10))...)
	f.mem.DiskTotal = 700 * GB
	f.mem.Fail["block "+quiet] = errors.New("boom")
	if _, err := f.m.Run(context.Background(), TriggerGuard, ""); err != nil {
		t.Fatal(err)
	}
	if !f.exists(quiet) || strings.Contains(strings.Join(callsOn(f.mem, quiet), ","), "delete") {
		t.Fatalf("deleted without a block: %v", f.mem.Calls)
	}
	delete(f.mem.Fail, "block "+quiet)
	f.mem.SetIndex(quiet, func(ix *IndexInfo) { ix.DiskBlocked = true })
	if _, err := f.m.Run(context.Background(), TriggerGuard, ""); err != nil {
		t.Fatal(err)
	}
	if f.exists(quiet) {
		t.Errorf("kept under the flood-stage block: %v", f.mem.Calls)
	}
}

// A write block a guard run left on this month's index of events (it
// stopped between the block and the delete) is lifted by the next run;
// blocks on past days and months, and on restored indices, stay.
func TestRunLiftsALeftoverBlockOnThisMonth(t *testing.T) {
	f := newFixture(t, Config{Days: 90})
	now := f.m.now()
	month := monthName("authentication", now)
	claims := map[string]string{month: ActionDelete}
	f.m.Claim = func(_ context.Context, index, step string) error { claims[index] = step; return nil }
	f.m.Claimed = func(_ context.Context, index string) (string, error) { return claims[index], nil }
	f.mem.AddIndex(month, GB, eventsAt(now.Add(-time.Hour))...)
	past := monthName("endpoint", now.AddDate(0, -1, 0))
	f.mem.AddIndex(past, GB, eventsAt(now.AddDate(0, -1, 0))...)
	day := f.add("authentication", 3, GB, 1)
	restored := monthName("web", now)
	f.mem.AddIndex(restored, GB, eventsAt(now.Add(-time.Hour))...)
	for _, n := range []string{month, past, day, restored} {
		f.mem.SetIndex(n, func(ix *IndexInfo) { ix.WriteBlocked = true })
	}
	f.mem.SetIndex(restored, func(ix *IndexInfo) { ix.RestoredUntil = now.AddDate(0, 0, 5).Format(time.DateOnly) })
	f.mem.Calls = nil
	if _, err := f.m.Run(context.Background(), TriggerSchedule, ""); err != nil {
		t.Fatal(err)
	}
	if info, _, _ := f.mem.Index(month); info.WriteBlocked {
		t.Error("this month's index is still blocked")
	}
	for _, n := range []string{past, day, restored} {
		if info, _, _ := f.mem.Index(n); !info.WriteBlocked {
			t.Errorf("%s unblocked", n)
		}
	}
	if got := f.m.Metrics(context.Background()).MonthBlocksLifted; got != 1 {
		t.Errorf("counted %d", got)
	}
	// Nothing left: the next run lifts nothing.
	if _, err := f.m.Run(context.Background(), TriggerSchedule, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.m.Metrics(context.Background()).MonthBlocksLifted; got != 1 {
		t.Errorf("counted %d after a second run", got)
	}
}

// A write block on this month's index that no disk guard run set (the
// last claim on it is none, or "thawed") stays; one a guard run claimed
// last, or this server set, is lifted (STO3-06).
func TestRunLeavesAPurposefulBlockOnThisMonth(t *testing.T) {
	f := newFixture(t, Config{Days: 90})
	now := f.m.now()
	month := monthName("authentication", now)
	f.mem.AddIndex(month, GB, eventsAt(now.Add(-time.Hour))...)
	claims := map[string]string{}
	f.m.Claim = func(_ context.Context, index, step string) error { claims[index] = step; return nil }
	f.m.Claimed = func(_ context.Context, index string) (string, error) { return claims[index], nil }
	block := func() { f.mem.SetIndex(month, func(ix *IndexInfo) { ix.WriteBlocked = true }) }
	blocked := func() bool { info, _, _ := f.mem.Index(month); return info.WriteBlocked }
	run := func() {
		t.Helper()
		if _, err := f.m.Run(context.Background(), TriggerSchedule, ""); err != nil {
			t.Fatal(err)
		}
	}

	block()
	run()
	if !blocked() {
		t.Fatal("a block no run claimed was lifted")
	}
	claims[month] = ActionDelete
	run()
	if blocked() || claims[month] != stepThawed {
		t.Fatalf("a guard run's block: blocked %v, claim %q", blocked(), claims[month])
	}
	block()
	run()
	if !blocked() {
		t.Fatal("a block set after the index was thawed was lifted")
	}
	f.m.Claimed = func(context.Context, string) (string, error) { return "", errors.New("down") }
	f.m.guardBlocked.Store(month, true)
	run()
	if blocked() {
		t.Error("a block this server set was kept")
	}
	if got := f.m.Metrics(context.Background()).MonthBlocksLifted; got != 2 {
		t.Errorf("counted %d", got)
	}
}

// Once the guard deleted this month's index, a block set on the index
// made under its name later is not taken for the guard's.
func TestGuardDeleteMarksTheMonthThawed(t *testing.T) {
	f := newFixture(t, Config{Days: 0})
	now := f.m.now()
	quiet := monthName("authentication", now)
	f.mem.AddIndex(quiet, 600*GB, eventsAt(now.AddDate(0, 0, -10))...)
	f.mem.DiskTotal = 700 * GB
	claims := map[string]string{}
	f.m.Claim = func(_ context.Context, index, step string) error { claims[index] = step; return nil }
	f.m.Claimed = func(_ context.Context, index string) (string, error) { return claims[index], nil }
	if _, err := f.m.Run(context.Background(), TriggerGuard, ""); err != nil {
		t.Fatal(err)
	}
	if f.exists(quiet) || claims[quiet] != stepThawed {
		t.Fatalf("after the delete: exists %v, claim %q", f.exists(quiet), claims[quiet])
	}
	if ours, err := f.m.guardSet(context.Background(), quiet); err != nil || ours {
		t.Errorf("a new index's block counts as the guard's: %v %v", ours, err)
	}
}

// Under OpenSearch's flood-stage block the guard cannot block this
// month's index; once its last check is done it tries again, and if
// OpenSearch lifted the flood-stage block meanwhile, it blocks the index
// and reads its newest event again, so an event that landed keeps the
// index (STO3-06).
func TestGuardResealsThisMonthAfterTheFloodStage(t *testing.T) {
	for _, late := range []bool{false, true} {
		f := newFixture(t, Config{Days: 0})
		now := f.m.now()
		quiet := monthName("authentication", now)
		f.mem.AddIndex(quiet, 600*GB, eventsAt(now.AddDate(0, 0, -10))...)
		f.mem.DiskTotal = 700 * GB
		f.mem.SetIndex(quiet, func(ix *IndexInfo) { ix.DiskBlocked = true })
		fl := &floodLifts{Memory: f.mem, index: quiet}
		if late {
			fl.at = now.Add(-time.Minute)
		}
		f.m.Cluster = fl
		run, err := f.m.Run(context.Background(), TriggerGuard, "")
		if err != nil {
			t.Fatal(err)
		}
		info, _, kept := f.mem.Index(quiet)
		got := strings.Join(callsOn(f.mem, quiet), ",")
		switch {
		case !fl.lifted:
			t.Fatalf("the flood-stage block was never lifted: %s", got)
		case !late && (kept || run.Deleted != 1 || got != "refresh,block=true,refresh,delete"):
			t.Errorf("no late event: calls %s, kept %v, deleted %d", got, kept, run.Deleted)
		case late && (!kept || info.WriteBlocked || run.Deleted != 0):
			t.Errorf("late event: calls %s, kept %v, blocked %v, deleted %d", got, kept, info.WriteBlocked, run.Deleted)
		}
	}
}

// floodLifts is a cluster where OpenSearch lifts its flood-stage block on
// index while the guard reads its newest event, after the guard's block
// was refused, and an event (at, unless zero) lands in it.
type floodLifts struct {
	*Memory
	index  string
	at     time.Time
	armed  bool
	lifted bool
}

func (f *floodLifts) BlockWrites(ctx context.Context, index string, block bool) error {
	err := f.Memory.BlockWrites(ctx, index, block)
	if err != nil && index == f.index && isFloodStage(err) {
		f.armed = true
	}
	return err
}

func (f *floodLifts) EventRanges(ctx context.Context, indices []string) (map[string]EventRange, error) {
	if f.armed && !f.lifted && slices.Contains(indices, f.index) {
		f.lifted = true
		f.Memory.SetIndex(f.index, func(ix *IndexInfo) { ix.DiskBlocked = false })
		if !f.at.IsZero() {
			f.Memory.AddUnrefreshed(f.index, eventsAt(f.at)...)
		}
	}
	return f.Memory.EventRanges(ctx, indices)
}
