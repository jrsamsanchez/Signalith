// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
)

// A quiet data model stored by month that still gets an event every day
// is out of the disk guard's reach. Short of room, the guard closes its
// month: it creates today's daily index, which ingest takes as the sign
// to store the rest of the month by day, so the monthly index stops
// growing and becomes deletable once its newest event is older than
// min_days. It deletes nothing it may not (STO3-06).
func TestGuardClosesAMonthItCannotReach(t *testing.T) {
	f := newFixture(t, Config{Days: 0})
	now := f.m.now()
	busy := monthName("authentication", now)
	f.mem.AddIndex(busy, 600*GB, eventsAt(now.Add(-time.Hour))...)
	small := monthName("web", now)
	f.mem.AddIndex(small, GB, eventsAt(now.Add(-time.Hour))...)
	f.mem.DiskTotal = 700 * GB // 86%, above the 85% guard
	run, err := f.m.Run(context.Background(), TriggerGuard, "")
	if err != nil {
		t.Fatal(err)
	}
	today := startOfDay(now)
	daily := IndexName("signalith", "authentication", today)
	if want := datamodel.IndexName("signalith", "authentication", today.Format("2006.01.02")); daily != want {
		t.Fatalf("retention names today's index %s, ingest %s", daily, want)
	}
	if !f.exists(daily) || !f.exists(busy) || !f.exists(small) || run.Deleted != 0 {
		t.Fatalf("daily %v, month %v, small month %v, deleted %d: %v", f.exists(daily), f.exists(busy), f.exists(small), run.Deleted, f.mem.Calls)
	}
	// The biggest month covers what the disk is over by: the small one
	// stays by month.
	if f.exists(IndexName("signalith", "web", today)) {
		t.Error("closed a month the disk did not need closed")
	}
	// The close is in the retention history (audit records when servers
	// share OpenSearch), with the run's trigger.
	_, acts, err := f.m.hist.Recent(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(acts, func(a Action) bool { return a.Action == ActionCloseMonth }); i < 0 ||
		acts[i].Index != busy || acts[i].Category != "authentication" || acts[i].Rule != RuleGuard || !strings.Contains(acts[i].Reason, daily) {
		t.Errorf("history %+v", acts)
	}
	plan, err := f.m.plan(context.Background(), mustSettings(t, f.m), mustSnapshot(t, f.m))
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.CloseMonths) != 0 {
		t.Errorf("closes %v again once today's index exists", plan.CloseMonths)
	}

	// Once the month's newest event is older than min_days, the guard
	// deletes it as before.
	g := newFixture(t, Config{Days: 0})
	g.mem.AddIndex(busy, 600*GB, eventsAt(now.AddDate(0, 0, -(DefaultMinDays+1)))...)
	g.mem.AddIndex(daily, 1)
	g.mem.DiskTotal = 700 * GB
	if run, err := g.m.Run(context.Background(), TriggerGuard, ""); err != nil || run.Deleted != 1 || g.exists(busy) || !g.exists(daily) {
		t.Errorf("after min_days: %+v %v, month kept %v", run, err, g.exists(busy))
	}
}

// The plan says why, and closes months already close to the guard's
// limit, but never above OpenSearch's high watermark, where a new index
// might find no room.
func TestPlanClosesMonthsNearTheLimit(t *testing.T) {
	now := testNow
	month := monthName("authentication", now)
	ranges := map[string]EventRange{month: {Oldest: now.AddDate(0, 0, -5), Newest: now.Add(-time.Hour)}}
	s := Settings{Default: Policy{}, Guard: Guard{MaxDiskPercent: 85, MinDays: 7}}
	for _, c := range []struct {
		percent int64
		closes  bool
	}{{70, false}, {80, true}, {88, true}, {92, false}} {
		snap := Snapshot{Now: now, Prefix: "signalith", Ranges: ranges,
			Indices: []IndexInfo{{Name: month, Bytes: c.percent * GB, Docs: 1}},
			Disk:    &Disk{Total: 100 * GB, Available: (100 - c.percent) * GB}}
		plan := PlanIndices(snap, s)
		if got := slices.Contains(plan.CloseMonths, month); got != c.closes {
			t.Errorf("%d%%: closes %v, want %v (%v)", c.percent, plan.CloseMonths, c.closes, plan.Notes)
		}
		if c.closes && !slices.ContainsFunc(plan.Notes, func(n string) bool { return strings.Contains(n, "go to daily indices from today") }) {
			t.Errorf("%d%%: no note: %v", c.percent, plan.Notes)
		}
		for _, d := range plan.Decisions {
			if d.Removes() {
				t.Errorf("%d%%: deletes %s", c.percent, d.Index)
			}
		}
	}
}

// A run that may no longer change data closes no month.
func TestCloseMonthsIsFenced(t *testing.T) {
	f := newFixture(t, Config{Days: 0})
	now := f.m.now()
	month := monthName("authentication", now)
	f.mem.AddIndex(month, 600*GB, eventsAt(now.Add(-time.Hour))...)
	f.m.Fence = func(context.Context) error { return errors.New("lease lost") }
	f.m.init()
	f.m.closeMonths(context.Background(), nil, []string{month, monthName("web", now.AddDate(0, -1, 0))}, startOfDay(now))
	if slices.ContainsFunc(f.mem.Calls, func(c string) bool { return strings.HasPrefix(c, "create ") }) {
		t.Errorf("created an index without the fence: %v", f.mem.Calls)
	}
}

func mustSettings(t *testing.T, m *Manager) Settings {
	t.Helper()
	s, err := m.Settings()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustSnapshot(t *testing.T, m *Manager) *state {
	t.Helper()
	st, err := m.snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Without a claim reader, this server cannot tell who set a block on
// this month's index, so it leaves it, unless this server set it itself
// and has not lifted it (STO3-06).
func TestNoClaimsLeavesABlockOnThisMonth(t *testing.T) {
	f := newFixture(t, Config{Days: 90})
	now := f.m.now()
	month := monthName("authentication", now)
	f.mem.AddIndex(month, GB, eventsAt(now.Add(-time.Hour))...)
	f.mem.SetIndex(month, func(ix *IndexInfo) { ix.WriteBlocked = true })
	blocked := func() bool { info, _, _ := f.mem.Index(month); return info.WriteBlocked }
	if _, err := f.m.Run(context.Background(), TriggerSchedule, ""); err != nil {
		t.Fatal(err)
	}
	if !blocked() {
		t.Fatal("lifted a block nobody can tell the setter of")
	}
	f.m.guardBlocked.Store(month, true)
	if _, err := f.m.Run(context.Background(), TriggerSchedule, ""); err != nil {
		t.Fatal(err)
	}
	if blocked() {
		t.Error("kept a block this server set")
	}
}

// When the "thawed" claim cannot be written after a lift, a block set
// later is still not taken for the guard's, and the claim is written on
// a later run (STO3-06).
func TestFailedThawedClaimKeepsALaterBlock(t *testing.T) {
	f := newFixture(t, Config{Days: 90})
	now := f.m.now()
	month := monthName("authentication", now)
	f.mem.AddIndex(month, GB, eventsAt(now.Add(-time.Hour))...)
	claims := map[string]string{month: ActionDelete}
	refuse := true
	f.m.Claim = func(_ context.Context, index, step string) error {
		if step == stepThawed && refuse {
			return errors.New("down")
		}
		claims[index] = step
		return nil
	}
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
	if blocked() || claims[month] != "thaw" {
		t.Fatalf("a guard run's block: blocked %v, claim %q", blocked(), claims[month])
	}
	block() // an operator's
	run()
	if !blocked() {
		t.Fatal("a block set after the lift was lifted while the thawed claim was missing")
	}
	refuse = false
	run()
	if !blocked() || claims[month] != stepThawed {
		t.Errorf("after the claim could be written: blocked %v, claim %q", blocked(), claims[month])
	}
}

// A guard delete of this month's index that someone else blocked, which
// is refused after claiming the index, leaves a claim that does not make
// the block look like the guard's (STO3-06).
func TestRefusedGuardDeleteKeepsAnOperatorBlock(t *testing.T) {
	f := newFixture(t, Config{Days: 0})
	now := f.m.now()
	quiet := monthName("authentication", now)
	f.mem.AddIndex(quiet, 600*GB, eventsAt(now.AddDate(0, 0, -10))...)
	f.mem.DiskTotal = 700 * GB
	f.mem.SetIndex(quiet, func(ix *IndexInfo) { ix.WriteBlocked = true })
	f.mem.Fail["delete "+quiet] = errors.New("boom")
	claims := map[string]string{}
	f.m.Claim = func(_ context.Context, index, step string) error { claims[index] = step; return nil }
	f.m.Claimed = func(_ context.Context, index string) (string, error) { return claims[index], nil }
	if _, err := f.m.Run(context.Background(), TriggerGuard, ""); err != nil {
		t.Fatal(err)
	}
	if !f.exists(quiet) || claims[quiet] != stepThawed {
		t.Fatalf("exists %v, claim %q", f.exists(quiet), claims[quiet])
	}
	if ours, err := f.m.guardSet(context.Background(), quiet); err != nil || ours {
		t.Errorf("the operator's block counts as the guard's: %v %v", ours, err)
	}
}
