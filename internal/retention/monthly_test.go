// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"strings"
	"testing"
	"time"
)

func monthIx(month time.Time, bytes int64) IndexInfo {
	return IndexInfo{Name: MonthlyIndexName("signalith", Audit, month), Bytes: bytes, Docs: 10, Segments: 4, Copies: 1, UUID: "u-" + month.Format("200601")}
}

func TestParseMonthlyIndex(t *testing.T) {
	cat, day, ok := ParseIndex("signalith", "signalith_audit-2026.07")
	if !ok || cat != Audit || !day.Equal(time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("ParseIndex(signalith_audit-2026.07) = %q %v %v", cat, day, ok)
	}
	if got := MonthlyIndexName("signalith", Audit, time.Date(2026, 7, 31, 23, 0, 0, 0, time.UTC)); got != "signalith_audit-2026.07" {
		t.Errorf("MonthlyIndexName = %s", got)
	}
	for _, name := range []string{
		"signalith_audit-2026.13",
		"signalith_audit-2026.7",
		"signalith_audit-2026.07.01", // not monthly
		"signalith_audit",
		"signalith_findings",
		"signalith_runtime",
		"signalith_authentication-2026.07", // events are daily
		"signalith-audit-2026.07",
		"signalith_lab_audit-2026.07",
	} {
		if cat, _, ok := ParseIndex("signalith", name); ok {
			t.Errorf("ParseIndex(%s) accepted it as %s", name, cat)
		}
	}
}

func TestPlanMonthly(t *testing.T) {
	// testNow is 2026-10-12; with keep_days 100 a month is past it once its
	// last day is more than 100 days old: June (ends 06-30, 104 days) is,
	// July (ends 07-31, 73 days) is not. Signalith deletes neither: its
	// login may not, and OpenSearch's audit retention policy does.
	month := func(m time.Month) time.Time { return time.Date(2026, m, 1, 0, 0, 0, 0, time.UTC) }
	snap := snapOf(monthIx(month(6), 100), monthIx(month(7), 100), monthIx(month(10), 100), ix("authentication", 1, 10))
	s := noGuard(withPolicy(Effective(Config{Days: 90}, Saved{}), Audit, Policy{KeepDays: 100}))
	got := byIndex(PlanIndices(snap, s))
	if d := got["signalith_audit-2026.06"]; d.Action != ActionKeep || d.Removes() || d.Category != Audit || d.Day != "2026-06-01" ||
		!strings.Contains(d.Reason, "Older than 100 days") || !strings.Contains(d.Reason, "never deletes audit records") {
		t.Errorf("June: %+v", d)
	}
	if d := got["signalith_audit-2026.07"]; d.Action != ActionKeep {
		t.Errorf("July: %+v", d)
	}
	if d := got["signalith_audit-2026.10"]; d.Action != ActionKeep || d.Reason != "This month's records" {
		t.Errorf("October: %+v", d)
	}

	// Archived, and kept, when the policy archives; once the archive
	// holds it, only kept.
	s = withPolicy(s, Audit, Policy{KeepDays: 100, Archive: true})
	if d := byIndex(PlanIndices(snap, s))["signalith_audit-2026.06"]; d.Action != ActionArchive || !d.ArchiveOnly {
		t.Errorf("June with archive: %+v", d)
	}
	if sum := Summarize(PlanIndices(snap, s).Steps(), nil); sum.ArchiveOnlyDays != 1 || sum.DeleteDays != 0 || sum.DeletesData() {
		t.Errorf("summary %+v", sum)
	}
	archived := snap
	archived.Archives = map[string][]Manifest{"signalith_audit-2026.06": {{Index: "signalith_audit-2026.06", IndexUUID: "u-202606", Docs: 10}}}
	if d := byIndex(PlanIndices(archived, s))["signalith_audit-2026.06"]; d.Action != ActionKeep || !strings.Contains(d.Reason, "already archived") {
		t.Errorf("June archived: %+v", d)
	}

	// The default keeps 400 days; neither the guard nor compaction touches
	// a month.
	s = Effective(Config{Days: 90, Default: &Policy{KeepDays: 90, CompactAfterDays: 2}}, Saved{})
	full := snap
	full.Disk = &Disk{Node: "n", Total: 1000, Available: 10}
	for name, d := range byIndex(PlanIndices(full, s)) {
		if d.Category == Audit && d.Action != ActionKeep {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if p, src := s.For(Audit); p.KeepDays != DefaultAuditKeepDays || src != SourceDefault {
		t.Errorf("default audit policy = %+v %s", p, src)
	}
}

func TestMonthlyPolicyProblems(t *testing.T) {
	if p := (Policy{KeepDays: 30, Archive: true}).Problems(KindMonthly); len(p) != 0 {
		t.Errorf("keep_days and archive: %v", p)
	}
	if p := (Policy{KeepDays: 30, MaxSizeGB: 1, CompactAfterDays: 2}).Problems(KindMonthly); len(p) != 2 {
		t.Errorf("size cap and compaction: %v", p)
	}
}

func TestApplyRefusesTheCurrentMonth(t *testing.T) {
	f := newFixture(t, Config{})
	d := Decision{Index: MonthlyIndexName("signalith", Audit, f.m.now()), Category: Audit,
		Day: time.Date(f.m.now().Year(), f.m.now().Month(), 1, 0, 0, 0, 0, time.UTC).Format(time.DateOnly), Action: ActionDelete}
	if act := f.m.apply(t.Context(), d, startOfDay(f.m.now())); act.Error == "" {
		t.Errorf("deleted the current month: %+v", act)
	}
}

func TestRunArchivesOldMonths(t *testing.T) {
	f := newFixture(t, Config{})
	old := MonthlyIndexName("signalith", Audit, time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
	cur := MonthlyIndexName("signalith", Audit, testNow)
	f.mem.AddIndex(old, 100, testDocs(3)...)
	f.mem.AddIndex(cur, 100, testDocs(3)...)
	if err := f.m.SetPolicy(Audit, &Policy{KeepDays: DefaultAuditKeepDays, Archive: true}); err != nil {
		t.Fatal(err)
	}
	run, err := f.m.Run(t.Context(), TriggerManual, "")
	if err != nil {
		t.Fatal(err)
	}
	// Archived and kept: OpenSearch's audit retention policy deletes it.
	if run.Archived != 1 || run.Deleted != 0 || !f.exists(old) || !f.exists(cur) {
		t.Fatalf("run = %+v, old there %v, current there %v", run, f.exists(old), f.exists(cur))
	}
	// The next run has nothing to do; a record that arrives later makes
	// it archive the month again.
	if run, err := f.m.Run(t.Context(), TriggerManual, ""); err != nil || run.Archived != 0 || !f.exists(old) {
		t.Fatalf("second run = %+v, %v", run, err)
	}
	list, _, err := f.m.Archive.List()
	if err != nil || len(list) != 1 || list[0].Index != old || list[0].Category != Audit || list[0].Day != "2025-06-01" {
		t.Fatalf("archives = %+v, %v", list, err)
	}
}

// OpenSearch's audit retention policy deletes months of audit records:
// a month past the shorter of its keep_days and the policy's here is
// archived first, and the plan says when the two disagree or there is no
// policy.
func TestPlanAuditISM(t *testing.T) {
	month := func(m time.Month) time.Time { return time.Date(2026, m, 1, 0, 0, 0, 0, time.UTC) }
	snap := snapOf(monthIx(month(6), 100), monthIx(month(9), 100))
	s := noGuard(withPolicy(Effective(Config{Days: 90}, Saved{}), Audit, Policy{KeepDays: 400, Archive: true}))
	note := func(p *Plan, want string) {
		t.Helper()
		if !strings.Contains(strings.Join(p.Notes, "\n"), want) {
			t.Errorf("notes %q, want %q", p.Notes, want)
		}
	}
	// No policy: kept, and said.
	snap.AuditISM = &AuditISM{}
	p := PlanIndices(snap, s)
	note(p, "OpenSearch has no audit retention policy")
	// A shorter policy in OpenSearch: archived by it, and said.
	snap.AuditISM = &AuditISM{Found: true, Ours: true, KeepDays: 100}
	p = PlanIndices(snap, s)
	if d := byIndex(p)["signalith_audit-2026.06"]; d.Action != ActionArchive || !d.ArchiveOnly {
		t.Errorf("June: %+v", d)
	}
	if d := byIndex(p)["signalith_audit-2026.09"]; d.Action != ActionKeep {
		t.Errorf("September: %+v", d)
	}
	note(p, "keeps audit records for 100 days, and the Audit records policy here for 400 days")
	// The same: nothing to say.
	snap.AuditISM = &AuditISM{Found: true, Ours: true, KeepDays: 400}
	if p := PlanIndices(snap, s); len(p.Notes) != 0 {
		t.Errorf("notes %q", p.Notes)
	}
	// Changed by hand.
	snap.AuditISM = &AuditISM{Found: true}
	note(PlanIndices(snap, s), "changed outside Signalith")
}

// Signalith never deletes a month of audit records, whatever a decision
// says.
func TestApplyRefusesToDeleteAuditRecords(t *testing.T) {
	f := newFixture(t, Config{})
	old := MonthlyIndexName("signalith", Audit, time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
	f.mem.AddIndex(old, 100, testDocs(3)...)
	for _, a := range []string{ActionDelete, ActionArchive} {
		d := Decision{Index: old, Category: Audit, Day: "2025-06-01", Action: a}
		if act := f.m.apply(context.Background(), d, startOfDay(f.m.now())); !strings.Contains(act.Error, "never deletes audit records") || !f.exists(old) {
			t.Errorf("%s: %+v", a, act)
		}
	}
}

// A month of audit records comes back from the archive through
// CreateRestored (the audit login, with its mark) when the cluster has
// it, without a write block to lift.
func TestRestoreAuditMonth(t *testing.T) {
	f := newFixture(t, Config{})
	old := MonthlyIndexName("signalith", Audit, time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
	f.mem.AddIndex(old, 100, testDocs(3)...)
	if err := f.m.SetPolicy(Audit, &Policy{KeepDays: DefaultAuditKeepDays, Archive: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Run(t.Context(), TriggerManual, ""); err != nil {
		t.Fatal(err)
	}
	list, _, err := f.m.Archive.List()
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	f.mem.DeleteIndex(context.Background(), old) // as OpenSearch's policy does
	rc := &restoredCreator{Memory: f.mem}
	f.m.Cluster = rc
	f.mem.Calls = nil
	n, err := f.m.RestoreArchive(context.Background(), list[0], "2026-12-01", nil)
	if err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if rc.created != old || !f.exists(old) || rc.blocks != 0 {
		t.Errorf("created %q, write blocks changed %d times", rc.created, rc.blocks)
	}
	if ixs, _ := f.mem.Indices(context.Background(), old); len(ixs) != 1 || ixs[0].RestoredUntil != "2026-12-01" {
		t.Errorf("restored mark %+v", ixs)
	}
}

type restoredCreator struct {
	*Memory
	created string
	blocks  int
}

func (r *restoredCreator) BlockWrites(ctx context.Context, index string, block bool) error {
	r.blocks++
	return r.Memory.BlockWrites(ctx, index, block)
}

func (r *restoredCreator) CreateRestored(ctx context.Context, index, until string, from []string) error {
	r.created = index
	if err := r.Memory.CreateIndex(ctx, index); err != nil {
		return err
	}
	return r.Memory.MarkRestored(ctx, index, until, from)
}
