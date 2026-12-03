// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/search"
)

// A stretch of degraded runs is written to the audit log when it starts,
// when its reason changes and hourly, and stays shown for a day.
func TestDegradedStretch(t *testing.T) {
	now := time.Now()
	var d Degraded
	if !d.note(now, "a") || d.Count != 1 || !d.Since.Equal(now) {
		t.Fatalf("first run: %+v", d)
	}
	if d.note(now.Add(time.Minute), "a") || d.Count != 2 {
		t.Errorf("same stretch logged again: %+v", d)
	}
	if !d.note(now.Add(2*time.Minute), "b") {
		t.Error("new reason not logged")
	}
	if !d.note(now.Add(2*time.Minute+auditEvery), "b") {
		t.Error("not logged after an hour")
	}
	d.end()
	if !d.Ended || !d.Recent(now.Add(3*time.Hour)) || d.Recent(now.Add(26*time.Hour)) {
		t.Errorf("ended: %+v", d)
	}
	if !d.note(now.Add(4*time.Hour), "b") || d.Count != 1 || d.Ended {
		t.Errorf("a new stretch: %+v", d)
	}
	// A rule that flips between full and partial runs: the floor keeps
	// the restarted stretch from logging again within the hour.
	d.end()
	if d.note(now.Add(4*time.Hour+time.Minute), "b") || d.Count != 1 {
		t.Errorf("a quick restart logged again: %+v", d)
	}
	d.end()
	if !d.note(now.Add(4*time.Hour+2*time.Minute), "c") {
		t.Error("a restart with a new reason not logged")
	}
	d.end()
	if !d.note(now.Add(5*time.Hour+2*time.Minute), "c") {
		t.Error("a restart an hour later not logged")
	}
	var none *Degraded
	if none.Recent(now) || (Degraded{}).ptr() != nil {
		t.Error("an empty record shows")
	}
}

// A search that failed on what its data holds is tried again before
// the slot is moved past; a query that cannot run is not.
func TestErrorKindData(t *testing.T) {
	if k := ErrorKind(&search.QueryError{Msg: "bad"}); k != ErrorQuery {
		t.Errorf("query error: %s", k)
	}
	if k := ErrorKind(errors.New("connection reset")); k != ErrorTransient {
		t.Errorf("transient: %s", k)
	}
}

// dataFailing answers every search as OpenSearch does when a sum meets a
// field stored as text on every shard of the window.
type dataFailing struct{}

func (dataFailing) Search(context.Context, string, map[string]any) (map[string]any, error) {
	return map[string]any{"_shards": map[string]any{"total": 1.0, "failed": 1.0, "failures": []any{map[string]any{
		"index": "signalith-x-2026.12.01", "reason": map[string]any{"type": "illegal_argument_exception", "reason": "Field [mixs] of type [keyword] is not supported for aggregation [sum]"},
	}}}, "hits": map[string]any{"total": map[string]any{"value": 0.0}, "hits": []any{}}}, nil
}

// A slot whose search fails on what its data holds is tried three times,
// then moved past with a GaveUp record, never silently.
func TestDataFailureIsRetriedThenRecorded(t *testing.T) {
	lib := OnlyRules(t, &Detection{ID: "aaa-sum", Title: "Sum", Query: "* | stats sum(mixs) as s | where s>10", Enabled: true, Schedule: "5m", Lookback: "5m"})
	clock := &fakeClock{t: t0}
	s := newTestScheduler(lib, &search.Engine{Store: dataFailing{}}, clock)
	s.RunDue(context.Background())
	clock.Add(5 * time.Minute)
	first := mustState(t, s, "aaa-sum").LastSlot
	for try := 1; try <= 2; try++ {
		s.RunDue(context.Background())
		st := mustState(t, s, "aaa-sum")
		if st.ErrorKind != ErrorData || st.Attempts != try || !st.LastSlot.Equal(first) || !st.GaveUp.At.IsZero() {
			t.Fatalf("try %d: %+v", try, st)
		}
	}
	s.RunDue(context.Background())
	st := mustState(t, s, "aaa-sum")
	if !st.LastSlot.After(first) || st.GaveUp.Count != 1 || !strings.Contains(st.GaveUp.Reason, "mixs") || st.Attempts != 0 {
		t.Fatalf("after three tries: %+v", st)
	}
	if rs := s.Status()["aaa-sum"]; !rs.GaveUp.Recent(clock.Now()) {
		t.Errorf("status %+v", rs.GaveUp)
	}
}
