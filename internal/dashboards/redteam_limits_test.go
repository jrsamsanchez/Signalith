// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package dashboards

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/search"
)

// DATA-04: a panel's columns count toward its reply, and a result whose
// columns alone are past the cap is refused rather than sent whole.
func TestCapRowsCountsColumns(t *testing.T) {
	name := strings.Repeat("n", 1000)
	cols := make([]string, MaxPanelBytes/1000+1)
	for i := range cols {
		cols[i] = name
	}
	budget := new(atomic.Int64)
	budget.Store(MaxRunBytes)
	if err := capRows(&search.Result{Columns: cols, Rows: []search.Row{{"a": 1}}}, budget); err != errHeadTooLarge {
		t.Errorf("err = %v, want errHeadTooLarge", err)
	}
	if budget.Load() != MaxRunBytes {
		t.Errorf("a refused result took %d from the budget", MaxRunBytes-budget.Load())
	}
	res := &search.Result{Columns: cols[:2000], Rows: []search.Row{{"a": strings.Repeat("\x01", 400_000)}, {"a": "b"}}}
	if err := capRows(res, budget); err != nil {
		t.Fatal(err)
	}
	// 2 MB of columns and a row that writes out as 2.4 MB: the row is dropped.
	if len(res.Rows) != 0 || !res.Truncated {
		t.Errorf("kept %d rows, truncated %v", len(res.Rows), res.Truncated)
	}
	budget.Store(1000)
	if err := capRows(&search.Result{Columns: cols[:2]}, budget); err != errRunFull {
		t.Errorf("err = %v, want errRunFull", err)
	}
}
