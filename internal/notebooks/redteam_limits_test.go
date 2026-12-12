// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package notebooks

import (
	"strings"
	"testing"
)

// DATA-04: a kept result's columns count toward MaxResultBytes, and a
// result whose columns alone are past it is kept as an error.
func TestSnapshotCountsColumns(t *testing.T) {
	name := strings.Repeat("n", 1000)
	cols := make([]string, MaxResultBytes/1000+1)
	for i := range cols {
		cols[i] = name
	}
	r := Snapshot("table", cols, []map[string]any{{"a": "b"}}, 1, false)
	if r.Error == "" || len(r.Columns) != 0 || len(r.Rows) != 0 {
		t.Errorf("kept %d columns and %d rows, error %q", len(r.Columns), len(r.Rows), r.Error)
	}
	r = Snapshot("table", cols[:200], []map[string]any{{"a": strings.Repeat("\x01", 1000)}, {"a": "b"}}, 2, false)
	if r.Error != "" || len(r.Rows) != 2 {
		t.Errorf("a small result: %d rows, error %q", len(r.Rows), r.Error)
	}
}
