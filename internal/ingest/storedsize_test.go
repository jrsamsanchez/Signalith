// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// DATA-05: text values are stored cut to MaxStoredValue at any depth, on
// a character boundary.
func TestCutLongValues(t *testing.T) {
	long := strings.Repeat("é", MaxStoredValue)
	f := map[string]any{
		"message": long,
		"short":   "ok",
		"list":    []any{long, int64(1)},
		"strs":    []string{long},
		"nested":  map[string]any{"x": long},
	}
	if !cutLongValues(f) {
		t.Fatal("nothing cut")
	}
	for _, v := range []any{f["message"], f["list"].([]any)[0], f["strs"].([]string)[0], f["nested"].(map[string]any)["x"]} {
		s := v.(string)
		if len(s) > MaxStoredValue || !utf8.ValidString(s) {
			t.Errorf("value of %d bytes, valid UTF-8 %v", len(s), utf8.ValidString(s))
		}
	}
	if f["short"] != "ok" || cutLongValues(map[string]any{"a": "b"}) {
		t.Error("short values changed")
	}
}
