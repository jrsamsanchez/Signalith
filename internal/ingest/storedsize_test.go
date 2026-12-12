// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// DATA-05: text values are stored cut to about MaxStoredValue at any
// depth, on a character boundary, keeping both ends and a marker.
func TestCutLongValues(t *testing.T) {
	long := strings.Repeat("é", MaxStoredValue) + "PAYLOAD"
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
		if !strings.HasSuffix(s, "PAYLOAD") || !strings.Contains(s, "Signalith cut") || !strings.Contains(s, fmt.Sprintf("it was %d bytes]", len(long))) {
			t.Errorf("cut value keeps no end or marker: …%q", s[len(s)-200:])
		}
	}
	if f["short"] != "ok" || cutLongValues(map[string]any{"a": "b"}) {
		t.Error("short values changed")
	}
}

// An event with a long value is stored cut, and counted.
func TestPipelineCutsLongValues(t *testing.T) {
	fb := &fakeBulk{}
	p := &Pipeline{Store: fb, Prefix: "sig", Now: func() time.Time { return now }}
	res, err := p.IngestEvents(context.Background(), []Event{{Time: now, Fields: map[string]any{"message": strings.Repeat("a", 200_000) + "PAYLOAD"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ValuesCut != 1 || p.Stats().ValuesCut != 1 || len(fb.docs) != 1 {
		t.Fatalf("cut %d, stats %d, docs %d", res.ValuesCut, p.Stats().ValuesCut, len(fb.docs))
	}
	msg, _ := fb.docs[0].Doc["message"].(string)
	if len(msg) > MaxStoredValue || !strings.HasSuffix(msg, "PAYLOAD") {
		t.Errorf("stored message of %d bytes", len(msg))
	}
}

// Many values each just under MaxStoredValue cannot make one large event:
// past MaxStoredEvent, the long ones are cut further, each marker still
// giving the whole value's size.
func TestCutLargeEvents(t *testing.T) {
	v := strings.Repeat("x", MaxStoredValue-10)
	f := map[string]any{"short": "ok"}
	for i := range 15 {
		f[fmt.Sprintf("f%d", i)] = v
	}
	if !cutLongValues(f) {
		t.Fatal("nothing cut")
	}
	if n := textSize(f, MaxStoredValue); n > MaxStoredEvent {
		t.Errorf("event of %d bytes stored", n)
	}
	if s := f["f3"].(string); !strings.Contains(s, fmt.Sprintf("it was %d bytes", len(v))) {
		t.Errorf("marker does not give the whole value's size: %d bytes", len(s))
	}
	if f["short"] != "ok" {
		t.Error("short value changed")
	}
	// Many values each under 8 KB.
	many := map[string]any{}
	for i := range 190 {
		many[fmt.Sprintf("f%d", i)] = strings.Repeat("y", 5200)
	}
	if !cutLongValues(many) {
		t.Fatal("an event of 190 values of 5,200 bytes was not cut")
	}
	if n := textSize(many, MaxStoredValue); n > 400<<10 {
		t.Errorf("event of %d bytes stored", n)
	}
	small := map[string]any{"a": v, "b": v}
	if cutLongValues(small) || small["a"] != v {
		t.Error("an event under the cap was cut")
	}
}
