// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"testing"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/query"
)

// The tests compile as the server does, with the template's field types.
func init() { FieldType = ingest.FieldType }

// A comparison with a number reads numbers sent as text as numbers, on a
// keyword or a field left to dynamic mapping, and stays a range query on
// fields mapped as numbers (SRCH3-06).
func TestCompareWithNumber(t *testing.T) {
	for field, script := range map[string]bool{"code": true, "status": true, "bytes": false, "dest_port": false} {
		q, err := compileExpr(&query.Compare{Field: field, Op: ">", Value: "100"})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := q["script"]; ok != script {
			t.Errorf("%s: %v", field, q)
		}
	}
	for _, c := range []struct {
		v    any
		op   string
		want bool
	}{
		{"3", ">", false}, {"99", ">", false}, {"200", ">", true}, {"1000", ">", true}, {int64(500), ">", true},
		{"100", ">=", true}, {"100", ">", false}, {"99.5", "<", true}, {[]any{"3", "404"}, ">", true},
		{"abc", ">", true}, // text compares as text, as in memory
		{nil, ">", false},
	} {
		doc := map[string]any{}
		if c.v != nil {
			doc["code"] = c.v
		}
		e := &query.Compare{Field: "code", Op: c.op, Value: "100"}
		got, err := MatchDoc(e, doc)
		if err != nil || got != c.want {
			t.Errorf("code=%v %s 100: %v %v", c.v, c.op, got, err)
		}
		row := Row{}
		if c.v != nil {
			row["code"] = c.v
		}
		if mem := (&matcher{}).eval(e, row); mem != c.want {
			t.Errorf("in memory code=%v %s 100: %v", c.v, c.op, mem)
		}
	}
}
