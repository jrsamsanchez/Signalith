// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"testing"

	"github.com/jrsamsanchez/signalith/internal/query"
)

// From pages a plain event search, within OpenSearch's depth, and is
// ignored when commands follow the search.
func TestFromPagesPlainEventSearches(t *testing.T) {
	e := &Engine{}
	for _, c := range []struct {
		q    string
		from int
		want any
	}{
		{"marker=x", 200, 200},
		{"marker=x", 20000, MaxFromEvents - 100},
		{"marker=x", 0, nil},
		{"marker=x | head 5", 200, nil},
	} {
		q, err := query.Parse(c.q)
		if err != nil {
			t.Fatal(err)
		}
		q.From = c.from
		p, err := e.Compile(q)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Body["from"]; got != c.want {
			t.Errorf("%q from %d: body from %v, want %v", c.q, c.from, got, c.want)
		}
	}
}
