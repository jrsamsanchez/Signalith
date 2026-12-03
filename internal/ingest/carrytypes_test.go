// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// carryClient answers _cat/indices, the mappings of a model's days, and
// index creation, and records what it made.
type carryClient struct {
	rows    []map[string]any
	mapping string
	made    map[string]any
	exists  bool
}

func (c *carryClient) Do(_ context.Context, method, path string, body any, out any) error {
	switch {
	case strings.HasPrefix(path, "/_cat/indices/"):
		b, _ := json.Marshal(c.rows)
		return json.Unmarshal(b, out)
	case strings.Contains(path, "/_mapping"):
		return json.Unmarshal([]byte(c.mapping), out)
	case method == http.MethodPut:
		if c.exists {
			return &store.Error{Status: 400, Body: `{"error":{"type":"resource_already_exists_exception"}}`}
		}
		if c.made == nil {
			c.made = map[string]any{}
		}
		c.made[path] = body
	}
	return nil
}

// Before midnight, tomorrow's index of a model stored by day is made
// with the types of the fields senders added that today's and
// yesterday's indices agree on; known fields, fields whose type differs
// between days, text and fields only yesterday had are left out.
func TestCarryTypesToTomorrow(t *testing.T) {
	mapping := `{
	  "sig-authentication-2026.12.03": {"mappings": {"properties": {
	    "mixs": {"type": "double"}, "flag": {"type": "boolean"}, "note": {"type": "keyword"},
	    "flip": {"type": "double"}, "user": {"type": "keyword"}, "app": {"properties": {"ms": {"type": "double"}}}}}},
	  "sig-authentication-2026.12.02": {"mappings": {"properties": {
	    "mixs": {"type": "double"}, "flip": {"type": "keyword"}, "old": {"type": "double"}}}}
	}`
	rows := []map[string]any{row("sig-authentication-2026.12.03", 1, 0), row("sig-authentication-2026.12.02", 1, 0)}
	at := time.Date(2026, 12, 3, 22, 30, 0, 0, time.UTC)
	c := &carryClient{rows: rows, mapping: mapping}
	r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(c.made)
	want := `{"/sig-authentication-2026.12.04":{"mappings":{"properties":{"app":{"properties":{"ms":{"type":"double"}}},"flag":{"type":"boolean"},"mixs":{"type":"double"}}}}}`
	if string(got) != want {
		t.Errorf("made %s\nwant %s", got, want)
	}
	// Once made, not again.
	c.made = nil
	if err := r.Check(context.Background()); err != nil || c.made != nil {
		t.Errorf("made again: %v %v", c.made, err)
	}

	// Not earlier in the day, not when tomorrow's index exists, and not
	// into a new month for a model stored by month.
	for name, tc := range map[string]struct {
		at      time.Time
		rows    []map[string]any
		byMonth bool
	}{
		"midday":    {at: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC), rows: rows},
		"exists":    {at: at, rows: append(rows, row("sig-authentication-2026.12.04", 1, 0))},
		"new month": {at: time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC), rows: []map[string]any{row("sig-authentication-2026.11.30", 1, 0)}, byMonth: true},
	} {
		c := &carryClient{rows: tc.rows, mapping: mapping}
		r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return tc.at }, ByMonth: func(string) bool { return tc.byMonth }}
		if err := r.Check(context.Background()); err != nil || c.made != nil {
			t.Errorf("%s: made %v, %v", name, c.made, err)
		}
	}
	// Made meanwhile by an early event: left as it is.
	c = &carryClient{rows: rows, mapping: mapping, exists: true}
	r = &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil || !r.carried["sig-authentication-2026.12.04"] {
		t.Errorf("already made: %v %v", r.carried, err)
	}
}

// A name that holds a value in one of today's parts and fields under it
// in another is carried as neither, and makeIndex refuses such a set
// rather than failing the check.
func TestCarryTypesValueAndObject(t *testing.T) {
	mapping := `{
	  "sig-authentication-2026.12.03": {"mappings": {"properties": {"a": {"type": "double"}, "n": {"type": "double"}}}},
	  "sig-authentication-2026.12.03-2": {"mappings": {"properties": {"a": {"properties": {"b": {"type": "double"}}}}}}
	}`
	rows := []map[string]any{row("sig-authentication-2026.12.03", 1, 0), row("sig-authentication-2026.12.03-2", 1, 0)}
	at := time.Date(2026, 12, 3, 22, 30, 0, 0, time.UTC)
	c := &carryClient{rows: rows, mapping: mapping}
	r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(c.made)
	if want := `{"/sig-authentication-2026.12.04":{"mappings":{"properties":{"n":{"type":"double"}}}}}`; string(got) != want {
		t.Errorf("made %s, want %s", got, want)
	}
	for _, fields := range []map[string]string{{"a": "double", "a.b": "double"}, {"a.b": "double", "a.b.c": "boolean"}} {
		if err := r.makeIndex(context.Background(), "x", fields); err == nil {
			t.Errorf("%v: no error", fields)
		}
	}
}
