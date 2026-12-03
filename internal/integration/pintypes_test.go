// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// Before midnight the next day's index is made with the number fields
// today's and yesterday's indices hold, marked as pinned; a text value
// sent first to it is then kept in the event without retyping the field,
// and another server reads the pins back (ING-07).
func TestPinnedFieldTypes(t *testing.T) {
	cl, _, prefix := setup(t)
	ctx := context.Background()
	now := time.Now().UTC()
	at := time.Date(now.Year(), now.Month(), now.Day(), 22, 30, 0, 0, time.UTC)
	day := func(d time.Time) string { return prefix + "-authentication-" + d.Format("2006.01.02") }
	today, yesterday, tomorrow := day(at), day(at.AddDate(0, 0, -1)), day(at.AddDate(0, 0, 1))
	var docs []store.IndexedDoc
	for _, ix := range []string{yesterday, today} {
		docs = append(docs, store.IndexedDoc{Index: ix, Doc: map[string]any{"@timestamp": at.Format(time.RFC3339), "xfer_ms": 12.5, "unused_ms": 3}})
	}
	if errs, err := cl.Bulk(ctx, docs); err != nil || len(errs) > 0 {
		t.Fatalf("bulk: %v %v", err, errs)
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	// unused_ms is in today's mapping but no event of today holds it.
	if err := cl.Do(ctx, http.MethodPost, "/"+today+"/_delete_by_query?refresh=true", map[string]any{"query": map[string]any{"exists": map[string]any{"field": "unused_ms"}}}, nil); err != nil {
		t.Fatal(err)
	}
	if errs, err := cl.Bulk(ctx, []store.IndexedDoc{{Index: today, Doc: map[string]any{"@timestamp": at.Format(time.RFC3339), "xfer_ms": 7}}}); err != nil || len(errs) > 0 {
		t.Fatalf("bulk: %v %v", err, errs)
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	r := &ingest.Rollover{Client: cl, Prefix: prefix, Now: func() time.Time { return at }}
	if err := r.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if p := r.Pinned(tomorrow); len(p) != 1 || p["xfer_ms"] == 0 {
		t.Fatalf("pinned %v", p)
	}
	var m map[string]struct {
		Mappings struct {
			Properties map[string]map[string]any `json:"properties"`
		} `json:"mappings"`
	}
	if err := cl.Do(ctx, http.MethodGet, "/"+tomorrow+"/_mapping", nil, &m); err != nil {
		t.Fatal(err)
	}
	props := m[tomorrow].Mappings.Properties
	if props["xfer_ms"]["type"] != "double" || props["xfer_ms"]["meta"].(map[string]any)["signalith_pinned"] != "true" || props["unused_ms"] != nil {
		t.Fatalf("mapping %v", props)
	}
	// A text value first: kept, and the field stays a number.
	if errs, err := cl.Bulk(ctx, []store.IndexedDoc{{Index: tomorrow, Doc: map[string]any{"@timestamp": at.Format(time.RFC3339), "xfer_ms": "slow"}}}); err != nil || len(errs) > 0 {
		t.Fatalf("bulk: %v %v", err, errs)
	}
	m = nil
	if err := cl.Do(ctx, http.MethodGet, "/"+tomorrow+"/_mapping", nil, &m); err != nil || m[tomorrow].Mappings.Properties["xfer_ms"]["type"] != "double" {
		t.Fatalf("retyped: %v %v", m, err)
	}
	// Another server reads the pins back.
	other := &ingest.Rollover{Client: cl, Prefix: prefix, Now: func() time.Time { return at.Add(2 * time.Hour) }}
	if err := other.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if p := other.Pinned(tomorrow); len(p) != 1 || p["xfer_ms"] == 0 {
		t.Errorf("read back %v", p)
	}
}
