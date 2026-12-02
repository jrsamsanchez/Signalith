// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// The hourly check reports records removed once they are found missing in
// two checks in a row, and only once while they stay missing (SH-04).
func TestHourlyAuditCheckReportsRemovals(t *testing.T) {
	fake := ostest.New(t)
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", dir)
	c := config.Default()
	c.OpenSearch.URL = fake.URL
	c.Lookups.Dir = filepath.Join(dir, "lookups")
	cl := store.New(store.Config{URL: fake.URL})
	prefix := c.OpenSearch.IndexPrefix
	sink := audit.NewSink(audit.SinkOptions{Dir: filepath.Join(dir, "spool"), NodeID: "n1", Server: "a", Client: cl, Prefix: prefix})
	start := time.Now().Add(-2 * time.Hour)
	for i := range 5 {
		sink.Add(audit.Event{Time: start.Add(time.Duration(i) * time.Minute), Message: "x.y: record", Fields: map[string]string{"i": strings.Repeat("a", i)}})
	}
	if err := sink.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	res, err := cl.Search(context.Background(), audit.Pattern(prefix), map[string]any{"query": map[string]any{"term": map[string]any{"seq": 3}}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	var page struct {
		Hits struct {
			Hits []struct {
				Index string `json:"_index"`
				ID    string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(b, &page); err != nil || len(page.Hits.Hits) != 1 {
		t.Fatalf("record 3: %v %s", err, b)
	}
	h := page.Hits.Hits[0]
	if err := cl.Do(context.Background(), "DELETE", "/"+h.Index+"/_doc/"+h.ID, nil, nil); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	st := &auditCheckState{}
	tampers := func() int { return strings.Count(logs.String(), "audit.tamper:") }
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, time.Now())
	if n := tampers(); n != 0 {
		t.Fatalf("reported after one check: %s", logs.String())
	}
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, time.Now())
	if n := tampers(); n != 1 || !strings.Contains(logs.String(), "removed=1") || !strings.Contains(logs.String(), "audit=true") {
		t.Fatalf("after two checks: %s", logs.String())
	}
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, time.Now())
	if n := tampers(); n != 1 {
		t.Fatalf("reported again: %s", logs.String())
	}
}
