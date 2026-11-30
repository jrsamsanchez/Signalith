// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cases"
	"github.com/jrsamsanchez/signalith/internal/findings"
)

// TestStaleSavesAreRefused saves from a page opened before a teammate's
// change: the change it was based on no longer holds, so nothing is
// overwritten and the answer names the field (WF3-01).
func TestStaleSavesAreRefused(t *testing.T) {
	var fs *findings.Memory
	var cs cases.Store
	ts, _ := newTestServerWith(t, func(s *Server) { fs = s.Findings.(*findings.Memory); cs = s.Cases })
	ctx := context.Background()
	now := time.Now().UTC()

	code, out := do(t, ts, "POST", "/api/cases", `{"title":"Phish wave","severity":"medium","description":"initial"}`, true)
	if code != 201 {
		t.Fatalf("create = %d %v", code, out)
	}
	id := out["case"].(map[string]any)["id"].(string)
	// A teammate escalates and adds to the description.
	if code, out := do(t, ts, "PATCH", "/api/cases/"+id, `{"severity":"critical","description":"initial\nBob: C2 to 203.0.113.9","expect":{"severity":"medium","description":"initial"}}`, true); code != 200 {
		t.Fatalf("first save = %d %v", code, out)
	}
	// The stale page sends its own description, based on what it showed.
	code, out = do(t, ts, "PATCH", "/api/cases/"+id, `{"description":"initial\nAlice: 3 emails","expect":{"description":"initial"}}`, true)
	if code != 412 || out["code"] != "stale" || out["field"] != "description" || out["by"] != "admin" {
		t.Fatalf("stale save = %d %v", code, out)
	}
	// A save of another field, based on what is still true, goes through.
	if code, out := do(t, ts, "PATCH", "/api/cases/"+id, `{"owner":"admin","expect":{"owner":""}}`, true); code != 200 {
		t.Fatalf("other field = %d %v", code, out)
	}
	c, _ := cs.Get(ctx, id)
	if c.Severity != "critical" || c.Description != "initial\nBob: C2 to 203.0.113.9" || c.Owner != "admin" {
		t.Errorf("case = %s %q %s", c.Severity, c.Description, c.Owner)
	}
	// The overwritten text is kept in history.
	var prev string
	for _, h := range c.History {
		if h.Field == "description" {
			prev = h.Previous
		}
	}
	if prev != "initial" {
		t.Errorf("previous description = %q", prev)
	}
	if code, _ := do(t, ts, "PATCH", "/api/cases/"+id, `{"expect":{"entries":"x"}}`, true); code != 400 {
		t.Errorf("unknown expect field = %d", code)
	}

	if err := fs.Create(ctx, &findings.Finding{ID: "f1", Title: "t", Severity: "medium", Status: findings.StatusNew, Created: now, Updated: now}); err != nil {
		t.Fatal(err)
	}
	if code, out := do(t, ts, "PATCH", "/api/findings/f1", `{"severity":"critical","status":"in_progress","expect":{"severity":"medium","status":"new"}}`, true); code != 200 {
		t.Fatalf("finding save = %d %v", code, out)
	}
	code, out = do(t, ts, "PATCH", "/api/findings/f1", `{"status":"closed","severity":"medium","disposition":"benign_true_positive","expect":{"status":"new","severity":"medium","disposition":""}}`, true)
	if code != 412 || out["code"] != "stale" {
		t.Fatalf("stale finding save = %d %v", code, out)
	}
	if f, _ := fs.Get(ctx, "f1"); f.Severity != "critical" || f.Status != findings.StatusInProgress {
		t.Errorf("finding = %s %s", f.Severity, f.Status)
	}
}
