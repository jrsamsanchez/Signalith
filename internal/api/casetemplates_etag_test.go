// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"testing"
)

// Two admins editing the case templates at once: the second save, based
// on the list before the first, is refused instead of undoing it (WF3-08).
func TestCaseTemplatesSaveIsRefusedWhenStale(t *testing.T) {
	ts, _ := newTestServer(t)
	_, out := do(t, ts, "GET", "/api/case-templates", "", true)
	opened, _ := out["etag"].(string)
	if opened == "" {
		t.Fatalf("no etag: %v", out)
	}

	code, out := doIf(t, ts, "PUT", "/api/case-templates", `{"templates":[{"id":"ot","name":"OT incident"}]}`, opened)
	if code != http.StatusOK {
		t.Fatalf("first save: %d %v", code, out)
	}
	saved, _ := out["etag"].(string)
	if saved == "" || saved == opened {
		t.Fatalf("etag after save %q (was %q)", saved, opened)
	}
	_, out = do(t, ts, "GET", "/api/case-templates", "", true)
	if out["etag"] != saved {
		t.Errorf("GET etag %v, save answered %q", out["etag"], saved)
	}

	// The other admin opened the list before that save.
	code, out = doIf(t, ts, "PUT", "/api/case-templates", `{"templates":[{"id":"ics","name":"ICS event"}]}`, opened)
	if code != http.StatusPreconditionFailed || out["code"] != "stale" {
		t.Fatalf("stale save: %d %v", code, out)
	}
	_, out = do(t, ts, "GET", "/api/case-templates", "", true)
	list := out["templates"].([]any)
	if last := list[len(list)-1].(map[string]any); last["id"] != "ot" {
		t.Errorf("the stale save changed the list: %v", list)
	}

	// A script that sends no If-Match replaces the list, as before.
	if code, out := do(t, ts, "PUT", "/api/case-templates", `{"templates":[]}`, true); code != http.StatusOK {
		t.Errorf("save without If-Match: %d %v", code, out)
	}
}
