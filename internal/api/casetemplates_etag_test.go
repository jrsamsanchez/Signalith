// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"strings"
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

	// A save without If-Match is refused with 428, naming what to send
	// (WF3-01), and the list stays as it is.
	code, out = do(t, ts, "PUT", "/api/case-templates", `{"templates":[]}`, true)
	if msg, _ := out["error"].(string); code != http.StatusPreconditionRequired || out["code"] != "if_match_required" || !strings.Contains(msg, "If-Match") {
		t.Errorf("save without If-Match: %d %v", code, out)
	}
	_, out = do(t, ts, "GET", "/api/case-templates", "", true)
	if out["etag"] != saved {
		t.Errorf("a save without If-Match changed the list: %v", out)
	}
}

// A case change through the API names the values it was based on: a
// change to a field without them is refused with 428, naming the fields,
// and a note alone needs none (WF3-01).
func TestCaseUpdateNeedsExpect(t *testing.T) {
	ts, _ := newTestServer(t)
	code, out := do(t, ts, "POST", "/api/cases", `{"title":"Phish","severity":"medium"}`, true)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["case"].(map[string]any)["id"].(string)
	code, out = do(t, ts, "PATCH", "/api/cases/"+id, `{"status":"closed","severity":"low","expect":{"severity":"medium"}}`, true)
	if msg, _ := out["error"].(string); code != http.StatusPreconditionRequired || out["code"] != "expect_required" ||
		!strings.Contains(msg, `"expect"`) || !strings.Contains(msg, "status") || fmt.Sprint(out["fields"]) != "[status]" {
		t.Fatalf("without expect: %d %v", code, out)
	}
	_, out = do(t, ts, "GET", "/api/cases/"+id, "", true)
	if c := out["case"].(map[string]any); c["status"] != "new" || c["severity"] != "medium" {
		t.Errorf("a refused change was saved: %v", c)
	}
	if code, out := do(t, ts, "PATCH", "/api/cases/"+id, `{"comment":"Reported by two users"}`, true); code != http.StatusOK {
		t.Errorf("note alone: %d %v", code, out)
	}
	if code, out := do(t, ts, "PATCH", "/api/cases/"+id, `{"status":"closed","expect":{"status":"new"}}`, true); code != http.StatusOK || out["case"].(map[string]any)["status"] != "closed" {
		t.Errorf("with expect: %d %v", code, out)
	}
}
