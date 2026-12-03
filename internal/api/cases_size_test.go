// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/cases"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// TestCaseSizeLimit fills a case with long notes until it reaches its
// size limit: the next note is refused with 413 and a clear message, and
// removing a note still works (WF3-06).
func TestCaseSizeLimit(t *testing.T) {
	ts, _ := newTestServerWith(t, nil)
	code, out := do(t, ts, "POST", "/api/cases", `{"title":"Big one","severity":"low"}`, true)
	if code != 201 {
		t.Fatalf("create = %d %v", code, out)
	}
	id := out["case"].(map[string]any)["id"].(string)
	note, _ := json.Marshal(map[string]string{"kind": "note", "text": strings.Repeat("x", cases.MaxTextLen)})
	var first string
	for i := 0; ; i++ {
		code, out = do(t, ts, "POST", "/api/cases/"+id+"/entries", string(note), true)
		if code == 413 {
			break
		}
		if code != 201 || i > cases.MaxBytes/cases.MaxTextLen+5 {
			t.Fatalf("note %d = %d %v", i, code, out)
		}
		if first == "" {
			first = out["entry"].(map[string]any)["id"].(string)
		}
	}
	if out["code"] != "case_too_big" || !strings.Contains(out["error"].(string), "size limit") {
		t.Errorf("refusal = %v", out)
	}
	// A full case can still be closed: that adds nothing to the timeline.
	if code, out := do(t, ts, "PATCH", "/api/cases/"+id, `{"status":"resolved","resolution":"Contained; see the notes","owner":"admin","expect":{"status":"new","resolution":"","owner":""}}`, true); code != 200 {
		t.Errorf("close at the limit = %d %v", code, out)
	}
	// A long note in the same change is still refused.
	closing, _ := json.Marshal(map[string]any{"status": "closed", "comment": strings.Repeat("y", cases.MaxTextLen), "expect": map[string]string{"status": "resolved"}})
	if code, _ := do(t, ts, "PATCH", "/api/cases/"+id, string(closing), true); code != 413 {
		t.Errorf("close with a note at the limit = %d", code)
	}
	if code, out := do(t, ts, "DELETE", "/api/cases/"+id+"/entries/"+first, "", true); code != 200 {
		t.Errorf("remove at the limit = %d %v", code, out)
	}
}

// TestBusyOpenSearchIsRetryable maps OpenSearch out of memory (429) to a
// 503 with Retry-After instead of a 502.
func TestBusyOpenSearchIsRetryable(t *testing.T) {
	w := httptest.NewRecorder()
	writeCaseError(w, &store.Error{Status: http.StatusTooManyRequests, Body: `{"error":{"type":"circuit_breaking_exception"}}`})
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Errorf("busy = %d %q", w.Code, w.Header().Get("Retry-After"))
	}
}
