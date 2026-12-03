// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/assistant"
	"github.com/jrsamsanchez/signalith/internal/findings"
)

// The searches Investigate with AI runs are audited one by one, as the
// analyst's, and the AI audit line names the client (WF3-07).
func TestInvestigateSearchesAreAudited(t *testing.T) {
	calls := 0
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		reply := `{"searches":[{"why":"logons","query":"datamodel=Authentication | stats count by src","earliest":"-24h"}]}`
		if calls > 1 {
			reply = `{"verdict":"benign","confidence":"high","summary":"Fine.","actions":[]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": reply}}}})
	}))
	defer model.Close()
	var logs logBuffer
	var srv *Server
	ts, _ := newTestServerWith(t, func(s *Server) {
		s.Config.Assistant.Investigate = true
		s.Assistant = assistant.New(assistant.OpenAI, model.URL, "m", "")
		s.Log = slog.New(slog.NewTextHandler(&logs, nil))
		srv = s
	})
	f := &findings.Finding{ID: "f1", Title: "Odd logon", DetectionID: "manual", Severity: "low", Status: "new", Created: time.Now().UTC()}
	if err := srv.Findings.Create(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/findings/f1/investigate", strings.NewReader("{}"))
	req.SetBasicAuth("admin", "s3cret-pass")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	wantAudit(t, &logs, "search.investigate_ai:", "finding=f1", "via=investigate-ai", "stats count by src", "client=")
	wantAudit(t, &logs, "finding investigated with AI", "finding=f1", "client=")
}
