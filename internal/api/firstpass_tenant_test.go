// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/assistant"
)

// TestTenantQueueHasNoFirstPassFilter: the AI first pass runs only on the
// provider's own server, so only its queue offers the filter (WF3-10).
func TestTenantQueueHasNoFirstPassFilter(t *testing.T) {
	for _, tenant := range []string{"", "acme"} {
		var srv *Server
		newTestServerWith(t, func(s *Server) {
			s.Assistant = assistant.New(assistant.Anthropic, "http://127.0.0.1:1", "", "k")
			s.Config.Assistant.FirstPass = true
			s.TenantID = tenant
			srv = s
		})
		w := httptest.NewRecorder()
		srv.handleListFindings(w, httptest.NewRequest("GET", "/api/findings", nil))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code != 200 || (out["ai_first_pass"] == true) != (tenant == "") {
			t.Errorf("tenant %q: %d ai_first_pass=%v %s", tenant, w.Code, out["ai_first_pass"], w.Body.String())
		}
	}
}
