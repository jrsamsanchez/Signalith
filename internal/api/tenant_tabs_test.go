// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/tenants"
	"github.com/jrsamsanchez/signalith/internal/users"
)

// callTenant is call with the header a page sends naming its tenant.
func callTenant(t *testing.T, ts *httptest.Server, method, path, body, tenant string, c *http.Cookie) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	req.AddCookie(c)
	req.Header.Set(tenantHeader, tenant)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// TestStaleTabIsRefusedAfterASwitch: a page still showing the default
// tenant after a switch to acme in another tab neither reads nor writes
// acme's data (WF3-02).
func TestStaleTabIsRefusedAfterASwitch(t *testing.T) {
	ts, _ := newTestServerWith(t, func(s *Server) {
		reg, err := tenants.Open(tenants.File(t.TempDir()))
		if err != nil {
			t.Fatal(err)
		}
		reg.Add("acme", "Acme", "test", time.Now())
		s.Tenants = reg
		s.Users = users.NewMemory()
		s.Users.Create(context.Background(), users.NewUser{Username: "pat", Role: users.Analyst, AllTenants: true, Password: "role-password-long"})
	})
	_, _, cookie := login(t, ts, "pat", "role-password-long")
	if code, _ := callTenant(t, ts, "GET", "/api/cases", "", tenants.Default, cookie); code != 200 {
		t.Fatalf("same tenant = %d", code)
	}
	// The other tab switches; the switch itself is never refused.
	if code, body := callTenant(t, ts, "POST", "/api/tenants/switch", `{"tenant":"acme"}`, tenants.Default, cookie); code != 200 {
		t.Fatalf("switch = %d %v", code, body)
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/api/cases", ""},
		{"POST", "/api/cases", `{"title":"DEFAULT-CUSTOMER: CFO mailbox"}`},
	} {
		code, body := callTenant(t, ts, r.method, r.path, r.body, tenants.Default, cookie)
		if code != http.StatusConflict || body["code"] != "tenant_changed" || body["active"] != "acme" {
			t.Errorf("%s %s from the stale tab = %d %v", r.method, r.path, code, body)
		}
	}
	// The user's own routes (sign out, api/me) still work from it.
	if code, me := callTenant(t, ts, "GET", "/api/me", "", tenants.Default, cookie); code != 200 || me["active_tenant"] != "acme" {
		t.Errorf("me from the stale tab = %d %v", code, me)
	}
	// A page loaded for acme is not refused for that reason.
	if code, body := callTenant(t, ts, "GET", "/api/cases", "", "acme", cookie); body["code"] == "tenant_changed" {
		t.Errorf("fresh tab = %d %v", code, body)
	}

	// A request without the header, as from a script holding the cookie,
	// still reads, but changes nothing in acme: it is refused with 428
	// naming the header and the tenant. With the header, it goes through
	// (to the 503 this test server, which runs no tenants, answers).
	if code, body := callTenant(t, ts, "GET", "/api/cases", "", "", cookie); code == http.StatusPreconditionRequired || body["code"] == "tenant_changed" {
		t.Errorf("read without the header = %d %v", code, body)
	}
	code, body := callTenant(t, ts, "POST", "/api/cases", `{"title":"Which customer?"}`, "", cookie)
	if msg, _ := body["error"].(string); code != http.StatusPreconditionRequired || body["code"] != "tenant_header_required" ||
		body["active"] != "acme" || !strings.Contains(msg, tenantHeader) || !strings.Contains(msg, `"acme"`) {
		t.Errorf("write without the header = %d %v", code, body)
	}
	if code, body := callTenant(t, ts, "POST", "/api/cases", `{"title":"Acme: CFO mailbox"}`, "acme", cookie); code == http.StatusPreconditionRequired || body["code"] == "tenant_changed" {
		t.Errorf("write with the header = %d %v", code, body)
	}
	// Back in the default tenant, no header is needed.
	if code, body := callTenant(t, ts, "POST", "/api/tenants/switch", `{"tenant":"default"}`, "acme", cookie); code != 200 {
		t.Fatalf("switch back = %d %v", code, body)
	}
	if code, body := callTenant(t, ts, "POST", "/api/cases", `{"title":"Ours"}`, "", cookie); code != http.StatusCreated {
		t.Errorf("write in the default tenant without the header = %d %v", code, body)
	}
}
