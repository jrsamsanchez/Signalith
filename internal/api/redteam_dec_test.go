// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/assistant"
	"github.com/jrsamsanchez/signalith/internal/cases"
	"github.com/jrsamsanchez/signalith/internal/clusterjoin"
	"github.com/jrsamsanchez/signalith/internal/tenants"
	"github.com/jrsamsanchez/signalith/internal/users"
)

// AUTH-01: refused cluster joins and withdrawals, which need no sign-in,
// are written to the audit log within a budget for each client, also
// when the body is not a request and when the limiter refuses.
func TestRefusedJoinsHaveAnAuditBudget(t *testing.T) {
	var tap auditTap
	j := &fakeJoin{answer: func(*clusterjoin.Request) (string, error) {
		return "", &clusterjoin.RefusedError{Reason: errors.New("no such token")}
	}}
	_, s := newJoinServer(t, j, false)
	s.Log = tap.logger(t)
	h := s.Handler()
	post := func(path, body string) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.RemoteAddr = "203.0.113.7:4444"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	for range 300 {
		if c := post("/api/cluster/join", "x"); c != http.StatusForbidden {
			t.Fatalf("malformed join: %d", c)
		}
	}
	for range 300 {
		post("/api/cluster/join", `{"token_id":"nope"}`)
		post("/api/cluster/join/withdraw", "x")
	}
	joins, _ := tap.count("cluster.join refused")
	withdrawals, _ := tap.count("cluster.join withdrawal refused")
	// One client: joinFailsPerClient a minute, plus the refusal that
	// started the lock, which is always written.
	if joins+withdrawals > joinFailsPerClient+1 || joins == 0 {
		t.Errorf("one client wrote %d join and %d withdrawal refusals to the audit log", joins, withdrawals)
	}
}

// AUTH-02: a provider analyst works in the default tenant only, unless a
// provider admin granted them every tenant; viewers and analysts without
// the grant do not learn which tenants there are.
func TestSwitchingTenantsNeedsAGrant(t *testing.T) {
	reg, _ := tenants.Open(tenants.File(t.TempDir()))
	reg.Add("private1", "Tester One", "sam", time.Now())
	store := users.NewMemory()
	for _, u := range []users.NewUser{
		{Username: "owner@private1", Role: users.Admin, Tenant: "private1"},
		{Username: "vic", Role: users.Viewer},
		{Username: "pat", Role: users.Analyst},
	} {
		u.Password = "role-password-long"
		if _, err := store.Create(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Create(context.Background(), users.NewUser{Username: "bad", Role: users.Analyst, Tenant: "private1",
		AllTenants: true, Password: "role-password-long"}); err == nil {
		t.Error("a tenant user was given every tenant")
	}
	var priv *Server
	newTestServerWith(t, func(s *Server) { priv = s; s.Tenants, s.Users, s.TenantID = reg, store, "private1" })
	var tap auditTap
	ts, _ := newTestServerWith(t, func(s *Server) {
		s.Tenants, s.Users = reg, store
		s.TenantRuntime = oneTenant{priv}
		s.Log = tap.logger(t)
	})
	priv.Cases.Create(context.Background(), &cases.Case{ID: "c-private", Title: "private"})

	onlyDefault := func(who string) {
		t.Helper()
		code, body := doAs(t, ts, who, "role-password-long", "GET", "/api/tenants", "")
		if list, _ := body["tenants"].([]any); code != 200 || len(list) != 1 || body["enabled"] != false {
			t.Errorf("%s lists tenants: %d %v", who, code, body)
		}
	}
	onlyDefault("vic")
	onlyDefault("pat")

	_, _, cookie := login(t, ts, "pat", "role-password-long")
	if code, body, _ := call(t, ts, "POST", "/api/tenants/switch", `{"tenant":"private1"}`, "", "", cookie); code != http.StatusForbidden || body["code"] != "no_tenant_access" {
		t.Fatalf("an analyst with no grant switched: %d %v", code, body)
	}
	if code, _ := callTenant(t, ts, "GET", "/api/cases", "", "private1", cookie); code == 200 {
		t.Error("an analyst with no grant read the tenant's cases")
	}

	// A tenant's admin cannot grant it.
	if code, _, oc := login(t, ts, "owner@private1", "role-password-long"); code != 200 {
		t.Fatalf("tenant admin sign-in: %d", code)
	} else if code, _, _ := call(t, ts, "PUT", "/api/users/pat", `{"all_tenants":true}`, "", "", oc); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("a tenant's admin granting every tenant: %d", code)
	}
	if u, _ := store.Get("pat"); u.AllTenants {
		t.Fatal("a tenant's admin granted every tenant")
	}
	// Only analysts get the grant.
	if code, _ := doAs(t, ts, "admin", "s3cret-pass", "PUT", "/api/users/vic", `{"all_tenants":true}`); code == 200 {
		t.Error("a viewer was granted every tenant")
	}
	// The provider's admin can, and it is audited.
	code, body := doAs(t, ts, "admin", "s3cret-pass", "PUT", "/api/users/pat", `{"all_tenants":true}`)
	if code != 200 || body["user"].(map[string]any)["all_tenants"] != true {
		t.Fatalf("grant: %d %v", code, body)
	}
	if n, _ := tap.count("user tenant access granted: may work in every tenant"); n != 1 {
		t.Errorf("the grant wrote %d audit records", n)
	}
	if code, _, _ := call(t, ts, "POST", "/api/tenants/switch", `{"tenant":"private1"}`, "", "", cookie); code != 200 {
		t.Fatalf("an analyst with the grant could not switch: %d", code)
	}
	if code, body := doAs(t, ts, "pat", "role-password-long", "GET", "/api/tenants", ""); code != 200 || len(body["tenants"].([]any)) != 2 {
		t.Errorf("an analyst with the grant lists %v", body)
	}
	// A role change takes the grant back.
	admin := users.Admin
	if _, err := store.Update(context.Background(), "pat", users.Change{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	analyst := users.Analyst
	if u, err := store.Update(context.Background(), "pat", users.Change{Role: &analyst}); err != nil || u.AllTenants {
		t.Fatalf("the grant outlived a role change: %v %v", u.AllTenants, err)
	}
	viewer := users.Viewer
	if _, err := store.Update(context.Background(), "pat", users.Change{Role: &viewer, AllTenants: &[]bool{true}[0]}); err == nil {
		t.Error("a role change and a grant in one request were accepted")
	}
	if _, err := store.Update(context.Background(), "pat", users.Change{AllTenants: &[]bool{true}[0]}); err != nil {
		t.Fatal(err)
	}
	// Taken back: the session is back in the default tenant.
	if code, _ := doAs(t, ts, "admin", "s3cret-pass", "PUT", "/api/users/pat", `{"all_tenants":false}`); code != 200 {
		t.Fatalf("take back: %d", code)
	}
	if code, body, _ := call(t, ts, "GET", "/api/cases", "", "", "", cookie); code == 200 {
		if list, _ := body["cases"].([]any); len(list) > 0 {
			t.Errorf("the session still reads the tenant's cases: %v", body)
		}
	}
}

// AUTH-04: a tenant's server shares the front server's password hash
// slots, and admins setting passwords take at most half of them.
func TestHashSlotsAreOnePoolPerProcess(t *testing.T) {
	front, tenant := &Server{}, &Server{}
	front.ShareHashSlots(tenant)
	for range hashSlots() {
		if _, err := front.hashSlot(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := tenant.adminHashSlot(ctx); err == nil {
		t.Fatal("a tenant's server hashed a password while the front server's slots were all taken")
	}
	admins, fresh := 0, &Server{}
	for range hashSlots() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		if _, err := fresh.adminHashSlot(ctx); err == nil {
			admins++
		}
		cancel()
	}
	if admins != max(1, hashSlots()/2) {
		t.Errorf("admins took %d of %d slots", admins, hashSlots())
	}
	if _, err := fresh.hashSlot(context.Background()); err != nil {
		t.Errorf("sign-ins found no slot left: %v", err)
	}
}

// LAB-01: a viewer learns whether AI is on, not which model; an analyst,
// who may use it, sees its name.
func TestViewersDoNotSeeTheAIModel(t *testing.T) {
	store := users.NewMemory()
	for _, u := range []users.NewUser{{Username: "vic", Role: users.Viewer}, {Username: "pat", Role: users.Analyst}} {
		u.Password = "role-password-long"
		if _, err := store.Create(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	ts, _ := newTestServerWith(t, func(s *Server) {
		s.Users = store
		s.Assistant = assistant.New(assistant.Anthropic, "http://127.0.0.1:1", "", "k")
	})
	code, body := doAs(t, ts, "vic", "role-password-long", "GET", "/api/ask", "")
	if _, named := body["ai_model"]; code != 200 || body["ai_available"] != true || named {
		t.Errorf("viewer: %d %v", code, body)
	}
	code, body = doAs(t, ts, "pat", "role-password-long", "GET", "/api/ask", "")
	if code != 200 || body["ai_model"] == nil {
		t.Errorf("analyst: %d %v", code, body)
	}
}
