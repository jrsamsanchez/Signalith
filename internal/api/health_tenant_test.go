// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/tenants"
	"github.com/jrsamsanchez/signalith/internal/users"
)

// A tenant user's api/health says nothing about the provider's server:
// not its OpenSearch, ingest counts or banners, only the version and the
// stale time (UI-ADM-03).
func TestHealthForTenantUsers(t *testing.T) {
	ctx := context.Background()
	reg, _ := tenants.Open(tenants.File(t.TempDir()))
	reg.Add("acme", "Acme", "test", time.Now())
	people := users.NewMemory()
	for _, u := range []users.NewUser{
		{Username: "tia", Role: users.Viewer, Tenant: "acme"},
		{Username: "vera", Role: users.Viewer},
	} {
		u.Password = "role-password-long"
		people.Create(ctx, u)
	}
	var acme *Server
	newTestServerWith(t, func(s *Server) {
		acme = s
		s.Tenants, s.Users, s.TenantID = reg, people, "acme"
	})
	ts, _ := newTestServerWith(t, func(s *Server) {
		s.Tenants, s.Users = reg, people
		s.TenantRuntime = oneTenant{acme}
	})
	code, out := doAs(t, ts, "tia@acme", "role-password-long", "GET", "/api/health", "")
	if code != 200 || out["tenant"] != true || out["version"] == nil || out["stale_after_seconds"] == nil {
		t.Fatalf("tenant user: %d %v", code, out)
	}
	for _, k := range []string{"opensearch", "ingest", "syslog", "cluster_banners", "m365", "okta", "sensors"} {
		if _, ok := out[k]; ok {
			t.Errorf("a tenant user sees %s: %v", k, out[k])
		}
	}
	if code, out := doAs(t, ts, "vera", "role-password-long", "GET", "/api/health", ""); code != 200 || out["opensearch"] == nil || out["tenant"] != nil {
		t.Fatalf("provider viewer: %d %v", code, out)
	}
}
