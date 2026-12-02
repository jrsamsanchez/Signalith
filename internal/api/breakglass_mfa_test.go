// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/config"
)

// While the shared users cannot be written, two-step sign-in cannot be
// set up, so an admin who must set it up is not held to that: the
// break-glass password still gets the built-in admin in to fix things
// (SH-05 follow-up).
func TestBreakGlassNotHeldToSetUp(t *testing.T) {
	c := newMemberCluster(t, func(s *Server) { s.Config.Auth.MFARequired = "admins" })
	h, err := config.HashPassword("local-break-glass")
	if err != nil {
		t.Fatal(err)
	}
	c.a.localHash.Store(&h)
	c.a.shared.paused.Store(true)
	c.a.degraded.Store(true)
	ck, code := c.a.signIn("admin", "local-break-glass")
	if ck == nil {
		t.Fatalf("the -local password while degraded: %d", code)
	}
	if code, out, _ := c.a.call("GET", "/api/users", "", ck, nil); code != http.StatusOK {
		t.Errorf("an admin page with the break-glass session: %d %v", code, out)
	}
	c.a.shared.paused.Store(false)
	c.a.degraded.Store(false)
	if p := c.a.srv.principalFor("admin"); p == nil || !p.MustSetupMFA {
		t.Errorf("once the shared users work again, the built-in admin must set it up: %+v", p)
	}
}
