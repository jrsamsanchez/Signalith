// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/users"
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
	if !strings.Contains(c.a.logs.String(), "two-step sign-in set-up skipped") {
		t.Errorf("the skipped set-up was not audited:\n%s", c.a.logs.String())
	}
	c.a.shared.paused.Store(false)
	c.a.degraded.Store(false)
	if p := c.a.srv.principalFor("admin"); p == nil || !p.MustSetupMFA {
		t.Errorf("once the shared users work again, the built-in admin must set it up: %+v", p)
	}
}

// While writes are refused, only those who may sign in while the shared
// users are paused skip setting up two-step sign-in: a directory admin or
// an admin the copy does not hold must still set it up first.
func TestMFASetupWaivedOnlyForBreakGlass(t *testing.T) {
	c := newMemberCluster(t, func(s *Server) { s.Config.Auth.MFARequired = "admins" })
	builtin := &principal{Username: "admin", Source: users.SourceBuiltin, Role: users.Admin}
	dir := &principal{Username: "dora", Source: users.SourceDirectory, Role: users.Admin}
	ghost := &principal{Username: "nobody", Source: users.SourceLocal, Role: users.Admin}
	if c.a.srv.mfaSetupWaived(builtin) {
		t.Error("waived while the shared users work")
	}
	c.a.writesRefused.Store(true)
	if !c.a.srv.mfaSetupWaived(builtin) {
		t.Error("the built-in admin is held to set it up while writes are refused")
	}
	for _, p := range []*principal{dir, ghost} {
		if c.a.srv.mfaSetupWaived(p) {
			t.Errorf("%s (%s) skips setting it up while writes are refused", p.Username, p.Source)
		}
	}
}

// A server that keeps its users in its own files, as a new one does
// before they move into the shared settings, never lets an admin skip
// setting up two-step sign-in, even while the shared settings are paused.
func TestMFASetupNotWaivedWithUsersInFiles(t *testing.T) {
	sh := &memberShared{}
	sh.paused.Store(true)
	s := &Server{Shared: sh}
	if !s.sharedDegraded() {
		t.Fatal("the fake is not paused")
	}
	if s.mfaSetupWaived(&principal{Username: "admin", Source: users.SourceBuiltin, Role: users.Admin}) {
		t.Error("the built-in admin skips setting it up on a server whose users are in its files")
	}
}
