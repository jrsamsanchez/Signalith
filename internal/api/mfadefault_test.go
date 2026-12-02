// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/users"
)

// An upgraded install's signalith.yaml has no auth.mfa_required: it
// requires two-step sign-in of admins, without locking any admin out.
// The built-in admin signs in with the password and is sent to set it up;
// the set-up and lowering the setting are audited (SH-05 follow-up).
func TestMFARequiredOfAdminsWhenLeftOut(t *testing.T) {
	dir := t.TempDir()
	h, _ := config.HashPassword(adminPass)
	path := filepath.Join(dir, "signalith.yaml")
	if err := os.WriteFile(path, []byte("auth:\n  admin_password_hash: "+h+"\ningest:\n  tokens: [tok-0123456789abcdef]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MFARequiredMode() != "admins" {
		t.Fatalf("mode %q, want admins", cfg.MFARequiredMode())
	}
	logs := &logBuffer{}
	ts, _ := newTestServerWith(t, func(s *Server) {
		s.Config = cfg
		s.Log = slog.New(slog.NewTextHandler(logs, nil))
		s.Users = users.NewMemory()
		s.Users.Create(context.Background(), users.NewUser{Username: "andy", Role: users.Analyst, Password: "role-password-long-enough"})
	})
	// Others are not asked.
	if code, _ := doAs(t, ts, "andy", "role-password-long-enough", "GET", "/api/findings", ""); code != http.StatusOK {
		t.Errorf("analyst over Basic = %d", code)
	}
	// The admin's password still works, for setting it up first.
	code, out, c := login(t, ts, "admin", adminPass)
	if code != http.StatusOK || c == nil || out["must_setup_mfa"] != true {
		t.Fatalf("admin login = %d %v", code, out)
	}
	if code, out, _ := call(t, ts, "GET", "/api/settings", "", "", "", c); code != http.StatusForbidden || out["code"] != "mfa_setup_required" {
		t.Errorf("settings before set-up = %d %v", code, out)
	}
	if code, out := doAs(t, ts, "admin", adminPass, "GET", "/api/settings", ""); code != http.StatusForbidden || out["code"] != "mfa_basic" {
		t.Errorf("admin over Basic = %d %v", code, out)
	}
	setUpMFA(t, ts, c)
	if !strings.Contains(logs.String(), `msg="two-step sign-in turned on"`) || !strings.Contains(logs.String(), "role=admin") {
		t.Errorf("the set-up is not audited with the role:\n%s", logs.String())
	}
	if code, _, _ := call(t, ts, "GET", "/api/settings", "", "", "", c); code != http.StatusOK {
		t.Errorf("settings after set-up = %d", code)
	}
	// Only off turns it off, and lowering it is audited on its own.
	if code, out, _ := call(t, ts, "PUT", "/api/settings", `{"values":{"auth.mfa_required":"off"}}`, "", "", c); code != http.StatusOK {
		t.Fatalf("save off = %d %v", code, out)
	}
	if !strings.Contains(logs.String(), `msg="two-step sign-in requirement lowered" audit=true`) || !strings.Contains(logs.String(), "from=admins to=off") {
		t.Errorf("lowering is not audited:\n%s", logs.String())
	}
}

// With the settings shared, lowering it is audited on its own too (the
// shared settings have none, so it was admins), and raising it is not.
func TestMFALoweredSharedIsAudited(t *testing.T) {
	mem := newMemSettings()
	ts, _, logs := newSettingsServer(t, "", func(s *Server) { s.Settings = mem })
	if code, out := do(t, ts, "PUT", "/api/settings", `{"values":{"auth.mfa_required":"off"}}`, true); code != http.StatusOK {
		t.Fatalf("lower: %d %v", code, out)
	}
	if !strings.Contains(logs.String(), `msg="two-step sign-in requirement lowered" audit=true`) || !strings.Contains(logs.String(), "from=admins to=off") {
		t.Errorf("lowering is not audited:\n%s", logs.String())
	}
	if code, out := do(t, ts, "PUT", "/api/settings", `{"values":{"auth.mfa_required":"everyone"}}`, true); code != http.StatusOK {
		t.Fatalf("raise: %d %v", code, out)
	}
	if n := strings.Count(logs.String(), "two-step sign-in requirement lowered"); n != 1 {
		t.Errorf("%d records of lowering, want 1:\n%s", n, logs.String())
	}
}
