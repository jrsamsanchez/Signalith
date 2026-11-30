// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/users"
)

// Past users.MaxCodeFailures wrong codes in a row for an account, from
// any address or server, codes from the app are refused until a recovery
// code is used, and the moment it happens is in the audit log as a
// lockout (SH-06).
func TestCodesLockAfterWrongCodesInARow(t *testing.T) {
	logs := &syncBuffer{}
	ts, s := newUsersServer(t, func(s *Server) { s.Log = slog.New(slog.NewTextHandler(logs, nil)) })
	ctx := context.Background()
	if _, err := s.Users.Create(ctx, users.NewUser{Username: "jdoe", Role: users.Analyst, Password: "Kestrel-river-42"}); err != nil {
		t.Fatal(err)
	}
	_, _, c := login(t, ts, "jdoe", "Kestrel-river-42")
	secret, codes := setUpMFA(t, ts, c)
	wrong := "000000"
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second, time.Minute} {
		if now, _ := users.TOTP(secret, time.Now().Add(d)); now == wrong {
			wrong = "999999"
		}
	}
	// The guesses before came from elsewhere (other addresses and
	// servers), so the limits of this address have not seen them.
	for range users.MaxCodeFailures - 1 {
		if _, err := s.Users.UseMFACode(ctx, "jdoe", wrong); !errors.Is(err, users.ErrWrongCode) {
			t.Fatal(err)
		}
	}
	if strings.Contains(logs.String(), "codes_locked=true") {
		t.Fatal("logged as locked too early")
	}
	if code, out, _ := loginCode(t, ts, "jdoe", "Kestrel-river-42", wrong); code != 401 || out["code"] != "mfa_wrong" {
		t.Fatalf("last wrong code = %d %v", code, out)
	}
	if l := logs.String(); !strings.Contains(l, "codes_locked=true") || !strings.Contains(l, "locked_out=true") || !strings.Contains(l, "audit=true") {
		t.Errorf("the lock is not in the audit log:\n%s", l)
	}
	next, _ := users.TOTP(secret, time.Now().Add(30*time.Second))
	if code, out, _ := loginCode(t, ts, "jdoe", "Kestrel-river-42", next); code != 403 || out["code"] != "mfa_locked" {
		t.Errorf("right app code while locked = %d %v", code, out)
	}
	// A recovery code still works, and lifts the lock.
	if code, _, c := loginCode(t, ts, "jdoe", "Kestrel-river-42", codes[0]); code != 200 || c == nil {
		t.Fatalf("recovery code while locked = %d", code)
	}
	if m, _ := s.Users.MFA("jdoe"); m.Failures != 0 {
		t.Errorf("%d failures after a recovery code", m.Failures)
	}
	if code, _, c := loginCode(t, ts, "jdoe", "Kestrel-river-42", next); code != 200 || c == nil {
		t.Errorf("app code after the recovery code = %d", code)
	}

	// An admin's reset lifts it too.
	for range users.MaxCodeFailures {
		_, _ = s.Users.UseMFACode(ctx, "jdoe", wrong)
	}
	if code, out, _ := call(t, ts, "DELETE", "/api/users/jdoe/mfa", "", "admin", adminPass, nil); code != 200 {
		t.Fatalf("reset = %d %v", code, out)
	}
	if code, _, c := login(t, ts, "jdoe", "Kestrel-river-42"); code != 200 || c == nil {
		t.Errorf("sign-in after the reset = %d", code)
	}
}
