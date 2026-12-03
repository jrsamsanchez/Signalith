// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/users"
)

// usersFileWith writes a users file with local users whose passwords an
// older version set (8 characters were enough then), and opens it.
func usersFileWith(t *testing.T, passwords map[string]string) *users.Store {
	t.Helper()
	type stored struct {
		users.User
		PasswordHash string `json:"password_hash"`
		SessionEpoch int64  `json:"session_epoch"`
	}
	var list []stored
	now := time.Now().UTC()
	for name, pw := range passwords {
		h, err := users.HashPassword(pw)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, stored{User: users.User{Username: name, Role: users.Analyst, Source: users.SourceLocal, Created: now, Updated: now},
			PasswordHash: h, SessionEpoch: 1})
	}
	data, _ := json.Marshal(map[string]any{"version": 1, "users": list})
	path := filepath.Join(t.TempDir(), "users.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := users.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// A password shorter than 15 characters, set before that was the
// minimum, must be changed at a sign-in on the page when the account has
// no second step; HTTP Basic keeps working, flagged in the audit log.
// Accounts with a second step and the built-in admin are not asked
// (re-check C, 2).
func TestShortPasswordMustChange(t *testing.T) {
	const short, long = "oldpass12", "a-much-longer-passphrase"
	st := usersFileWith(t, map[string]string{"olduser": short, "twostep": short, "longuser": long})
	ts, s := newUsersServer(t, func(s *Server) { s.Users = st })
	var logs lockedBuffer
	s.Log = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()

	// HTTP Basic: works, flagged, and the account is marked.
	if code, body, _ := call(t, ts, "GET", "/api/me", "", "olduser", short, nil); code != 200 || body["must_change_password"] != false {
		t.Fatalf("basic: %d %v", code, body)
	}
	if !strings.Contains(logs.String(), "short_password=true") {
		t.Errorf("the Basic sign-in is not flagged:\n%s", logs.String())
	}
	if u, _ := st.Get("olduser"); u.ShortPasswordSeen.IsZero() {
		t.Error("the short password is not recorded")
	}

	// The sign-in page: the new password comes first.
	code, me, cookie := login(t, ts, "olduser", short)
	if code != 200 || me["must_change_password"] != true || me["password_too_short"] != true {
		t.Fatalf("login: %d %v", code, me)
	}
	if code, body, _ := call(t, ts, "GET", "/api/health", "", "", "", cookie); code != 403 || body["code"] != "password_change_required" {
		t.Errorf("health: %d %v", code, body)
	}
	if code, body, _ := call(t, ts, "GET", "/api/me", "", "", "", cookie); code != 200 || body["password_too_short"] != true {
		t.Errorf("me: %d %v", code, body)
	}
	// Pages go to the sign-in page, which stays.
	if resp := send(t, "GET", ts.URL+"/", "", nil, cookie); resp.StatusCode != 303 || resp.Header.Get("Location") != "/login?change=1" {
		t.Errorf("page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp := send(t, "GET", ts.URL+"/login", "", nil, cookie); resp.StatusCode != 200 {
		t.Errorf("sign-in page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// A new password ends it, and the mark.
	body := `{"current_password":"` + short + `","new_password":"` + long + `-2"}`
	code, out, _ := call(t, ts, "POST", "/api/me/password", body, "", "", cookie)
	if code != 200 || out["must_change_password"] != false || out["password_too_short"] != false {
		t.Fatalf("change: %d %v", code, out)
	}
	if u, _ := st.Get("olduser"); !u.ShortPasswordSeen.IsZero() {
		t.Error("the mark outlived the new password")
	}
	if code, me, cookie := login(t, ts, "olduser", long+"-2"); code != 200 || me["must_change_password"] != false {
		t.Errorf("after the change: %d %v", code, me)
	} else if code, _, _ := call(t, ts, "GET", "/api/health", "", "", "", cookie); code == 403 {
		t.Error("still asked to change it")
	}

	// A second step makes 8 characters enough: recorded, not forced.
	secret, err := st.BeginMFA(ctx, "twostep")
	if err != nil {
		t.Fatal(err)
	}
	now, _ := users.TOTP(secret, time.Now())
	if _, err := st.ConfirmMFA(ctx, "twostep", now); err != nil {
		t.Fatal(err)
	}
	next, _ := users.TOTP(secret, time.Now().Add(30*time.Second))
	b, _ := json.Marshal(map[string]string{"username": "twostep", "password": short, "code": next})
	resp, raw := sendRead(t, "POST", ts.URL+"/api/login", string(b), nil)
	if resp.StatusCode != 200 || !strings.Contains(raw, `"must_change_password":false`) {
		t.Errorf("with two-step sign-in: %d %s", resp.StatusCode, raw)
	}
	if u, _ := st.Get("twostep"); u.ShortPasswordSeen.IsZero() {
		t.Error("the short password of an account with a second step is not recorded")
	}

	// A long password leaves nothing; the built-in admin is not asked.
	if code, me, _ := login(t, ts, "longuser", long); code != 200 || me["must_change_password"] != false {
		t.Errorf("long: %d %v", code, me)
	}
	if u, _ := st.Get("longuser"); !u.ShortPasswordSeen.IsZero() {
		t.Error("a long password is marked")
	}
	if len(adminPass) >= users.MinPasswordLength {
		t.Fatal("the test's built-in admin password is not short")
	}
	if code, me, _ := login(t, ts, "admin", adminPass); code != 200 || me["must_change_password"] != false {
		t.Errorf("built-in admin: %d %v", code, me)
	}
}
