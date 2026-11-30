// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/users"
)

// While every password hash slot stays taken, a sign-in is answered 503
// with Retry-After after a short wait, without counting as a wrong
// password; then it works again (SH-17).
func TestSignInWaitsForAHashSlot(t *testing.T) {
	ts, s := newUsersServer(t, func(s *Server) { s.hashWait = 50 * time.Millisecond })
	if _, err := s.Users.Create(context.Background(), users.NewUser{Username: "jdoe", Role: users.Analyst, Password: "Kestrel-river-42"}); err != nil {
		t.Fatal(err)
	}
	_, _, c := login(t, ts, "jdoe", "Kestrel-river-42")
	var held []func()
	for range hashSlots() {
		done, err := s.hashSlot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, done)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/login", strings.NewReader(`{"username":"jdoe","password":"Kestrel-river-42"}`))
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "5" {
		t.Errorf("sign-in with every slot taken = %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// Changing your own password takes the same slots.
	if code, out, _ := call(t, ts, "POST", "/api/me/password", `{"current_password":"Kestrel-river-42","new_password":"Osprey-harbor-77"}`, "", "", c); code != http.StatusServiceUnavailable || out["code"] != "busy" {
		t.Errorf("password change with every slot taken = %d %v", code, out)
	}
	for _, done := range held {
		done()
		done()
	}
	if code, _, c := login(t, ts, "jdoe", "Kestrel-river-42"); code != 200 || c == nil {
		t.Errorf("sign-in after the slots were freed = %d", code)
	}
	if len(s.hashSlots) != 0 {
		t.Errorf("%d slots still taken", len(s.hashSlots))
	}
}
