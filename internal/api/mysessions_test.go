// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jrsamsanchez/signalith/internal/users"
)

type sessionRow struct {
	ID       string `json:"id"`
	Client   string `json:"client"`
	Remember bool   `json:"remember"`
	Current  bool   `json:"current"`
}

func listSessions(t *testing.T, base string, c *http.Cookie) (int, []sessionRow, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", base+"/api/me/sessions", nil)
	req.AddCookie(c)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out struct {
		Sessions []sessionRow `json:"sessions"`
	}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out.Sessions, string(raw)
}

// A user sees their sessions, named by a hash, ends one or all the
// others; an admin ends every session of another user without disabling
// them. Each end is audited.
func TestOwnSessionsAndAdminEnd(t *testing.T) {
	logs := &syncBuffer{}
	ts, s := newUsersServer(t, func(s *Server) {
		s.Log = slog.New(slog.NewTextHandler(logs, nil))
	})
	if _, err := s.Users.Create(context.Background(), users.NewUser{Username: "kim", Role: users.Viewer, Password: "orchid-lantern-42"}); err != nil {
		t.Fatal(err)
	}
	_, _, c1 := login(t, ts, "kim", "orchid-lantern-42")
	_, _, c2 := login(t, ts, "kim", "orchid-lantern-42")
	_, _, c3 := login(t, ts, "kim", "orchid-lantern-42")
	if c1 == nil || c2 == nil || c3 == nil {
		t.Fatal("no session")
	}
	code, list, raw := listSessions(t, ts.URL, c1)
	if code != 200 || len(list) != 3 || !list[0].Current || list[1].Current || list[2].Current || list[0].Client == "" {
		t.Fatalf("list = %d %s", code, raw)
	}
	for _, c := range []*http.Cookie{c1, c2, c3} {
		if strings.Contains(raw, c.Value) {
			t.Fatal("the list gives away a session cookie")
		}
	}
	if code, _, _ := call(t, ts, "DELETE", "/api/me/sessions/"+list[0].ID, "", "", "", c1); code != 409 {
		t.Errorf("ending the current session = %d, want 409", code)
	}
	if code, _, _ := call(t, ts, "DELETE", "/api/me/sessions/"+list[1].ID, "", "", "", c1); code != 200 {
		t.Errorf("ending a session = %d", code)
	}
	if code, _, _ := call(t, ts, "DELETE", "/api/me/sessions/"+list[1].ID, "", "", "", c1); code != 404 {
		t.Errorf("ending it again = %d, want 404", code)
	}
	if _, list, _ := listSessions(t, ts.URL, c1); len(list) != 2 {
		t.Errorf("%d sessions left, want 2", len(list))
	}
	code, out, _ := call(t, ts, "DELETE", "/api/me/sessions", "", "", "", c1)
	if code != 200 || out["ended"] != 1.0 {
		t.Errorf("sign out other sessions = %d %v", code, out)
	}
	for _, c := range []*http.Cookie{c2, c3} {
		if code, _, _ := call(t, ts, "GET", "/api/me", "", "", "", c); code != 401 {
			t.Errorf("an ended session answers %d", code)
		}
	}
	if code, _, _ := call(t, ts, "GET", "/api/me", "", "", "", c1); code != 200 {
		t.Errorf("the current session answers %d", code)
	}

	// An admin signs kim out everywhere; kim can sign in again.
	_, _, c4 := login(t, ts, "kim", "orchid-lantern-42")
	if code, _, _ := call(t, ts, "DELETE", "/api/users/kim/sessions", "", "kim", "orchid-lantern-42", nil); code != 403 {
		t.Errorf("a viewer ended sessions: %d", code)
	}
	code, out, _ = call(t, ts, "DELETE", "/api/users/KIM/sessions", "", "admin", adminPass, nil)
	if code != 200 || out["ended"] != 2.0 || out["username"] != "kim" {
		t.Errorf("admin end = %d %v", code, out)
	}
	for _, c := range []*http.Cookie{c1, c4} {
		if code, _, _ := call(t, ts, "GET", "/api/me", "", "", "", c); code != 401 {
			t.Errorf("a session outlived the admin's end: %d", code)
		}
	}
	if code, _, _ := login(t, ts, "kim", "orchid-lantern-42"); code != 200 {
		t.Errorf("kim cannot sign in again: %d", code)
	}
	if code, _, _ := call(t, ts, "DELETE", "/api/users/admin/sessions", "", "admin", adminPass, nil); code != 409 {
		t.Errorf("admin ending their own = %d, want 409", code)
	}
	if code, _, _ := call(t, ts, "DELETE", "/api/users/nobody/sessions", "", "admin", adminPass, nil); code != 404 {
		t.Errorf("unknown user = %d, want 404", code)
	}
	l := logs.String()
	for _, msg := range []string{`msg="session ended"`, `msg="other sessions ended"`, `msg="user's sessions ended"`} {
		if !strings.Contains(l, msg) {
			t.Errorf("not audited: %s", msg)
		}
	}
	if !strings.Contains(l, "sessions_ended=2") {
		t.Error("the admin's end does not say how many ended")
	}
}

// auth.keep_signed_in false, or unset (off by default, SH-15), hides Keep
// me signed in, and the server refuses it to a request that asks anyway;
// true shows it.
func TestKeepSignedInCanBeTurnedOff(t *testing.T) {
	off, on := false, true
	for _, c := range []struct {
		name    string
		setting *bool
		shown   bool
	}{{"unset", nil, false}, {"false", &off, false}, {"true", &on, true}} {
		ts, s := newUsersServer(t, func(s *Server) {
			s.Config.Auth.KeepSignedIn = c.setting
			s.UI = fstest.MapFS{"index.html": {Data: []byte("<h1>app</h1>")},
				"login.html": {Data: []byte(`<label class="check auth__remember" id="remember-row"><input type="checkbox" id="remember"></label>`)}}
		})
		if _, err := s.Users.Create(context.Background(), users.NewUser{Username: "kim", Role: users.Viewer, Password: "orchid-lantern-42"}); err != nil {
			t.Fatal(err)
		}
		resp := send(t, "POST", ts.URL+"/api/login", `{"username":"kim","password":"orchid-lantern-42","remember":true}`, nil)
		ck := sessionFrom(t, resp)
		if (ck.MaxAge > 0) != c.shown {
			t.Errorf("%s: cookie max-age = %d", c.name, ck.MaxAge)
		}
		if _, list, raw := listSessions(t, ts.URL, ck); len(list) != 1 || list[0].Remember != c.shown {
			t.Errorf("%s: sessions %s", c.name, raw)
		}
		req, _ := http.NewRequest("GET", ts.URL+"/login", nil)
		r, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if strings.Contains(string(page), `id="remember-row" hidden`) == c.shown {
			t.Errorf("%s: the box is shown %v: %s", c.name, !c.shown, page)
		}
	}
}

// Keep me signed in keeps a user's session through idle periods, but
// never an admin's, which still ends after the idle timeout (SH-15).
func TestKeepSignedInIsNotForAdmins(t *testing.T) {
	on := true
	ts, s := newUsersServer(t, func(s *Server) { s.Config.Auth.KeepSignedIn = &on })
	ctx := context.Background()
	if _, err := s.Users.Create(ctx, users.NewUser{Username: "kim", Role: users.Viewer, Password: "orchid-lantern-42"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Users.Create(ctx, users.NewUser{Username: "ada", Role: users.Admin, Password: "copper-meadow-77"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		user, pass string
		kept       bool
	}{
		{"kim", "orchid-lantern-42", true},
		{"ada", "copper-meadow-77", false},
		{"admin", adminPass, false},
	} {
		resp := send(t, "POST", ts.URL+"/api/login", `{"username":"`+c.user+`","password":"`+c.pass+`","remember":true}`, nil)
		ck := sessionFrom(t, resp)
		if (ck.MaxAge > 0) != c.kept {
			t.Errorf("%s: cookie max-age %d, kept %v", c.user, ck.MaxAge, c.kept)
		}
		if _, list, raw := listSessions(t, ts.URL, ck); len(list) != 1 || list[0].Remember != c.kept {
			t.Errorf("%s: sessions %s, kept %v", c.user, raw, c.kept)
		}
	}
}

// A session kept signed in before auth.keep_signed_in was turned off is
// renewed by a password change (shared users) without a lasting cookie.
func TestRenewedSessionFollowsKeepSignedIn(t *testing.T) {
	on := true
	c := newMemberCluster(t, func(s *Server) { s.Config.Auth.KeepSignedIn = &on })
	admin, _ := c.a.signIn("admin", "s3cret-pass")
	if code, out, _ := c.a.call("POST", "/api/users", `{"username":"jlee","password":"first-password-1","role":"analyst"}`, admin, nil); code != http.StatusCreated {
		t.Fatalf("add jlee: %d %v", code, out)
	}
	code, _, resp := c.a.call("POST", "/api/login", `{"username":"jlee","password":"first-password-1","remember":true}`, nil, nil)
	var kept *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookie && ck.Value != "" {
			kept = ck
		}
	}
	if code != http.StatusOK || kept == nil || kept.MaxAge == 0 {
		t.Fatalf("sign in kept signed in: %d %+v", code, kept)
	}
	off := false
	c.a.srv.Config.Auth.KeepSignedIn = &off
	code, out, resp := c.a.call("POST", "/api/me/password", `{"current_password":"first-password-1","new_password":"another-analyst-pass"}`, kept, nil)
	if code != http.StatusOK {
		t.Fatalf("change: %d %v", code, out)
	}
	var fresh *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookie && ck.Value != "" {
			fresh = ck
		}
	}
	if fresh == nil || fresh.MaxAge != 0 {
		t.Errorf("renewed cookie = %+v, want a session cookie", fresh)
	}
}
