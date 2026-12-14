// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/auth"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/oidc/oidctest"
)

// lockedBuffer is a log that requests may write while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A single sign-on session made before two-step sign-in was required of
// its user, or before Signalith checked the provider's second factor,
// stops working: its requests are refused with sso_reauth, a page is
// sent to sign in again, and the audit log says so (re-check C, 1).
func TestSSOSessionEndsWhenPolicyApplies(t *testing.T) {
	analyst := map[string]any{"preferred_username": "dana", "email": "dana@corp.example.com", "email_verified": true, "groups": []any{"/soc"}}
	admin := map[string]any{"preferred_username": "erin", "email": "erin@corp.example.com", "email_verified": true, "groups": []any{"/soc-admins"}}
	withMFA := func(c map[string]any) map[string]any {
		out := map[string]any{"amr": []any{"pwd", "otp"}}
		for k, v := range c {
			out[k] = v
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		mode   string
		check  bool
		claims map[string]any
		// then changes the policy after the sign-in.
		then  func(c *config.Config)
		ended bool
	}{
		{name: "analyst, admins to everyone", mode: "admins", claims: analyst,
			then: func(c *config.Config) { c.Auth.MFARequired = "everyone" }, ended: true},
		{name: "admin, off to admins", mode: "off", claims: admin,
			then: func(c *config.Config) { c.Auth.MFARequired = "admins" }, ended: true},
		// The check turned on after the sign-in: the session was made
		// without it.
		{name: "admin, check turned on", mode: "off", claims: withMFA(admin),
			then: func(c *config.Config) { c.Auth.MFARequired, c.Auth.OIDC.RequireMFA = "admins", true }, ended: true},
		{name: "analyst, everyone, check turned on", mode: "admins", claims: withMFA(analyst),
			then: func(c *config.Config) { c.Auth.MFARequired, c.Auth.OIDC.RequireMFA = "everyone", true }, ended: true},
		// The check was on at the sign-in and the provider showed a
		// second factor: the session stands.
		{name: "admin, checked", mode: "admins", check: true, claims: withMFA(admin),
			then: func(c *config.Config) { c.Auth.MFARequired = "everyone" }},
		{name: "analyst, checked, everyone", mode: "admins", check: true, claims: withMFA(analyst),
			then: func(c *config.Config) { c.Auth.MFARequired = "everyone" }},
		// The check turned off: nothing tells a session from an unchecked
		// one any more.
		{name: "admin, check turned off", mode: "admins", check: true, claims: withMFA(admin),
			then: func(c *config.Config) { c.Auth.OIDC.RequireMFA = false }, ended: true},
		// Nothing required of the user.
		{name: "analyst, admins", mode: "off", claims: analyst,
			then: func(c *config.Config) { c.Auth.MFARequired = "admins" }},
		{name: "admin, lowered to off", mode: "admins", check: true, claims: withMFA(admin),
			then: func(c *config.Config) { c.Auth.MFARequired, c.Auth.OIDC.RequireMFA = "off", false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := oidctest.New(t)
			p.Set(func(p *oidctest.Provider) { p.Claims = tc.claims })
			ts, s := newSSOServer(t, p, func(o *config.OIDC) { o.RequireMFA = tc.check })
			s.Config.Auth.MFARequired = tc.mode
			var logs lockedBuffer
			s.Log = slog.New(slog.NewTextHandler(&logs, nil))
			b := browser(t, p)
			ssoSignIn(t, b, ts, "")
			if code, _ := me(t, b, ts); code != 200 {
				t.Fatalf("not signed in: %d", code)
			}
			tc.then(s.Config)
			code, body := me(t, b, ts)
			if !tc.ended {
				if code != 200 {
					t.Fatalf("me = %d %v, want the session to stand", code, body)
				}
				return
			}
			if code != 401 || body["code"] != "sso_reauth" {
				t.Fatalf("me = %d %v, want 401 sso_reauth", code, body)
			}
			// Every request is refused, not only the first.
			if code, body := me(t, b, ts); code != 401 || body["code"] != "sso_reauth" {
				t.Fatalf("me again = %d %v", code, body)
			}
			// A page goes to the sign-in page, which says why and does
			// not send the browser back.
			nb := *b
			nb.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			resp, err := nb.Get(ts.URL + "/")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login?sso_error=reauth" {
				t.Errorf("page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
			}
			resp, err = nb.Get(ts.URL + "/login")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Errorf("sign-in page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
			}
			out := logs.String()
			if strings.Count(out, "single sign-on session ended") != 1 || !strings.Contains(out, "audit=true") {
				t.Errorf("audit log:\n%s", out)
			}
		})
	}
}

// The session records whether the provider's second factor was checked,
// and a SAML session follows the SAML check, not the OpenID Connect one.
func TestSAMLSessionEndsWhenPolicyApplies(t *testing.T) {
	const multi = "http://schemas.microsoft.com/claims/multipleauthn"
	for _, tc := range []struct {
		name    string
		context string
		shown   bool
		then    func(c *config.Config)
		ended   bool
	}{
		{name: "checked", context: multi, shown: true, then: func(c *config.Config) { c.Auth.MFARequired = "everyone" }},
		{name: "context emptied", context: multi, shown: true, then: func(c *config.Config) { c.Auth.SAML.MFAContext = "" }, ended: true},
		{name: "context set later", then: func(c *config.Config) { c.Auth.SAML.MFAContext = multi; c.Auth.MFARequired = "admins" }, ended: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, s, idp := newSAMLServer(t, func(c *config.SAML) { c.MFAContext = tc.context })
			s.Config.Auth.MFARequired = "admins"
			if tc.context == "" {
				s.Config.Auth.MFARequired = "off"
			}
			sp := samlSP(s.conf())
			id, relay, ck := samlStart(t, ts, "")
			r := idp.Honest(sp.EntityID, sp.ACSURL, id, time.Now())
			if tc.shown {
				r.AuthnContext = multi
			}
			_, _, sess := samlPost(t, ts, idp.Respond(t, r), relay, ck)
			if sess == nil {
				t.Fatal("not signed in")
			}
			get := func() (int, map[string]any) {
				resp, raw := sendRead(t, "GET", ts.URL+"/api/me", "", nil, sess)
				var out map[string]any
				_ = json.Unmarshal([]byte(raw), &out)
				return resp.StatusCode, out
			}
			if code, _ := get(); code != 200 {
				t.Fatalf("me = %d", code)
			}
			// Change a copy and swap it in, as the Settings page does: the
			// server reads its configuration from other goroutines.
			changed := *s.conf()
			tc.then(&changed)
			s.live.Store(&changed)
			code, body := get()
			if tc.ended != (code == 401 && body["code"] == "sso_reauth") || !tc.ended && code != 200 {
				t.Errorf("me = %d %v, ended %v", code, body, tc.ended)
			}
		})
	}
}

// A shared session document keeps MFA only under its MAC: see
// clusterauth. Here, the in-memory store keeps it.
func TestSessionKeepsMFA(t *testing.T) {
	st := auth.NewSessions(time.Hour)
	tok := st.Start(auth.NewSession{User: "dana", Method: "sso", MFA: true})
	if ss, ok := st.Lookup(tok); !ok || !ss.MFA {
		t.Fatalf("%+v %v", ss, ok)
	}
}
