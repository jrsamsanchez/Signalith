// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"errors"
	"html"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jrsamsanchez/signalith/internal/auth"
	"github.com/jrsamsanchez/signalith/internal/users"
)

// The cookie that holds the sign-in session token for the web UI. Over
// HTTPS it has the __Host- prefix, so browsers keep it only when it is
// Secure, for this exact host and every path: another site or a plain
// HTTP page on this host cannot set or replace it.
const (
	sessionCookie       = "signalith_session"
	secureSessionCookie = "__Host-signalith_session"
)

// publicRoutes work without signing in. Ingest checks its own token; the
// CA certificate is public. Signing in to the public demo needs nothing
// (demoRoute), and demo mode keeps only demoPublicRoutes of the rest.
var publicRoutes = slices.Concat([]string{"POST /api/ingest", otlpLogsRoute, "POST /api/login", "POST /api/logout", "GET /api/tls/ca.pem", demoRoute}, osqueryRoutes, joinPublicRoutes, installRoutes, sensorPublicRoutes, agentManagedRoutes, hecRoutes, ssoPublicRoutes, samlPublicRoutes, scimPublicRoutes, passkeyPublicRoutes, chatPublicRoutes, metricsPublicRoutes)

// routeLogin adds the routes that work without signing in: the sign-in
// page, its static assets, and sign-in and sign-out.
func (s *Server) routeLogin(mux *http.ServeMux) {
	// A successful sign-in says how far this server has read the shared
	// settings, as a signed-in answer does.
	mux.Handle("POST /api/login", s.configToken(true, http.HandlerFunc(s.handleLogin)))
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc(demoRoute, s.handleDemoLogin)
	mux.HandleFunc("GET /api/tls/ca.pem", s.handleCAPEM)
	s.routeJoinPublic(mux)
	s.routePasskeyLogin(mux)
	mux.HandleFunc(ssoStartRoute, s.handleSSOStart)
	mux.HandleFunc(ssoCallbackRoute, s.handleSSOCallback)
	mux.HandleFunc(samlStartRoute, s.handleSAMLStart)
	mux.HandleFunc(samlACSRoute, s.handleSAMLACS)
	mux.HandleFunc(samlMetadataRoute, s.handleSAMLMetadata)
	if s.UI != nil {
		mux.HandleFunc("GET /login", s.handleLoginPage)
		// Stylesheets, fonts, the logo and the sign-in script are public so
		// the sign-in page can use them.
		// Only the assets folder, never the app's own pages and scripts.
		if assets, err := fs.Sub(s.UI, "assets"); err == nil {
			mux.Handle("GET /assets/", http.StripPrefix("/assets", staticFiles(assets, false)))
			if v := s.buildToken(); v != "" {
				prefix := "/v/" + v + "/assets"
				mux.Handle("GET "+prefix+"/", versionedFiles(s.Version, false, http.StripPrefix(prefix, staticFiles(assets, false))))
			}
		}
		mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/assets/favicon.svg", http.StatusMovedPermanently)
		})
	}
}

// sessions sets up everything sign-in needs on first use: sessions, the
// failed sign-in limit, and in-memory users and directory settings when
// none were given.
func (s *Server) sessions() SessionStore {
	s.authOnce.Do(func() {
		if s.SessionStore == nil {
			if s.Sessions == nil {
				s.Sessions = auth.NewSessions(s.conf().SessionIdle())
				s.Sessions.MaxAge = s.conf().SessionMaxAge()
			}
			s.SessionStore = MemorySessions(s.Sessions)
		}
		if s.Limiter == nil {
			s.Limiter = auth.NewLimiter()
		}
		if s.KnownBrowsers == nil {
			s.KnownBrowsers = auth.NewBrowserKey()
		}
		if s.Users == nil {
			s.Users = users.NewMemory()
		}
		if s.Users.BuiltinAdmin == "" {
			s.Users.BuiltinAdmin = s.conf().Auth.AdminUser
		}
		s.Users.SetBuiltinNoticed(s.builtinNoticed)
		if s.Directory == nil {
			s.Directory, _ = users.OpenDirectory("", nil)
		}
	})
	return s.SessionStore
}

func (s *Server) limiter() *auth.Limiter {
	s.sessions()
	return s.Limiter
}

func (s *Server) userStore() *users.Store {
	s.sessions()
	return s.Users
}

func (s *Server) dir() *users.Directory {
	s.sessions()
	return s.Directory
}

func (s *Server) unauthorized(w http.ResponseWriter, r *http.Request) {
	browser := r.Header.Get("Sec-Fetch-Mode") != ""
	if !strings.HasPrefix(r.URL.Path, "/api/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(r.Header.Get("Sec-Fetch-Mode") == "navigate" || strings.Contains(r.Header.Get("Accept"), "text/html")) {
		next := r.URL.RequestURI()
		target := "/login"
		if next != "/" {
			target += "?next=" + url.QueryEscape(next)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	if !browser {
		// Only non-browser clients get the Basic challenge; in a browser it
		// would pop up the native password dialog instead of the sign-in page.
		w.Header().Set("WWW-Authenticate", `Basic realm="Signalith", charset="UTF-8"`)
	}
	writeError(w, http.StatusUnauthorized, errors.New("sign in required"))
}

// secureCookie reports whether the session cookie is sent over HTTPS
// only: when this very request reached Signalith over HTTPS, itself or
// through a trusted reverse proxy that says so with X-Forwarded-Proto.
// It does not go by server.public_url, which can say https:// while the
// request came over plain HTTP (HTTPS off, and the address saved on the
// Settings page, which applies at once): a Secure cookie would then never
// come back, and nobody could sign in. Behind a proxy that adds HTTPS,
// list the proxy under server.trusted_proxies.
func (s *Server) secureCookie(r *http.Request) bool {
	return s.overHTTPS(r)
}

// cookieName is the session cookie's name for a request.
func (s *Server) cookieName(r *http.Request) string {
	if s.secureCookie(r) {
		return secureSessionCookie
	}
	return sessionCookie
}

// maxLoginBody is the largest sign-in request read.
const maxLoginBody = 64 << 10

// handleLogin signs in from the sign-in page. A user who must change
// their password gets a session that only allows that (see allow), and
// the reply says so.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, errors.New("cross-site request refused"))
		return
	}
	if s.demo() && !s.demoAdminClient(r) {
		// Nobody can try passwords on a public demo; its visitors use
		// demoRoute.
		demoSignInRefused(w)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		// Code is the two-step code, or Passkey a passkey's answer, sent
		// with the password again once the first answer asked for it.
		Code     string         `json:"code"`
		Passkey  *passkeyAnswer `json:"passkey"`
		Remember bool           `json:"remember"`
		// Agreed is the sign-in notice's I agree (see notice.go).
		Agreed bool `json:"agreed"`
	}
	// A sign-in is a few hundred bytes, a passkey's answer a few KB.
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if s.noticeRefused(w, req.Agreed) {
		return
	}
	p, err := s.signIn(r, req.Username, req.Password, secondFactor{Code: req.Code, Passkey: req.Passkey}, "session")
	if errors.Is(err, errMFANeeded) && p != nil {
		writeJSON(w, errMFANeeded.status, s.stepNeeded(r, p))
		return
	}
	if err != nil {
		writeSignInError(w, err)
		return
	}
	// auth.keep_signed_in off, or an admin: the session ends when idle
	// whatever the box says (see keepSignedIn).
	req.Remember = s.keepSignedIn(p, req.Remember)
	token, err := s.startSession(r, p, req.Remember)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	s.setSessionCookie(w, r, token, req.Remember)
	// From now on this browser can sign in to the account even while
	// someone elsewhere is guessing its password.
	s.rememberBrowser(w, r, req.Username, p.Username)
	p.Method = "session"
	s.noteMFA(p)
	s.noteShortPassword(p)
	if !p.MFA && s.mfaRequired(p) && !p.MustSetupMFA {
		s.Log.Warn("two-step sign-in set-up skipped while the shared users cannot be written", "audit", true, "user", p.Username, "source", p.Source, "role", p.Role)
	}
	me := meView(p)
	if p.codeUsed != nil && p.codeUsed.Kind == users.CodeRecovery {
		// The page says how many are left.
		me["recovery_codes_left"] = p.codeUsed.Left
	}
	writeJSON(w, http.StatusOK, me)
}

// keepSignedIn reports whether a session of p that asked to be kept
// signed in (Keep me signed in) is kept through idle periods: only while
// auth.keep_signed_in is on, and never for an admin, whose session always
// ends after auth.session_timeout without use. An admin's browser left
// signed in can change every setting and user, so it is held to the idle
// timeout NIST SP 800-63B sets for AAL2; other users keep the choice.
func (s *Server) keepSignedIn(p *principal, remember bool) bool {
	return remember && s.conf().KeepSignedInOn() && p != nil && !p.Role.AtLeast(users.Admin)
}

// startSession starts a session for p, signing in from r: with shared
// users, in the user's session epoch as it is now, so a password changed
// or an account disabled since ends it.
func (s *Server) startSession(r *http.Request, p *principal, remember bool) (string, error) {
	remember = s.keepSignedIn(p, remember)
	n := auth.NewSession{User: p.Username, Remember: remember, Method: p.Source, Epoch: p.epoch, MFA: p.ssoMFA}
	if a := s.client(r).Addr; a.IsValid() {
		n.Client = a.String()
	}
	if p.Source == users.SourceLocal && s.SharedUsers == nil {
		n.Version = s.passwordStamp(p.Username)
	}
	return s.sessions().Create(r.Context(), n)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, errors.New("cross-site request refused"))
		return
	}
	if c, err := r.Cookie(s.cookieName(r)); err == nil {
		if ss, ok := s.sessions().Lookup(r.Context(), c.Value, true); ok {
			s.Log.Info("signed out", append([]any{"audit", true, "user", ss.User}, s.client(r).logAttrs()...)...)
		}
		s.sessions().Delete(r.Context(), c.Value)
		s.demoSessions().Delete(c.Value)
	}
	for _, name := range []string{s.cookieName(r), s.recheckCookieName(r)} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
			SameSite: http.SameSiteStrictMode, Secure: s.secureCookie(r)})
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// handleLoginPage serves the sign-in page, or sends a signed-in browser
// to the app. A user who must choose a new password or set up two-step
// sign-in stays here, where the page asks for it.
func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.demo() && s.demoVisitor(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	// In demo mode a user's session works only from demo.admin_networks
	// (see authenticate): elsewhere this page stays, rather than send the
	// browser back and forth.
	if c, err := r.Cookie(s.cookieName(r)); err == nil && (!s.demo() || s.demoAdminClient(r)) {
		if ss, ok := s.sessions().Lookup(r.Context(), c.Value, true); ok {
			if p := s.principalFor(ss.User); p != nil {
				s.noteShortPassword(p)
				if !p.MustChangePassword && !p.MustSetupMFA && s.ssoSessionRefusal(p, ss) == "" {
					http.Redirect(w, r, "/", http.StatusSeeOther)
					return
				}
			}
		}
	}
	page, err := s.page("login.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if s.TLS.CAPEM() != nil {
		// The link to the CA certificate, hidden unless there is one to
		// download (Signalith's own, or a private CA's).
		page = bytes.Replace(page, []byte(`id="ca-help" hidden`), []byte(`id="ca-help"`), 1)
	}
	if s.TLS.Next() != nil {
		// Signalith is switching certificate authority: the line that
		// offers the new one, hidden otherwise.
		page = bytes.Replace(page, []byte(`id="ca-next" hidden`), []byte(`id="ca-next"`), 1)
	}
	c := s.conf()
	if c.OIDCOn() || c.SAMLOn() {
		// The single sign-on buttons, with their labels, hidden otherwise.
		page = bytes.Replace(page, []byte(`id="sso" hidden`), []byte(`id="sso"`), 1)
	}
	if c.OIDCOn() {
		page = bytes.Replace(page, []byte(`href="api/auth/oidc/start" hidden`), []byte(`href="api/auth/oidc/start"`), 1)
		page = bytes.Replace(page, []byte(`<span id="sso-label">Sign in with single sign-on</span>`),
			[]byte(`<span id="sso-label">`+html.EscapeString(c.OIDCSettings().ButtonLabel)+`</span>`), 1)
	}
	if c.SAMLOn() {
		page = bytes.Replace(page, []byte(`href="api/auth/saml/start" hidden`), []byte(`href="api/auth/saml/start"`), 1)
		page = bytes.Replace(page, []byte(`<span id="saml-label">Sign in with SAML single sign-on</span>`),
			[]byte(`<span id="saml-label">`+html.EscapeString(c.SAMLSettings().ButtonLabel)+`</span>`), 1)
	}
	if !c.KeepSignedInOn() {
		// No Keep me signed in.
		page = bytes.Replace(page, []byte(`id="remember-row"`), []byte(`id="remember-row" hidden`), 1)
	}
	if c.DemoOn() {
		// The public demo's one-click sign-in, hidden otherwise.
		page = bytes.Replace(page, []byte(`id="demo" hidden`), []byte(`id="demo"`), 1)
	}
	page = noticePage(page, c)
	page = s.joinWaiting(page)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(page)
}

// handleCAPEM serves the certificate authority that Signalith's HTTPS
// certificate comes from, for browsers and agents to trust. It is a
// public certificate, so it needs no sign-in; check its fingerprint
// against the one in the server log before trusting it.
//
// While Signalith is switching certificate authority, which=next serves
// the new one, and which=both the one in use and the new one together.
func (s *Server) handleCAPEM(w http.ResponseWriter, r *http.Request) {
	ca, file := s.TLS.CAPEM(), "signalith-ca.crt"
	switch which := r.URL.Query().Get("which"); which {
	case "", "current":
	case "next", "both":
		// After a switch of the cluster's certificate authority, both is
		// the new one and the one it replaced, until that is retired.
		both := s.TLS.AgentCAPEM()
		if s.TLS.Next() == nil && (which == "next" || bytes.Equal(both, s.TLS.CAPEM())) {
			writeError(w, http.StatusNotFound, errors.New("Signalith isn't switching certificate authority, so there is no new one to download."))
			return
		}
		if which == "next" {
			ca, file = s.TLS.NextPEM(), "signalith-ca-new.crt"
		} else {
			ca, file = both, "signalith-ca.pem"
		}
	default:
		writeError(w, http.StatusBadRequest, errors.New("which must be next or both"))
		return
	}
	if ca == nil {
		msg := "Signalith does not serve HTTPS itself (server.tls.mode is off), so there is no certificate to download."
		switch {
		case s.TLS.PublicCA():
			msg = "This server's certificate is from a certificate authority your computer already trusts, so there is nothing to download."
		case s.TLS != nil:
			msg = "This server's certificate file does not include the certificate authority that issued it. Ask whoever issued the certificate for it."
		}
		writeError(w, http.StatusNotFound, errors.New(msg))
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(ca)
}
