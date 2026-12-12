// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/signalith/internal/auth"
	"github.com/jrsamsanchez/signalith/internal/clusterauth"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/search"
	"github.com/jrsamsanchez/signalith/internal/users"
)

// route is one API route and the least role that may use it.
type route struct {
	Pattern string
	Role    users.Role
	// Recheck routes make sensitive changes, which ask for the password
	// or two-step code again (see recheckNeeded), entered within
	// RecheckAge when set, else auth.RecheckAge.
	Recheck    bool
	RecheckAge time.Duration
	// Unclassified routes were registered without a role. They are
	// admin-only, and TestEveryRouteHasARole fails until they get one.
	Unclassified bool
	// Anytime routes stay open to a user who must choose a new password
	// before doing anything else.
	Anytime bool
	// Platform routes are about the server itself rather than one
	// tenant's data (see routeScope): only the provider's own users may
	// use them, whatever a tenant user's role. Managed routes change a
	// tenant's data in ways only the provider's users may. Shared routes
	// are the same for every tenant (the web UI's files), and answered
	// by the server that gets them.
	Platform, Managed, Shared bool
	// SwitchesTenant is the route that moves a session to another tenant:
	// a page loaded for the old tenant may call it (see tenantChanged).
	SwitchesTenant bool
}

// router registers API routes with the role each needs. It is the one
// place access is decided: every route it registers goes through allow.
type router struct {
	s      *Server
	mux    *http.ServeMux
	routes []route
}

// viewer registers a route every signed-in user may use.
func (rt *router) viewer(pattern string, h http.HandlerFunc) {
	rt.add(route{Pattern: pattern, Role: users.Viewer}, h)
}

// analyst registers a route for day-to-day SOC work.
func (rt *router) analyst(pattern string, h http.HandlerFunc) {
	rt.add(route{Pattern: pattern, Role: users.Analyst}, h)
}

// admin registers a route that changes how Signalith works.
func (rt *router) admin(pattern string, h http.HandlerFunc) {
	rt.add(route{Pattern: pattern, Role: users.Admin}, h)
}

// self registers a route about the signed-in user, open to every role
// even before a required password change.
func (rt *router) self(pattern string, h http.HandlerFunc) {
	rt.add(route{Pattern: pattern, Role: users.Viewer, Anytime: true}, h)
}

// HandleFunc registers a route without a role, so it is admin-only. Use
// viewer, analyst or admin instead: TestEveryRouteHasARole fails on
// routes registered this way.
func (rt *router) HandleFunc(pattern string, h http.HandlerFunc) { rt.Handle(pattern, h) }

// Handle is HandleFunc for an http.Handler.
func (rt *router) Handle(pattern string, h http.Handler) {
	rt.add(route{Pattern: pattern, Role: users.Admin, Unclassified: true}, h)
}

func (rt *router) add(r route, h http.Handler) {
	if !r.Anytime {
		r.Platform, r.Managed, r.Shared = routeScope(r.Pattern)
	}
	rt.routes = append(rt.routes, r)
	rt.mux.Handle(r.Pattern, rt.s.allow(r, h))
}

// principal is the signed-in user of a request. Its role is looked up
// for every request, so a change applies at once.
type principal struct {
	Username           string
	Name               string
	Email              string
	Role               users.Role
	Source             string // builtin, local or directory
	MustChangePassword bool
	// ShortPassword is set for a local user whose password was last seen
	// at sign-in to be shorter than users.MinPasswordLength, and
	// ShortChange when a session of theirs must change it first because
	// they have no second step (noteShortPassword).
	ShortPassword, ShortChange bool
	// MFA is whether two-step sign-in is on for the user, and
	// MustSetupMFA whether it is required of them and not set up yet:
	// they must set it up before anything else.
	MFA          bool
	MustSetupMFA bool
	// Method is how the request signed in: session or basic.
	Method string
	token  string // the session's token, to keep it when others end
	// remember is whether that session was kept through idle periods.
	remember bool
	// epoch is the user's session epoch, which a session made for them
	// starts in (shared users only).
	epoch int64
	// shared is set when the users are kept in the shared settings.
	shared bool
	// breakGlass is set when the built-in admin signed in with the
	// password signalith passwd -local wrote on this server.
	breakGlass bool
	// tokenID is the API token the request signed in with (Method
	// "token"), which may only read (tokenMayUse).
	tokenID string
	// codeUsed is the two-step code this sign-in was made with.
	codeUsed *users.CodeResult
	// codeFailures is how many wrong two-step codes in a row the user
	// has after a code this sign-in refused.
	codeFailures int
	// signedIn is when the session (Method "session") was made: signing
	// in counts as entering the password again (see rechecked).
	signedIn time.Time
	// Tenant is the tenant a tenant user belongs to, "" for the
	// provider's own users; Active is the tenant the request works in:
	// a tenant user's own, else the one the session switched to, else
	// tenants.Default (see activeTenant).
	Tenant string
	Active string
	// allTenants is set for a provider user an admin let work in every
	// tenant (users.User.AllTenants); see maySwitch.
	allTenants bool
	// lostTenant says why the session's tenant can no longer be used,
	// when it cannot.
	lostTenant string
	// ssoMFA is set on a single sign-on user signing in when Signalith
	// checked that the identity provider asked for a second factor, and
	// ssoSAML on a single sign-on user of the SAML provider.
	ssoMFA, ssoSAML bool
}

// runsServer reports whether p may see how the server itself runs (file
// paths, addresses, other servers, secrets in settings): the provider's
// own admins, not a tenant's.
func (p *principal) runsServer() bool {
	return p != nil && p.Tenant == "" && p.Role.AtLeast(users.Admin)
}

// maySwitch reports whether p may work in tenants other than the default
// one: the provider's admins, and provider analysts an admin granted it
// (users.User.AllTenants). Tenant users, viewers and analysts without the
// grant may not (AUTH-02): entering a customer's data is a deliberate
// grant, not something every analyst has.
func (p *principal) maySwitch() bool {
	if p == nil || p.Tenant != "" {
		return false
	}
	return p.Role.AtLeast(users.Admin) || (p.allTenants && p.Role.AtLeast(users.Analyst))
}

// serverPath is path p as a page shows it: whole for the provider's admins,
// and only its last element for anyone else, who has no say over where
// the server keeps its files.
func serverPath(r *http.Request, p string) string {
	if p == "" || principalOf(r).runsServer() {
		return fullPath(p)
	}
	return filepath.Base(p)
}

type userKey struct{}

// principalOf returns the signed-in user, or nil.
func principalOf(r *http.Request) *principal {
	p, _ := r.Context().Value(userKey{}).(*principal)
	return p
}

// userOf returns the signed-in user's name.
func userOf(r *http.Request) string {
	if p := principalOf(r); p != nil {
		return p.Username
	}
	return "unknown"
}

// allow refuses a request whose user's role is below the route's, or who
// must change their password first.
func (s *Server) allow(rt route, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalOf(r)
		if p == nil {
			s.unauthorized(w, r)
			return
		}
		// The public demo's visitor only reads, and some features are off
		// for everyone there (demo.go).
		if p.Source == sourceDemo && !demoMayUse(rt, r) {
			writeDemoReadOnly(w)
			return
		}
		if s.demo() && demoOff(rt, r.Method) {
			writeDemoOff(w)
			return
		}
		if p.MustChangePassword && !rt.Anytime {
			if !strings.HasPrefix(r.URL.Path, "/api/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				// The sign-in page asks for the new password.
				http.Redirect(w, r, "/login?change=1", http.StatusSeeOther)
				return
			}
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "Choose a new password before you continue.", "code": "password_change_required"})
			return
		}
		// API tokens are a credential of their own, made by a signed-in
		// user, and only read.
		if p.MustSetupMFA && !rt.Anytime && p.Method != "token" {
			if !strings.HasPrefix(r.URL.Path, "/api/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				// The sign-in page sets it up.
				http.Redirect(w, r, "/login?mfa=setup", http.StatusSeeOther)
				return
			}
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "Set up two-step sign-in before you continue.", "code": "mfa_setup_required"})
			return
		}
		if p.Method == "token" && !tokenMayUse(rt) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "API tokens can only read. Sign in as a user to change anything.", "code": "token_read_only"})
			return
		}
		if (rt.Platform || rt.Managed) && p.Tenant != "" {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "This is a page for the provider that runs Signalith, not for a tenant's users.", "code": "provider_only"})
			return
		}
		if p.lostTenant != "" && !rt.Anytime {
			writeJSON(w, http.StatusConflict, map[string]any{"error": p.lostTenant, "code": "tenant_unavailable"})
			return
		}
		if !rt.Anytime && !rt.SwitchesTenant && s.tenantChanged(w, r, p, rt) {
			return
		}
		if !rt.Platform && !rt.Anytime && !rt.Shared && !s.servesTenant(p.Active) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error": fmt.Sprintf("Tenant %q is not running on this server.", p.Active), "code": "tenant_unavailable"})
			return
		}
		if !p.Role.AtLeast(rt.Role) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":    fmt.Sprintf("This needs the %s role, and your role is %s. Ask an admin if you need access.", rt.Role.Label(), p.Role.Label()),
				"code":     "forbidden",
				"role":     p.Role,
				"required": rt.Role,
			})
			return
		}
		if rt.Recheck && s.recheckNeededWithin(w, r, p, rt.RecheckAge) {
			return
		}
		if t, other := s.dispatchTo(rt, p); other {
			// Another tenant's request: its own server answers, with
			// its own data, and checks the request again. Never this
			// server's data, even when that tenant stopped just now.
			if t == nil || t.apiMux == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{
					"error": fmt.Sprintf("Tenant %q is not running on this server.", p.Active), "code": "tenant_unavailable"})
				return
			}
			t.apiMux.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireUser admits requests with a valid sign-in session or HTTP Basic
// credentials and puts the user in the request context. Signed-out
// browsers are sent to the sign-in page; API clients get 401.
func (s *Server) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if errors.Is(err, clusterauth.ErrSessionUnchecked) {
			s.sessionUnchecked(w, r)
			return
		}
		if errors.Is(err, errSSOReauth) && !strings.HasPrefix(r.URL.Path, "/api/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			// The sign-in page says why.
			http.Redirect(w, r, "/login?sso_error=reauth", http.StatusSeeOther)
			return
		}
		if err != nil {
			writeSignInError(w, err)
			return
		}
		if p == nil {
			s.unauthorized(w, r)
			return
		}
		if !sameOrigin(r) {
			writeError(w, http.StatusForbidden, errors.New("cross-site request refused"))
			return
		}
		s.noteName(r)
		// Searches the request runs count against the user's share of
		// the search slots.
		ctx := search.ForUser(context.WithValue(r.Context(), userKey{}, p), s.searchUser(r, p))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// backgroundHeader marks a request the web UI made on its own, with no one
// using the page just before (a refresh on a timer). It does not count as
// activity, so an unattended tab still signs out after the idle timeout.
const backgroundHeader = "X-Signalith-Background"

func background(r *http.Request) bool { return r.Header.Get(backgroundHeader) == "1" }

// authenticate checks an API token, the session cookie, then Basic
// credentials. It returns nil without an error when the request is not
// signed in. In demo mode it checks a visitor's session first, and the
// others only from demo.admin_networks.
func (s *Server) authenticate(r *http.Request) (*principal, error) {
	if s.demo() {
		// A public demo's visitors have sessions of their own; anyone else
		// signs in only from demo.admin_networks (demo.go).
		if p := s.demoVisitor(r); p != nil {
			return p, nil
		}
		if !s.demoAdminClient(r) {
			return nil, nil
		}
	}
	if tok := bearerAPIToken(r); tok != "" {
		// A token that is not accepted never falls back to the cookie: a
		// program sending one wants to know it was refused.
		p := s.apiTokenPrincipal(r, tok)
		if p != nil {
			p.Active, _ = s.activeTenant(p, "")
		}
		return p, nil
	}
	var unchecked error
	if c, err := r.Cookie(s.cookieName(r)); err == nil {
		ss, ok, uerr := s.lookupSession(r.Context(), c.Value, !background(r))
		unchecked = uerr
		if ok {
			// A password changed since signing in (perhaps on another
			// server sharing the users file) ends the session too.
			if p := s.principalFor(ss.User); p != nil && (ss.Version == "" || ss.Version == s.passwordStamp(ss.User)) {
				if why := s.ssoSessionRefusal(p, ss); why != "" {
					// Signed in before the policy asked this of them: the
					// session no longer works, and they sign in again.
					s.noteSSOReauth(r, c.Value, p, why)
					return nil, errSSOReauth
				}
				p.Method, p.token, p.remember, p.signedIn = "session", c.Value, ss.Remember, ss.Created
				s.noteShortPassword(p)
				p.Active, p.lostTenant = s.activeTenant(p, ss.Tenant)
				if p.lostTenant != "" {
					// The session goes back to the default tenant, after
					// this request is refused (see allow).
					if err := s.sessions().SetTenant(r.Context(), c.Value, ""); err != nil {
						s.Log.Warn("could not move a session out of a tenant that was turned off", "user", ss.User, "err", err)
					}
				}
				return p, nil
			}
			// Deleted, disabled or given a new password since signing in.
			// Shared sessions are not deleted for that: this server may
			// not have read the user yet, and the user's session epoch or
			// housekeeping ends them.
			if s.SharedUsers == nil {
				s.sessions().Delete(r.Context(), c.Value)
			}
		}
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		// A session this server cannot check now is not refused: the
		// request is answered 503, so the page does not sign out.
		return nil, unchecked
	}
	p, err := s.checkBasic(r, user, pass)
	if errors.Is(err, errWrongCredentials) {
		return nil, nil
	}
	if p != nil {
		p.Method = "basic"
		p.Active, _ = s.activeTenant(p, "")
	}
	return p, err
}

// sessionChecker is a SessionStore that tells a session it cannot check
// now (clusterauth.ErrSessionUnchecked) from one it refuses.
type sessionChecker interface {
	Check(ctx context.Context, token string, used bool) (auth.Session, error)
}

// lookupSession is SessionStore.Lookup; unchecked is
// clusterauth.ErrSessionUnchecked when the store could not check the
// session now, rather than refused it.
func (s *Server) lookupSession(ctx context.Context, token string, used bool) (ss auth.Session, ok bool, unchecked error) {
	st := s.sessions()
	if c, is := st.(sessionChecker); is {
		ss, err := c.Check(ctx, token, used)
		if errors.Is(err, clusterauth.ErrSessionUnchecked) {
			return ss, false, err
		}
		return ss, err == nil, nil
	}
	ss, ok = st.Lookup(ctx, token, used)
	return ss, ok, nil
}

// sessionUncheckedRetry is the Retry-After of a request whose session
// could not be checked.
const sessionUncheckedRetry = 5 * time.Second

// sessionUnchecked answers a request whose session this server cannot
// check now (it just started and OpenSearch did not answer, or it cannot
// use OpenSearch): 503 with Retry-After, never 401, which would send the
// page to the sign-in page. A page opened in the browser gets a short
// page that tries again by itself, with a way to sign in, which an admin
// can do while OpenSearch cannot be used.
func (s *Server) sessionUnchecked(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", strconv.Itoa(int(sessionUncheckedRetry.Seconds())))
	w.Header().Set("Cache-Control", "no-store")
	if !strings.HasPrefix(r.URL.Path, "/api/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(r.Header.Get("Sec-Fetch-Mode") == "navigate" || strings.Contains(r.Header.Get("Accept"), "text/html")) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, sessionUncheckedPage, int(sessionUncheckedRetry.Seconds()))
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "session_unchecked",
		"error": "Signalith can't check your sign-in right now. Try again in a few seconds."})
}

const sessionUncheckedPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="%d">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Signalith</title></head>
<body><p>Signalith can't check your sign-in right now. This page tries again in a few seconds.</p>
<p><a href="/login">Sign in again</a></p></body></html>
`

// principalFor looks up a signed-in user's current role and state, or
// returns nil if they may no longer sign in. Directory users are checked
// with the directory again every few minutes (see recheckDirectoryUser);
// with shared users, the server that runs the background jobs does that
// for every server.
func (s *Server) principalFor(name string) *principal {
	if s.isBuiltin(name) {
		if !s.builtinReadable() || s.builtinOff() {
			return nil
		}
		p := s.builtinPrincipal()
		s.noteMFA(p)
		return p
	}
	u, ok := s.userStore().Get(name)
	if !ok || u.Disabled {
		return nil
	}
	if u.Tenant != "" && !s.tenantUsable(u.Tenant) {
		// The tenant was turned off or removed, or is not one this server
		// knows: its users cannot sign in.
		return nil
	}
	if u.Source == users.SourceSSO {
		// Single sign-on users can use Signalith only while it is on, with
		// the provider they signed in with.
		c := s.conf()
		iss := users.SSOIssuer(u.Subject)
		if strings.HasPrefix(iss, config.SAMLEntityPrefix) {
			if !s.samlIssuerOK(c, iss) {
				return nil
			}
		} else if !c.OIDCOn() || iss != c.OIDCIssuer() {
			return nil
		}
	}
	if u.Source == users.SourceDirectory {
		if !s.dir().Enabled() || u.Refused != "" {
			return nil
		}
		if s.SharedUsers == nil {
			s.recheckDirectoryUser(u.Username)
		}
	}
	p := principalFromUser(u)
	p.shared = s.SharedUsers != nil
	p.ssoSAML = u.Source == users.SourceSSO && strings.HasPrefix(users.SSOIssuer(u.Subject), config.SAMLEntityPrefix)
	s.noteMFA(p)
	return p
}

// passwordStamp identifies a local user's current password without
// holding its hash, or is "" for users without one here (the built-in
// admin and directory users).
func (s *Server) passwordStamp(name string) string {
	return PasswordStamp(s.userStore().PasswordVersion(name))
}

// PasswordStamp is what a session made in this server's memory records
// of the password hash h its user signed in with (auth.Session.Version):
// "" for none.
func PasswordStamp(h string) string {
	if h == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(h))
	return hex.EncodeToString(sum[:16])
}

// builtinPrincipal is the built-in admin as it is now. While its password
// is still the first one Signalith made, it must choose its own before
// anything else, as a local user with a temporary password must.
func (s *Server) builtinPrincipal() *principal {
	return &principal{Username: s.builtinName(), Role: users.Admin, Source: users.SourceBuiltin,
		MustChangePassword: s.builtinFirstPassword(), epoch: s.builtinEpoch(), shared: s.SharedUsers != nil}
}

func principalFromUser(u users.User) *principal {
	return &principal{Username: u.Username, Name: u.Name, Email: u.Email, Role: u.Role, Source: u.Source,
		MustChangePassword: u.MustChangePassword, epoch: u.SessionEpoch, Tenant: u.Tenant, allTenants: u.AllTenants,
		ShortPassword: u.Source == users.SourceLocal && !u.ShortPasswordSeen.IsZero()}
}

// noteShortPassword makes the session of p, a local user whose password
// is shorter than users.MinPasswordLength (set before that was the
// minimum), change it before anything else, as a temporary password must,
// unless p has a second step: NIST SP 800-63B-4 allows a password of 8
// characters only as part of multi-factor authentication. Sessions only:
// HTTP Basic keeps working, so scripts do not break (each such sign-in's
// audit record says short_password). The built-in admin, whose password
// may come from SIGNALITH_ADMIN_PASSWORD and cannot be changed on the
// page, and directory users, whose password is the directory's, are left
// out. Call it once p.MFA is known (noteMFA).
func (s *Server) noteShortPassword(p *principal) {
	if p.ShortPassword && p.Source == users.SourceLocal && !p.MFA && !p.MustChangePassword {
		p.MustChangePassword, p.ShortChange = true, true
	}
}

// tempPasswordExpired reports whether u is a local user whose temporary
// password (from Add user or Reset password) is older than
// auth.temp_password_max_age (NIST SP 800-63B and OWASP ASVS ask for
// such one-time secrets to expire). It counts from when an admin set the
// password (User.TempSignInSince): editing the user's name, role or
// state does not restart it. The built-in admin's first password is never
// counted: an install may wait days for its first sign-in, and
// signalith passwd replaces it anyway.
func (s *Server) tempPasswordExpired(u users.User) bool {
	since := u.TempSignInSince()
	return u.Source == users.SourceLocal && u.MustChangePassword && !since.IsZero() &&
		time.Since(since) > s.conf().TempSignInMaxAge()
}

// signInError is a refused sign-in, with the status and words to send.
type signInError struct {
	status     int
	code       string
	msg        string
	retryAfter time.Duration
}

func (e *signInError) Error() string { return e.msg }

var (
	errWrongCredentials = &signInError{status: http.StatusUnauthorized, code: "wrong_credentials",
		msg: "Username and password don't match."}
	errDisabled = &signInError{status: http.StatusForbidden, code: "disabled",
		msg: "This account is disabled. Ask an admin to enable it."}
	// errBuiltinOff refuses a passkey of the built-in admin while it is
	// turned off: the passkey proved who it is, so it may know.
	errBuiltinOff = &signInError{status: http.StatusForbidden, code: "disabled",
		msg: "The built-in admin is turned off. Sign in with your own account, or ask an admin to turn it on. Locked out? Run signalith passwd on the server."}
	errTenantOff = &signInError{status: http.StatusForbidden, code: "tenant_disabled",
		msg: "Your organization's access to Signalith is turned off. Ask your provider."}
	errPasswordExpired = &signInError{status: http.StatusForbidden, code: "password_expired",
		msg: "Your directory password has expired or must be changed. Change it (for example by signing in to Windows), then sign in here again."}
	// errTempPasswordExpired refuses a temporary password older than
	// auth.temp_password_max_age. It is answered only to the right
	// password, which the person was given.
	errTempPasswordExpired = &signInError{status: http.StatusForbidden, code: "temporary_password_expired",
		msg: "This temporary password has expired. Ask an admin to reset your password."}
	errNoRole = &signInError{status: http.StatusForbidden, code: "not_in_group",
		msg: "Your directory account is not in a group that can use Signalith. Ask an admin to add you to one."}
	errDirectoryDown = &signInError{status: http.StatusServiceUnavailable, code: "directory_unavailable",
		msg: "Signalith could not reach the directory server to check your password. Try again in a minute, or ask an admin."}
	errDegraded = &signInError{status: http.StatusServiceUnavailable, code: "degraded", retryAfter: time.Minute,
		msg: "OpenSearch cannot be used right now, so only admins can sign in. Try again later."}
	// errHashBusy refuses a sign-in while every password hash slot
	// stays taken (hashSlot).
	errHashBusy = &signInError{status: http.StatusServiceUnavailable, code: "busy", retryAfter: 5 * time.Second,
		msg: "Signalith is checking many sign-ins right now. Try again in a few seconds."}
	errDirectoryBusy = &signInError{status: http.StatusServiceUnavailable, code: "directory_unavailable", retryAfter: 30 * time.Second,
		msg: "Signalith is checking many directory sign-ins right now. Try again in a minute."}
)

func writeSignInError(w http.ResponseWriter, err error) {
	var se *signInError
	if !errors.As(err, &se) {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if se.retryAfter > 0 {
		w.Header().Set("Retry-After", fmt.Sprint(int(math.Ceil(se.retryAfter.Seconds()))))
	}
	writeJSON(w, se.status, map[string]any{"error": se.msg, "code": se.code})
}

// lockedOut is the answer to a sign-in the limits refused (see
// auth.Limiter).
func lockedOut(rf *auth.Refusal) error {
	var msg string
	switch rf.Reason {
	case auth.ReasonBusy:
		msg = "Too many sign-in attempts at the same time. Wait a few seconds, then try again."
	case auth.ReasonSlowed:
		msg = "Many wrong passwords were tried for this account, so sign-ins to it from new browsers are slowed down. " +
			"Try again in " + waitText(rf.Wait) + ", or use a browser you have signed in to this account with before."
	default:
		msg = "Too many failed sign-ins. Try again in " + waitText(rf.Wait) + "."
	}
	return &signInError{status: http.StatusTooManyRequests, code: "locked_out", retryAfter: rf.Wait, msg: msg}
}

// waitText says how long a wait is in whole seconds or minutes, rounded
// up: "a minute", "15 minutes", "8 seconds".
func waitText(d time.Duration) string {
	secs := max(int(math.Ceil(d.Seconds())), 1)
	switch {
	case secs == 1:
		return "a second"
	case secs < 60:
		return fmt.Sprintf("%d seconds", secs)
	case secs <= 60:
		return "a minute"
	}
	return fmt.Sprintf("%d minutes", (secs+59)/60)
}

// knownCookiePrefix starts the name of the cookie that marks a browser as
// one that signed in to an account before; the rest of the name stands
// for the account (auth.BrowserKey.CookieSuffix). It is HTTPS-only, for
// this exact host and every path (the __Host- prefix), like the session
// cookie.
const knownCookiePrefix = "__Host-signalith_known_"

// browserKey signs the known-browser cookies; one kept in memory when
// none was given.
func (s *Server) browserKey() *auth.BrowserKey {
	s.sessions()
	return s.KnownBrowsers
}

// passwordVersion changes whenever account's password does, for the
// passwords Signalith keeps itself: the built-in admin's and local users'.
// A known-browser cookie is only good for the version it was made with, so
// changing or resetting the password makes every browser a stranger to
// the account again. Directory passwords are not seen here.
func (s *Server) passwordVersion(account string) string {
	login := users.LoginName(account)
	if s.isBuiltin(login) {
		if s.SharedUsers != nil {
			// The same on every server.
			return "builtin:" + s.builtinHash()
		}
		return "builtin:" + s.conf().AdminPasswordVersion()
	}
	if v := s.userStore().PasswordVersion(login); v != "" {
		return "local:" + v
	}
	return "directory"
}

// knownBrowser returns the id from a valid known-browser cookie for
// account, if the request has one.
func (s *Server) knownBrowser(r *http.Request, account string) (string, bool) {
	key := s.browserKey()
	name := knownCookiePrefix + key.CookieSuffix(account)
	version, now := "", time.Now()
	for _, c := range r.Cookies() {
		if c.Name != name {
			continue
		}
		if version == "" {
			version = s.passwordVersion(account)
		}
		if id, ok := key.Check(account, version, c.Value, now); ok {
			return id, true
		}
	}
	return "", false
}

// rememberBrowser marks the browser as one that has signed in to each of
// the accounts named (the name typed and the account's own name), so the
// account's slow-down for strangers does not apply to it. The cookie is
// HTTPS-only, so over plain HTTP nothing is remembered.
func (s *Server) rememberBrowser(w http.ResponseWriter, r *http.Request, names ...string) {
	if !s.secureCookie(r) {
		return
	}
	key, now := s.browserKey(), time.Now()
	seen := map[string]bool{}
	for _, n := range names {
		account := strings.ToLower(users.LoginName(n))
		if account == "" || seen[account] {
			continue
		}
		seen[account] = true
		http.SetCookie(w, &http.Cookie{Name: knownCookiePrefix + key.CookieSuffix(account),
			Value: key.Issue(account, s.passwordVersion(account), now), Path: "/",
			MaxAge: int(auth.KnownBrowserAge.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	}
}

// beginAttempt starts a password check that counts toward the sign-in
// limits (see auth.Limiter), or returns the locked-out error. browser
// names a signed-in session making the check, if any; otherwise a
// known-browser cookie for the account counts.
func (s *Server) beginAttempt(r *http.Request, from clientInfo, account, browser string) (*auth.Attempt, error) {
	account = users.LoginName(account)
	c := auth.Client{Address: from.key(), Shared: from.Shared, Browser: browser, Version: s.passwordVersion(account)}
	if c.Browser == "" {
		if id, ok := s.knownBrowser(r, account); ok {
			c.Browser = "cookie:" + id
		}
	}
	a, err := s.limiter().Begin(c, account)
	var rf *auth.Refusal
	if errors.As(err, &rf) {
		return nil, lockedOut(rf)
	}
	return a, err
}

// signInFailsAMinute is the most failed sign-ins written to the audit
// log in a minute from all clients together, and signInFailsPerClient
// from one client (an IPv4 address or IPv6 /64). Anyone can fail a
// sign-in with a made-up name, and a sender with many addresses, or
// behind a shared one, is held back by no per-address limit.
const (
	signInFailsAMinute   = 120
	signInFailsPerClient = 10
)

// auditSignInFailure says whether a failed sign-in goes to the audit log,
// as how many of the client's failures the record stands for (0: none):
// always when it started a lock or slow-down (the audit alerts tell of
// lockouts), else within signInFailsPerClient and signInFailsAMinute.
// Only the failure that starts one is exempt: once an account is slowed,
// every guess at it is (Failure.LockedOut), and those must stay within
// the caps. A wrong two-step code after a right password (code) has a
// budget of its own, so wrong passwords and made-up names cannot crowd
// out the records that say someone has the password. What the totals
// leave out is said in one record (logSkipped).
func (s *Server) auditSignInFailure(from clientInfo, f auth.Failure, code bool) int {
	counter, what := &s.signInFailed, "failed sign-ins"
	if code {
		counter, what = &s.codeFailed, "wrong two-step codes"
	}
	n, skipped := counter.noteUpTo(from.key(), time.Now(), signInFailsPerClient, signInFailsAMinute)
	s.logSkipped(what, skipped)
	if n == 0 && f.Started() {
		n = 1
	}
	return n
}

// noteFailure logs what a wrong password led to beyond the failure
// itself: an address locked for every account may be many people behind
// one proxy or NAT, which can be listed so that it never is.
func (s *Server) noteFailure(from clientInfo, f auth.Failure) {
	if f.AddressLocked {
		s.Log.Warn("sign-ins from this address are paused after too many wrong passwords. If many people reach Signalith through it, "+
			"list it on the Settings page. If it is a reverse proxy that sets X-Forwarded-For itself, list it under Trusted reverse proxies (server.trusted_proxies) "+
			"and choose X-Forwarded-For under Client address header (server.client_header). Otherwise list it under Proxies and gateways (server.shared_addresses)",
			append([]any{"audit", true}, append(from.logAttrs(), "minutes", int(s.limiter().Lockout.Minutes()))...)...)
	}
}

// The longest username and password signIn checks, in bytes: past any
// name an account can have, and past users.MaxPasswordLength characters
// in any script.
const (
	maxSignInName     = 256
	maxSignInPassword = 4 * users.MaxPasswordLength
)

// signIn checks a username and password for the sign-in page or Basic
// auth: the built-in admin first, then local users, then the directory.
// A local username is never looked up in the directory. Wrong passwords
// count toward the limits (see auth.Limiter), and every attempt is logged
// without the password.
func (s *Server) signIn(r *http.Request, name, password string, step secondFactor, method string) (*principal, error) {
	from := s.client(r)
	name = strings.TrimSpace(name)
	if len(name) > maxSignInName || len(password) > maxSignInPassword {
		// No account has such a name or password: refused before the
		// limits, the password check and the audit log, so a guesser
		// cannot make the server keep or write what was sent.
		s.Log.Debug("sign-in refused: username or password too long", slices.Concat(from.logAttrs(), []any{"method", method})...)
		return nil, errWrongCredentials
	}
	attempt, err := s.beginAttempt(r, from, name, "")
	if err != nil {
		return nil, err
	}
	// The Users page shows how each user last signed in.
	ctx := clusterauth.WithMethod(r.Context(), method)
	p, reason, err := s.checkCredentials(ctx, name, password)
	if err == nil {
		reason, err = s.secondStep(r, ctx, p, method, step)
	}
	if errors.Is(err, errMFANeeded) {
		// The password was right; the sign-in page now asks for the
		// code. That is no guess refused, nor a sign-in yet.
		attempt.Done()
		s.Log.Info("password accepted, waiting for the two-step code", slices.Concat([]any{"audit", true, "user", p.Username}, from.logAttrs(),
			[]any{"method", method})...)
		// The caller says what the second step can be (stepNeeded).
		return p, err
	}
	if err != nil {
		var f auth.Failure
		if errors.Is(err, errWrongCredentials) || errors.Is(err, errWrongCode) || errors.Is(err, errCodesLocked) ||
			errors.Is(err, errPasskeyWrong) || errors.Is(err, errPasskeyCloned) {
			f = attempt.Fail()
		} else {
			// Unreachable directory, or a right password for an account
			// that may not sign in: no guess was refused.
			attempt.Done()
		}
		// Codes from the app stop working for the account past
		// users.MaxCodeFailures wrong codes in a row, from anywhere: the
		// failure that does it is always recorded, as a lockout.
		codesLocked := errors.Is(err, errCodesLocked) || p != nil && p.codeFailures >= users.MaxCodeFailures
		lockedNow := p != nil && p.codeFailures == users.MaxCodeFailures
		attrs := slices.Concat([]any{"user", name}, from.logAttrs(), []any{"method", method, "reason", reason, "locked_out", f.LockedOut() || codesLocked})
		if codesLocked {
			attrs = append(attrs, "codes_locked", true)
		}
		code := errors.Is(err, errWrongCode) || errors.Is(err, errCodesLocked) || errors.Is(err, errPasskeyWrong) || errors.Is(err, errPasskeyCloned)
		n := s.auditSignInFailure(from, f, code)
		if n == 0 && lockedNow {
			n = 1
		}
		if n > 0 {
			if n > 1 {
				// This client's failures since its last record.
				attrs = append(attrs, "failures", n)
			}
			s.Log.Warn("sign-in failed", slices.Concat([]any{"audit", true}, attrs)...)
		} else {
			s.Log.Debug("sign-in failed", attrs...)
		}
		s.noteFailure(from, f)
		return nil, err
	}
	attempt.Succeed()
	s.notePlainSignIn(r)
	s.noteName(r)
	attrs := []any{"method", method}
	if method == "session" {
		attrs = append(attrs, s.noticeLog()...)
	}
	if p.breakGlass {
		// The audit alert for the built-in admin's sign-ins says so.
		attrs = append(attrs, "break_glass", true)
	}
	if p.ShortPassword {
		// A password set before 15 characters were asked for.
		attrs = append(attrs, "short_password", true)
	}
	if p.codeUsed != nil {
		attrs = append(attrs, "mfa", string(p.codeUsed.Kind))
		if p.codeUsed.Kind == users.CodeRecovery {
			attrs = append(attrs, "recovery_codes_left", p.codeUsed.Left)
		}
	}
	s.Log.Info("signed in", slices.Concat([]any{"audit", true, "user", p.Username, "role", p.Role, "source", p.Source}, from.logAttrs(), attrs)...)
	return p, nil
}

// checkCredentials does the checking for signIn and returns why it
// refused, for the log.
func (s *Server) checkCredentials(ctx context.Context, name, password string) (*principal, string, error) {
	if name == "" || password == "" {
		return nil, "empty username or password", errWrongCredentials
	}
	// The password hash checks below are bounded for the whole server
	// (SH-17): the limits per address do not stop many addresses from
	// keeping every CPU busy with bcrypt.
	hashDone, err := s.hashSlot(ctx)
	if err != nil {
		return nil, "too many sign-ins being checked at once", errHashBusy
	}
	defer hashDone()
	store := s.userStore()
	if s.isBuiltin(name) {
		if s.builtinOff() {
			// Answered as a wrong password, in the same time, so the
			// well-known name never confirms a guessed password.
			store.WasteTime(name, password)
			return nil, "built-in admin turned off", errWrongCredentials
		}
		ok, local := s.checkBuiltinPassword(password, true)
		hashDone()
		if !ok {
			return nil, "wrong password", errWrongCredentials
		}
		store.RecordBuiltinSignIn(ctx)
		p := s.builtinPrincipal()
		p.breakGlass = local
		return p, "", nil
	}
	if u, ok := store.Get(name); ok && u.Source == users.SourceLocal {
		ok := store.CheckPassword(u.Username, password)
		hashDone()
		if !ok {
			return nil, "wrong password", errWrongCredentials
		}
		if u.Disabled {
			return nil, "account disabled", errDisabled
		}
		if s.tempPasswordExpired(u) {
			return nil, "temporary password expired", errTempPasswordExpired
		}
		if u.Tenant != "" && !s.tenantUsable(u.Tenant) {
			return nil, fmt.Sprintf("tenant %q is turned off or unknown", u.Tenant), errTenantOff
		}
		p := principalFromUser(u)
		if err := s.degradedRefusal(p); err != nil {
			return nil, "OpenSearch cannot be used, and only admins may sign in then", err
		}
		store.RecordSignIn(ctx, u.Username)
		// Only whether it is short is kept, for the Security page and
		// for the change it asks of a session (noteShortPassword).
		p.ShortPassword = users.ShortPassword(password)
		store.NoteShortPassword(ctx, u.Username, p.ShortPassword)
		return p, "", nil
	}
	d := s.dir()
	if !d.Enabled() {
		store.WasteTime(name, password)
		return nil, "no such user", errWrongCredentials
	}
	// DOMAIN\name is looked up as name, so a local or built-in name with a
	// domain in front is refused without asking the directory.
	login := users.LoginName(name)
	if !strings.EqualFold(login, name) {
		if u, ok := store.Get(login); s.isBuiltin(login) || (ok && u.Source == users.SourceLocal) {
			store.WasteTime(name, password)
			return nil, "a domain in front of a local user's or the built-in admin's name", errWrongCredentials
		}
	}
	// A local name costs a password hash check. Do the same work for every
	// other name, alongside the directory lookup, so the time a refusal
	// takes does not tell which names are local users.
	hashed := make(chan struct{})
	go func() {
		defer close(hashed)
		store.WasteTime(name, password)
		// The slot is not held while the directory answers.
		hashDone()
	}()
	defer func() { <-hashed }()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	release, err := s.directorySlot(ctx)
	if err != nil {
		return nil, "too many directory sign-ins at once", errDirectoryBusy
	}
	du, err := d.Authenticate(ctx, name, password)
	release()
	var sie *users.SignInError
	var de *users.DirectoryError
	if errors.As(err, &sie) && sie.Revoke != "" {
		// The directory has taken this person's access away: end it here
		// too, sessions included.
		who := login
		if du != nil && du.Username != "" {
			who = du.Username
		}
		s.revokeDirectoryUser(ctx, who, sie.Revoke)
	}
	switch {
	case errors.As(err, &sie) && errors.Is(err, users.ErrNoRole):
		return nil, "directory: " + sie.Reason, errNoRole
	case errors.As(err, &sie) && errors.Is(err, users.ErrPasswordExpired):
		return nil, "directory: " + sie.Reason, errPasswordExpired
	case errors.As(err, &sie):
		return nil, "directory: " + sie.Reason, errWrongCredentials
	case errors.As(err, &de):
		return nil, fmt.Sprintf("directory unavailable (%s at %s): %s", de.Code, de.Server, de.Detail()), errDirectoryDown
	case err != nil:
		return nil, "directory: " + err.Error(), errDirectoryDown
	}
	if err := s.degradedRefusal(&principal{Username: du.Username, Source: users.SourceDirectory}); err != nil {
		return nil, "OpenSearch cannot be used, and only admins may sign in then", err
	}
	before, _ := store.Get(users.NormalizeUsername(du.Username))
	u, err := store.SeeDirectoryUser(ctx, *du)
	if err == nil {
		s.noteGrantTakenBack(before, u, "directory")
	}
	if errors.Is(err, users.ErrExists) || errors.Is(err, users.ErrReserved) {
		return nil, fmt.Sprintf("directory user %s has the name of a local user or the built-in admin", du.Username), errWrongCredentials
	}
	if err != nil {
		return nil, "could not save the directory user: " + err.Error(),
			&signInError{status: http.StatusInternalServerError, code: "store_failed", msg: "Signalith could not save your sign-in. Ask an admin to check the server log."}
	}
	if u.Disabled {
		return nil, "account disabled in Signalith", errDisabled
	}
	s.directoryChecked(u.Username, d.Revision())
	return principalFromUser(u), "", nil
}

// noteGrantTakenBack audits a grant to work in all tenants that a role
// change from the directory or the identity provider took back (AUTH-02).
func (s *Server) noteGrantTakenBack(before, after users.User, by string) {
	if before.AllTenants && !after.AllTenants {
		s.Log.Info("user tenant access taken back: default tenant only", "audit", true, "user", after.Username, "reason", "role changed", "by", by)
	}
}

// ---- checking directory users again ----

// directoryRecheck is how often a signed-in directory user is looked up
// again with the service account. Someone removed from their groups, or
// disabled or deleted in the directory, loses access within about this
// long; a change to the directory settings is checked at their next
// request.
const directoryRecheck = 5 * time.Minute

// maxDirectoryChecks bounds how many directory sign-ins and checks run at
// once, so a burst of sign-ins cannot tie up every connection.
const maxDirectoryChecks = 32

type dirCheck struct {
	at      time.Time
	rev     uint64
	running bool
}

// hashWait is how long a sign-in waits for a password hash slot before
// it is refused (errHashBusy), unless Server.hashWait is set.
const hashWait = 2 * time.Second

// hashSlots is how many password hashes (bcrypt, about a quarter of a
// second of one CPU each) are checked or made at once on this server.
func hashSlots() int { return max(2, runtime.GOMAXPROCS(0)) }

// hashSlot waits for a free password hash slot, for at most hashWait,
// and returns a function that frees it, which may be called more than
// once. Every password checked or hashed for a request takes one: sign-in,
// HTTP Basic auth, entering the password again and changing your own.
func (s *Server) hashSlot(ctx context.Context) (func(), error) {
	s.hashSlotsOnce.Do(s.makeHashSlots)
	wait := hashWait
	if s.hashWait > 0 {
		wait = s.hashWait
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case s.hashSlots <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-s.hashSlots }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, errors.New("too many passwords being checked")
	}
}

// adminHashSlot is hashSlot for an admin setting a password (adding a
// user, resetting one): it also takes one of half as many admin slots,
// so user management can never hold every slot sign-ins need (AUTH-04).
func (s *Server) adminHashSlot(ctx context.Context) (func(), error) {
	s.hashSlotsOnce.Do(s.makeHashSlots)
	t := time.NewTimer(hashWait)
	defer t.Stop()
	select {
	case s.adminHashSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, errors.New("too many passwords being set")
	}
	done, err := s.hashSlot(ctx)
	if err != nil {
		<-s.adminHashSlots
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { done(); <-s.adminHashSlots }) }, nil
}

// makeHashSlots makes this server's password hash slots.
func (s *Server) makeHashSlots() {
	s.hashSlots = make(chan struct{}, hashSlots())
	s.adminHashSlots = make(chan struct{}, max(1, hashSlots()/2))
}

// ShareHashSlots has t use s's password hash slots, so the servers of
// every tenant in one process share one limit with the front server
// (AUTH-04). Call it before t answers any request.
func (s *Server) ShareHashSlots(t *Server) {
	s.hashSlotsOnce.Do(s.makeHashSlots)
	t.hashSlotsOnce.Do(func() { t.hashSlots, t.adminHashSlots = s.hashSlots, s.adminHashSlots })
}

// directorySlot waits for a free directory connection, for at most 10
// seconds, and returns a function that frees it.
func (s *Server) directorySlot(ctx context.Context) (func(), error) {
	s.dirSlotsOnce.Do(func() { s.dirSlots = make(chan struct{}, maxDirectoryChecks) })
	t := time.NewTimer(10 * time.Second)
	defer t.Stop()
	select {
	case s.dirSlots <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-s.dirSlots }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, errors.New("too many directory connections")
	}
}

// directoryChecked notes that the directory was just asked about a user,
// with the settings of revision rev, so the next check waits.
func (s *Server) directoryChecked(name string, rev uint64) {
	s.checksMu.Lock()
	defer s.checksMu.Unlock()
	if s.dirChecks == nil {
		s.dirChecks = map[string]dirCheck{}
	}
	s.dirChecks[name] = dirCheck{at: time.Now(), rev: rev}
}

// recheckDirectoryUser starts a look at the directory for a signed-in
// directory user, in the background, when the last one is older than
// directoryRecheck or the directory settings have changed since. The
// result applies from their next request: a new role, or their sessions
// end when the directory no longer lets them in.
func (s *Server) recheckDirectoryUser(name string) {
	every := s.DirectoryRecheck
	if every <= 0 {
		every = directoryRecheck
	}
	rev := s.dir().Revision()
	s.checksMu.Lock()
	if s.dirChecks == nil {
		s.dirChecks = map[string]dirCheck{}
	}
	c, seen := s.dirChecks[name]
	if c.running || (seen && c.rev == rev && time.Since(c.at) < every) {
		s.checksMu.Unlock()
		return
	}
	settingsChanged := seen && c.rev != rev
	c.running = true
	s.dirChecks[name] = c
	s.checksMu.Unlock()
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		s.runDirectoryRecheck(name, rev, settingsChanged)
	}()
}

func (s *Server) runDirectoryRecheck(name string, rev uint64, settingsChanged bool) {
	defer s.directoryChecked(name, rev)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	release, err := s.directorySlot(ctx)
	var du *users.DirectoryUser
	if err == nil {
		du, err = s.dir().Lookup(ctx, name)
		release()
	}
	var sie *users.SignInError
	switch {
	case err == nil && users.NormalizeUsername(du.Username) != name:
		s.revokeDirectoryUser(ctx, name, "renamed in the directory to "+du.Username)
	case err == nil:
		before, _ := s.userStore().Get(name)
		u, changed, err := s.userStore().RefreshDirectoryUser(ctx, name, *du)
		if err == nil && changed && u.Role != before.Role {
			s.Log.Info("directory user's role changed", "audit", true, "user", name, "from", before.Role, "to", u.Role, "by", "directory")
			s.noteGrantTakenBack(before, u, "directory")
		}
	case errors.As(err, &sie) && sie.Revoke != "":
		s.revokeDirectoryUser(ctx, name, sie.Revoke)
	case errors.Is(err, users.ErrDirectoryOff):
		// Directory users cannot use Signalith while it is off.
	default:
		// The directory could not be asked. Access stays as it was and is
		// checked again after the usual wait; but a role given under
		// settings that have changed since is not trusted, so those
		// sessions end.
		ended := 0
		if settingsChanged {
			ended = s.sessions().EndUser(ctx, name, "")
		}
		s.Log.Warn("could not check a directory user with the directory", "user", name, "err", err, "sessions_ended", ended)
	}
}

// revokeDirectoryUser takes away a directory user's access after the
// directory refused them, and ends their sessions. Names that are not
// directory users are ignored.
func (s *Server) revokeDirectoryUser(ctx context.Context, name, reason string) {
	u, changed, err := s.userStore().RefuseDirectoryUser(ctx, name, reason)
	if err != nil {
		// The record could not be changed, as while the cluster takes
		// the users over: the user's sessions end all the same. Their
		// session epoch did not move on, so EndUser deletes them, and
		// counts only those it really ended.
		if cur, ok := s.userStore().Get(name); ok && cur.Source == users.SourceDirectory {
			if ended := s.sessions().EndUser(ctx, cur.Username, ""); ended > 0 {
				s.Log.Warn("directory user lost access", "audit", true, "user", cur.Username, "reason", reason, "sessions_ended", ended, "by", "directory", "err", err)
			}
		}
		return
	}
	ended := s.sessions().EndUser(ctx, u.Username, "")
	if changed || ended > 0 {
		s.Log.Warn("directory user lost access", "audit", true, "user", u.Username, "reason", reason, "sessions_ended", ended, "by", "directory")
	}
	if changed {
		s.noteTokensKeptBy("directory", u.Username)
	}
}

// How long checked Basic credentials are remembered. Keys include the
// password hash (or the directory settings' revision), so a changed
// password or setting is never served from the cache; the shorter time
// for directory users bounds how long a password changed in the directory
// keeps working here.
const (
	basicCacheLocal     = 10 * time.Minute
	basicCacheDirectory = 2 * time.Minute
)

// credCache remembers recently checked Basic credentials by a hash, so
// API clients do not pay for bcrypt or a directory round trip on every
// request. Only successes are kept.
type credCache struct {
	mu sync.Mutex
	m  map[[32]byte]credEntry
}

type credEntry struct {
	user  string
	until time.Time
}

func (c *credCache) get(key [32]byte) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok {
		return "", false
	}
	if time.Now().After(e.until) {
		delete(c.m, key)
		return "", false
	}
	return e.user, true
}

func (c *credCache) put(key [32]byte, user string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[[32]byte]credEntry{}
	}
	if len(c.m) >= 10000 {
		now := time.Now()
		for k, e := range c.m {
			if now.After(e.until) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= 10000 {
			clear(c.m)
		}
	}
	c.m[key] = credEntry{user: user, until: time.Now().Add(ttl)}
}

// credentialKey identifies a username and password together with what
// they were checked against.
func (s *Server) credentialKey(user, pass string) ([32]byte, time.Duration) {
	version, ttl := "", basicCacheLocal
	switch {
	case s.isBuiltin(user):
		version = "builtin:" + s.builtinHash()
	case s.userStore().PasswordVersion(user) != "":
		version = "local:" + s.userStore().PasswordVersion(user)
	default:
		version, ttl = fmt.Sprintf("directory:%d", s.dir().Revision()), basicCacheDirectory
	}
	mac := hmac.New(sha256.New, credKeySecret())
	mac.Write([]byte(user + "\x00" + pass + "\x00" + version))
	var key [32]byte
	copy(key[:], mac.Sum(nil))
	return key, ttl
}

// credKeySecret keys the credential cache's HMAC. It is random per
// process and never stored, so a cache key seen in a memory dump cannot
// be used to guess the password offline.
var credKeySecret = sync.OnceValue(func() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
})

// checkBasic checks HTTP Basic credentials, from the cache when it can.
func (s *Server) checkBasic(r *http.Request, user, pass string) (*principal, error) {
	key, ttl := s.credentialKey(user, pass)
	if name, ok := s.creds.get(key); ok {
		if p := s.principalFor(name); p != nil {
			if err := s.degradedRefusal(p); err != nil {
				return nil, err
			}
			if s.basicBlocked(p) {
				// Two-step sign-in was turned on or required since.
				return nil, errMFABasic
			}
			return p, nil
		}
	}
	p, err := s.signIn(r, user, pass, secondFactor{}, "basic")
	if err != nil {
		return nil, err
	}
	// The break-glass password works only while the shared settings
	// cannot be used: it is checked again each time.
	if !p.breakGlass {
		s.creds.put(key, p.Username, ttl)
	}
	return p, nil
}
