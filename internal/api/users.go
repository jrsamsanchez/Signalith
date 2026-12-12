// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/auth"
	"github.com/jrsamsanchez/signalith/internal/clusterauth"
	"github.com/jrsamsanchez/signalith/internal/tenants"
	"github.com/jrsamsanchez/signalith/internal/users"
)

func (s *Server) routeUsers(api *router) {
	api.self("GET /api/me", s.handleMe)
	api.self("POST /api/me/password", s.handleChangeOwnPassword)
	s.routeMFA(api)
	s.routePasskeys(api)
	s.routeRecheck(api)
	s.routeSessions(api)

	api.admin("GET /api/users", s.handleListUsers)
	api.sensitive("POST /api/users", s.handleCreateUser)
	api.sensitive("PUT /api/users/{username}", s.handleUpdateUser)
	api.sensitive("DELETE /api/users/{username}", s.handleDeleteUser)
	api.sensitive("POST /api/users/{username}/password", s.handleResetPassword)

	api.admin("GET /api/auth/directory", s.handleGetDirectory)
	api.sensitive("PUT /api/auth/directory", s.handlePutDirectory)
	api.admin("POST /api/auth/directory/test", s.handleTestDirectory)
	api.admin("POST /api/auth/directory/test-user", s.handleTestDirectoryUser)
}

// audit logs a change someone made, with who and from where. Passwords
// are never passed here.
//
// A public demo's visitor changes nothing, but some of what it may read
// is audited for users (an evidence report or case file taken away): as
// for its searches (auditSearch), its lines go only to the server's log,
// so anonymous visitors cannot grow the audit records (AUTHZ-02).
func (s *Server) audit(r *http.Request, msg string, args ...any) {
	if p := principalOf(r); p != nil && p.Source == sourceDemo {
		s.Log.Info(msg, slices.Concat([]any{"demo", true, "by", userOf(r)}, s.client(r).logAttrs(), args)...)
		return
	}
	// A tenant's server tags every line of its log with the tenant
	// already; the default tenant's server tags those it writes for one.
	// The ID logged is the registry's, found by comparing, never a value
	// taken from the request or its session.
	if p := principalOf(r); s.TenantID == "" && s.Tenants != nil && p != nil && p.Active != "" && p.Active != tenants.Default {
		id := "unknown"
		list, _ := s.Tenants.List()
		for _, t := range list {
			if t.ID == p.Active {
				id = t.ID
			}
		}
		args = append(slices.Clip(args), "tenant", id)
	}
	s.Log.Info(msg, slices.Concat([]any{"audit", true, "by", userOf(r)}, s.client(r).logAttrs(), args)...)
}

// ---- the signed-in user ----

// meView describes the signed-in user for the UI.
func meView(p *principal) map[string]any {
	return map[string]any{
		"user":                 p.Username, // older UI code reads this
		"username":             p.Username,
		"name":                 p.Name,
		"email":                p.Email,
		"role":                 p.Role,
		"role_label":           p.Role.Label(),
		"source":               p.Source,
		"must_change_password": p.MustChangePassword,
		// Why: the password is shorter than users.MinPasswordLength and
		// the account has no second step (noteShortPassword).
		"password_too_short": p.ShortChange,
		"mfa":                p.MFA,
		"must_setup_mfa":     p.MustSetupMFA,
		// Only local users' passwords are kept by Signalith, and the
		// built-in admin's once it is shared by the servers of a cluster,
		// or while it is the first one Signalith made.
		"can_change_password": p.Source == users.SourceLocal || (p.Source == users.SourceBuiltin && (p.shared || p.MustChangePassword)),
		"auth":                p.Method,
		// The tenant the user belongs to ("" for the provider's own
		// users) and the one they work in now.
		"tenant": p.Tenant,
		// A new session of a tenant user has no Active yet (WF3-09).
		"active_tenant": cmp.Or(p.Active, p.Tenant, tenants.Default),
		// The public demo's visitor, who only reads (see docs/demo.md).
		"demo": p.Source == sourceDemo,
	}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	me := meView(p)
	// The Search page starts with the default time range set on the
	// Settings page, until someone picks another.
	me["search_default_earliest"] = s.conf().Search.DefaultEarliest
	// Every page asks this first: an admin who gets here at a new web
	// address after a restart moved it confirms that it works.
	if p.runsServer() && !p.MustChangePassword {
		s.confirmMove(r)
	}
	writeJSON(w, http.StatusOK, me)
}

// handleChangeOwnPassword lets local users change their own password. It
// is also how a temporary password is replaced after signing in, and how
// the built-in admin replaces the first password Signalith made.
func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	switch {
	case p.Source == users.SourceBuiltin && s.SharedUsers == nil && !p.MustChangePassword:
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "builtin",
			"error": "The built-in admin's password is kept on the server. Change it there with signalith passwd, then restart Signalith. " +
				"With the Docker quick start, from the Signalith folder: docker compose -f deploy/docker/docker-compose.yml exec signalith signalith passwd, " +
				"then docker compose -f deploy/docker/docker-compose.yml restart signalith"})
		return
	case p.Source == users.SourceDirectory:
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "directory",
			"error": "Your password belongs to your directory (Active Directory or LDAP). Change it there."})
		return
	case p.Source == users.SourceSSO:
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "sso",
			"error": "You sign in with your organization's identity provider, so Signalith has no password of yours. Change it there."})
		return
	}
	if !s.usersWritable(w) {
		return
	}
	builtin := p.Source == users.SourceBuiltin
	from := s.client(r)
	// A signed-in session counts as a browser of its own: the account's
	// slow-down for strangers does not apply to it.
	attempt, err := s.beginAttempt(r, from, p.Username, sessionBrowser(p))
	if err != nil {
		writeSignInError(w, err)
		return
	}
	// Checking the current password and hashing the new one take a
	// password hash slot, like a sign-in, and nothing more.
	hashDone, err := s.hashSlot(r.Context())
	if err != nil {
		attempt.Done()
		writeSignInError(w, errHashBusy)
		return
	}
	defer hashDone()
	right := false
	if builtin {
		right, _ = s.checkBuiltinPassword(req.Current, false)
	} else {
		right = s.userStore().CheckPassword(p.Username, req.Current)
	}
	if !right {
		f := attempt.Fail()
		s.Log.Warn("password change refused", slices.Concat([]any{"audit", true, "user", p.Username}, from.logAttrs(),
			[]any{"reason", "wrong current password", "locked_out", f.LockedOut()})...)
		s.noteFailure(from, f)
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "wrong_password", "field": "current_password",
			"error": "Your current password is not right."})
		return
	}
	attempt.Succeed()
	if !builtin {
		if u, ok := s.userStore().Get(p.Username); ok && s.tempPasswordExpired(u) {
			s.Log.Warn("password change refused", slices.Concat([]any{"audit", true, "user", p.Username}, from.logAttrs(),
				[]any{"reason", "temporary password expired"})...)
			writeSignInError(w, errTempPasswordExpired)
			return
		}
	}
	// The new password is compared as the hash keeps it, normalized: a
	// look-alike of the current one (full-width letters, or accents
	// composed another way) is the same password, and taking it would
	// end a temporary password's expiry without changing anything.
	if subtle.ConstantTimeCompare([]byte(users.NormalizePassword(req.New)), []byte(users.NormalizePassword(req.Current))) == 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "same_password", "field": "new_password",
			"error": "Choose a new password that is different from the current one. A password that only looks different (such as full-width letters) counts as the same."})
		return
	}
	np, err := s.setOwnPassword(changeContext(r), p, req.New)
	hashDone()
	if errors.Is(err, users.ErrBusy) {
		writeUserError(w, err)
		return
	}
	var ke keepError
	if errors.As(err, &ke) {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err != nil && sharedError(w, err) {
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "invalid_password", "field": "new_password", "error": err.Error()})
		return
	}
	// Other browsers signed in as this user are signed out (on servers
	// that share the users file, when they next make a request), and are
	// strangers to the account until they sign in with the new password;
	// this one stays known.
	keep := p.token
	if s.SharedUsers != nil && p.Method == "session" && p.token != "" {
		// The new password moved the user's session epoch on, which ends
		// every session of theirs on every server, this one's too: it
		// gets a new session in the new epoch instead.
		token, err := s.startSession(r, np, p.remember)
		if err != nil {
			s.Log.Warn("password changed, but no new session could be started; sign in again with the new password", "user", p.Username, "err", err)
		} else {
			s.setSessionCookie(w, r, token, s.keepSignedIn(np, p.remember))
			s.sessions().Delete(r.Context(), p.token)
			keep = token
		}
	}
	ended := s.sessions().EndUser(r.Context(), p.Username, keep)
	if s.SharedUsers == nil {
		s.sessions().SetVersion(r.Context(), p.token, s.passwordStamp(p.Username))
	}
	if p.Method == "session" {
		s.rememberBrowser(w, r, p.Username)
	}
	s.audit(r, "password changed", "user", p.Username, "other_sessions_ended", ended)
	if builtin && p.MustChangePassword {
		s.firstPasswordChanged()
	}
	if builtin {
		// The Security page shows the new password's check at once,
		// not after the next hourly run.
		s.recheckSecurity(r)
	}
	np.Method = p.Method
	s.noteMFA(np)
	writeJSON(w, http.StatusOK, meView(np))
}

// setOwnPassword gives the signed-in user p the new password and returns
// them as they are then: a local user, or the built-in admin (the
// cluster's when the servers of a cluster share it, else this server's).
func (s *Server) setOwnPassword(ctx context.Context, p *principal, password string) (*principal, error) {
	if p.Source == users.SourceBuiltin {
		if err := users.CheckNewPassword(p.Username, password); err != nil {
			return nil, err
		}
		hash, err := users.HashPassword(password)
		if err != nil {
			return nil, err
		}
		if s.SharedUsers == nil {
			if err = s.setBuiltinHere(hash); err == nil && s.BuiltinSetHere != nil {
				s.BuiltinSetHere(context.WithoutCancel(ctx))
			}
		} else {
			err = s.SharedUsers.Docs.SetBuiltinHash(ctx, p.Username, hash)
		}
		if err != nil {
			return nil, err
		}
		return s.builtinPrincipal(), nil
	}
	u, err := s.userStore().SetPassword(ctx, p.Username, password, false)
	if err != nil {
		return nil, err
	}
	np := principalFromUser(u)
	np.shared = s.SharedUsers != nil
	return np, nil
}

// ---- managing users ----

// userView is a user as the Users page shows it. Actions lists what the
// signed-in admin may do to them: edit (name and email), role,
// reset_password, disable or enable, and delete.
type userView struct {
	Username           string     `json:"username"`
	Name               string     `json:"name"`
	Email              string     `json:"email"`
	Role               users.Role `json:"role"`
	Source             string     `json:"source"`
	Disabled           bool       `json:"disabled"`
	MustChangePassword bool       `json:"must_change_password"`
	// TempPasswordExpired is set when the temporary password is too old
	// to sign in with (auth.temp_password_max_age): reset it again.
	TempPasswordExpired bool   `json:"temp_password_expired,omitempty"`
	DN                  string `json:"dn,omitempty"`
	// Refused says why the directory no longer lets a directory user in;
	// their role is then empty.
	Refused string `json:"refused,omitempty"`
	// Pending is a single sign-on user provisioned (SCIM) who has not
	// signed in yet; their role is then empty, as it comes from their
	// groups at their first sign-in.
	Pending    bool       `json:"pending,omitempty"`
	Created    *time.Time `json:"created"`
	Updated    *time.Time `json:"updated"`
	LastSignIn *time.Time `json:"last_sign_in"`
	// LastSignInServer names the server of the last sign-in, when the
	// servers of a cluster share the users.
	LastSignInServer string `json:"last_sign_in_server,omitempty"`
	// AllTenants is whether an admin let this provider user work in
	// every tenant (admins always may).
	AllTenants bool `json:"all_tenants,omitempty"`
	// MFA is whether two-step sign-in is on for the user.
	MFA     bool     `json:"mfa"`
	You     bool     `json:"you"`
	Actions []string `json:"actions"`
	// ETag is the version of the user listed, for If-Match on a change.
	ETag string `json:"etag,omitempty"`
}

func (s *Server) viewUser(u users.User, me string) userView {
	created, updated := u.Created, u.Updated
	v := userView{Username: u.Username, Name: u.Name, Email: u.Email, Role: u.Role, Source: u.Source,
		Disabled: u.Disabled, MustChangePassword: u.MustChangePassword, DN: u.DN,
		Refused: u.Refused, Created: &created, Updated: &updated, LastSignIn: u.LastSignIn, You: strings.EqualFold(u.Username, me),
		ETag: s.userStore().ETag(u.Username), TempPasswordExpired: s.tempPasswordExpired(u)}
	if u.Refused != "" {
		v.Role = ""
	}
	if u.Pending() {
		v.Pending, v.Role = true, ""
	}
	toggle := "disable"
	if u.Disabled {
		toggle = "enable"
	}
	switch {
	case u.Source == users.SourceLocal && v.You:
		v.Actions = []string{"edit"}
	case u.Source == users.SourceLocal:
		v.Actions = []string{"edit", "role", "reset_password", toggle, "delete"}
	case v.You:
		v.Actions = []string{}
	default:
		v.Actions = []string{toggle, "delete"}
	}
	v.AllTenants = u.AllTenants
	// Work in other tenants is granted to provider analysts, by the
	// provider's admins, where there are tenants to work in.
	if !v.You && u.Tenant == "" && s.userTenant() == "" && s.Tenants != nil && u.Role == users.Analyst && !u.Pending() {
		if u.AllTenants {
			v.Actions = append(v.Actions, "tenants_off")
		} else {
			v.Actions = append(v.Actions, "tenants_on")
		}
	}
	v.MFA = s.userStore().MFAOn(u.Username)
	if v.MFA && !v.You {
		v.Actions = append(v.Actions, "reset_mfa")
	}
	if !v.You && !v.Disabled {
		v.Actions = append(v.Actions, "end_sessions")
	}
	return v
}

func (s *Server) builtinView(me string) userView {
	name := s.builtinName()
	v := userView{Username: name, Role: users.Admin, Source: users.SourceBuiltin,
		LastSignIn: s.userStore().BuiltinLastSignIn(), You: strings.EqualFold(name, me), Actions: []string{}}
	if s.SharedUsers != nil {
		if b, etag, ok := s.SharedUsers.Docs.BuiltinUser(); ok {
			created, updated := b.Created, b.Updated
			v.Created, v.Updated, v.ETag = &created, &updated, etag
		}
		if v.You {
			// The servers of a cluster share the built-in admin's
			// password, which its user may change here.
			v.Actions = []string{"change_password"}
		}
	}
	v.Disabled = s.builtinOff()
	if !v.You {
		// Another admin turns it off once they can take over, and on
		// again when it is needed.
		if v.Disabled {
			v.Actions = append(v.Actions, "enable")
		} else {
			v.Actions = append(v.Actions, "disable")
		}
	}
	v.MFA = s.userStore().MFAOn(name)
	if v.MFA && !v.You {
		v.Actions = append(v.Actions, "reset_mfa")
	}
	if !v.You && !v.Disabled {
		v.Actions = append(v.Actions, "end_sessions")
	}
	return v
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	me := userOf(r)
	list := s.userStore().List()
	out := make([]userView, 0, len(list)+1)
	// Each tenant's server lists only that tenant's users; the default
	// tenant's, the provider's own and the built-in admin.
	if s.userTenant() == "" {
		out = append(out, s.builtinView(me))
	}
	for _, u := range list {
		if u.Tenant == s.userTenant() {
			out = append(out, s.viewUser(u, me))
		}
	}
	if s.SharedUsers != nil && s.SharedUsers.Seen != nil {
		// Last sign-ins are kept apart from the users, one per server: the
		// newest, and where it was.
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		seen, err := s.SharedUsers.Seen.All(ctx)
		cancel()
		if err != nil {
			s.Log.Debug("could not read the last sign-ins", "err", err)
		}
		for i := range out {
			if v, ok := seen[strings.ToLower(out[i].Username)]; ok {
				at := v.At
				out[i].LastSignIn, out[i].LastSignInServer = &at, v.Node
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users":  out,
		"roles":  users.RoleInfos,
		"shared": s.SharedUsers != nil,
		// Set on a member of a cluster whose users are not shared yet.
		"shared_pending": s.usersPending(),
		"directory": map[string]any{
			"enabled":     s.dir().Enabled(),
			"from_config": s.dir().FromConfig(),
		},
	})
}

// writeUserError maps store errors to status codes. A value the form
// should mark also names its field.
func writeUserError(w http.ResponseWriter, err error) {
	// A change someone made since the page read the user (412), or users
	// kept in the shared settings that cannot be changed now (503).
	if sharedError(w, err) {
		return
	}
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, users.ErrStale):
		status = http.StatusPreconditionFailed
	case errors.Is(err, users.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, users.ErrExists), errors.Is(err, users.ErrLastAdmin), errors.Is(err, users.ErrManaged), errors.Is(err, users.ErrManagedSSO), errors.Is(err, users.ErrReserved):
		status = http.StatusConflict
	case errors.Is(err, users.ErrBusy):
		status = http.StatusServiceUnavailable
	}
	body := map[string]any{"error": err.Error()}
	var fe *users.FieldError
	if errors.As(err, &fe) {
		body["field"] = fe.Field
	}
	writeJSON(w, status, body)
}

// builtinTarget refuses changes to the built-in admin, which lives in
// signalith.yaml, or, on the servers of a cluster, in the shared
// settings, where only its own user may change its password. Other
// admins may only turn it off or on (setBuiltinDisabled).
func (s *Server) builtinTarget(w http.ResponseWriter, name string) bool {
	if !s.isBuiltin(name) {
		return false
	}
	if s.SharedUsers != nil {
		writeError(w, http.StatusConflict, errors.New("the built-in admin cannot be changed here, only turned off or on: its own user changes its password with Change password in the user menu, "+
			"or anyone with access to a server with signalith passwd"))
		return true
	}
	writeError(w, http.StatusConflict, errors.New("the built-in admin is set in signalith.yaml and can only be turned off or on here; use signalith passwd on the server to change its password"))
	return true
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string     `json:"username"`
		Name     string     `json:"name"`
		Email    string     `json:"email"`
		Role     users.Role `json:"role"`
		// Password is the temporary password; empty generates one.
		Password string `json:"password"`
		// MustChangePassword defaults to true.
		MustChangePassword *bool `json:"must_change_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Role == "" {
		req.Role = users.Viewer
	}
	generated := ""
	if req.Password == "" {
		generated = users.GeneratePasswordFor(req.Username)
		req.Password = generated
	}
	mustChange := req.MustChangePassword == nil || *req.MustChangePassword
	if t := s.userTenant(); t != "" {
		// A tenant's users are kept as name@tenant, so its admins never
		// take or learn of a name of the provider's or of another tenant.
		full, err := users.TenantUsername(req.Username, t)
		if err != nil {
			writeUserError(w, &users.FieldError{Field: "username", Err: err})
			return
		}
		req.Username = full
	}
	if s.builtinTarget(w, req.Username) || !s.usersWritable(w) {
		return
	}
	// A new user belongs to the tenant whose server makes it: a tenant's
	// admins make only their tenant's users, and only the provider's
	// users make the provider's.
	if err := s.releaseBeforeCreate(r.Context(), req.Username, userOf(r), s.userTenant() == ""); err != nil {
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	if t := s.userTenant(); t != "" && s.tenantUserCount(t) >= maxTenantUsers {
		writeError(w, http.StatusConflict, fmt.Errorf("a tenant can have at most %d users; delete one first", maxTenantUsers))
		return
	}
	// Hashing the password takes a password hash slot, as a sign-in does,
	// so admins adding users cannot keep every core busy (AUTH-04).
	hashDone, err := s.adminHashSlot(r.Context())
	if err != nil {
		writeSignInError(w, errHashBusy)
		return
	}
	defer hashDone()
	u, err := s.userStore().Create(changeContext(r), users.NewUser{Username: req.Username, Name: req.Name, Email: req.Email, Role: req.Role,
		Password: req.Password, MustChangePassword: mustChange, Tenant: s.userTenant()})
	if err != nil {
		writeUserError(w, err)
		return
	}
	s.audit(r, "user created", "user", u.Username, "role", u.Role, "must_change_password", mustChange)
	s.recheckSecurity(r)
	resp := map[string]any{"user": s.viewUser(u, userOf(r))}
	if generated != "" {
		// Shown once; it is not stored anywhere but as a hash.
		resp["temporary_password"] = generated
	}
	writeJSON(w, http.StatusCreated, resp)
}

// otherTenantsUser answers 404 for a user who is not of this server's
// tenant, as if there were none: no tenant's admins can see or change
// another tenant's users, or the provider's.
func (s *Server) otherTenantsUser(w http.ResponseWriter, name string) bool {
	other := false
	if s.isBuiltin(name) {
		other = s.userTenant() != ""
	} else if u, ok := s.userStore().Get(name); ok {
		other = u.Tenant != s.userTenant()
	}
	if other {
		writeUserError(w, users.ErrNotFound)
	}
	return other
}

// targetName is the user a /api/users/{username} request is about, in
// the form the store keeps, so the checks below compare like with like.
func targetName(r *http.Request) string { return users.NormalizeUsername(r.PathValue("username")) }

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	name := targetName(r)
	var req struct {
		Name       *string     `json:"name"`
		Email      *string     `json:"email"`
		Role       *users.Role `json:"role"`
		Disabled   *bool       `json:"disabled"`
		AllTenants *bool       `json:"all_tenants"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if s.otherTenantsUser(w, name) {
		return
	}
	// Only the provider's admins grant work in other tenants: a tenant's
	// admin has no say over the others.
	if req.AllTenants != nil && !principalOf(r).runsServer() {
		writeError(w, http.StatusForbidden, errUser("only the provider's admins can let someone work in other tenants"))
		return
	}
	if s.isBuiltin(name) && req.Disabled != nil && req.Name == nil && req.Email == nil && req.AllTenants == nil && (req.Role == nil || *req.Role == users.Admin) {
		s.setBuiltinDisabled(w, r, *req.Disabled)
		return
	}
	if s.builtinTarget(w, name) || !s.usersWritable(w) {
		return
	}
	cur, ok := s.userStore().Get(name)
	if !ok {
		writeUserError(w, users.ErrNotFound)
		return
	}
	if strings.EqualFold(cur.Username, userOf(r)) {
		if req.Disabled != nil && *req.Disabled {
			writeError(w, http.StatusConflict, errors.New("you cannot disable your own account; ask another admin"))
			return
		}
		if req.Role != nil && *req.Role != cur.Role {
			writeError(w, http.StatusConflict, errors.New("you cannot change your own role; ask another admin"))
			return
		}
	}
	// With If-Match, a change made since the page read the user is not
	// undone (412); without, the change applies to the user as they are
	// now.
	u, err := s.userStore().UpdateIf(changeContext(r), name, r.Header.Get("If-Match"),
		users.Change{Name: req.Name, Email: req.Email, Role: req.Role, Disabled: req.Disabled, AllTenants: req.AllTenants})
	if err != nil {
		writeUserError(w, err)
		return
	}
	var changed []string
	if u.Name != cur.Name {
		changed = append(changed, "name")
	}
	if u.Email != cur.Email {
		changed = append(changed, "email")
	}
	if len(changed) > 0 {
		s.audit(r, "user changed", "user", u.Username, "fields", strings.Join(changed, ","))
	}
	if u.Role != cur.Role {
		s.audit(r, "user role changed", "user", u.Username, "from", cur.Role, "to", u.Role)
	}
	if u.AllTenants != cur.AllTenants {
		if u.AllTenants {
			s.audit(r, "user tenant access granted: may work in every tenant", "user", u.Username)
		} else {
			s.audit(r, "user tenant access taken back: default tenant only", "user", u.Username)
		}
	}
	out := map[string]any{"user": s.viewUser(u, userOf(r))}
	if u.Disabled != cur.Disabled {
		if u.Disabled {
			ended := s.sessions().EndUser(r.Context(), u.Username, "")
			s.audit(r, "user disabled", "user", u.Username, "sessions_ended", ended)
			s.noteTokensKept(r, u.Username, out)
		} else {
			s.audit(r, "user enabled", "user", u.Username)
		}
	}
	if u.Role != cur.Role || u.Disabled != cur.Disabled || u.AllTenants != cur.AllTenants {
		s.recheckSecurity(r)
	}
	writeJSON(w, http.StatusOK, out)
}

// setBuiltinDisabled turns the built-in admin off or on (PUT
// /api/users/{builtin} with only "disabled"). Another admin does it,
// never the built-in admin itself, and it is turned off only while
// another enabled local admin exists. Turning it off ends its sessions.
func (s *Server) setBuiltinDisabled(w http.ResponseWriter, r *http.Request, off bool) {
	if !s.usersWritable(w) {
		return
	}
	name := s.builtinName()
	if s.isBuiltin(userOf(r)) {
		if off {
			writeError(w, http.StatusConflict, errors.New("you cannot turn off the account you are signed in with; sign in with your own admin account and turn the built-in admin off there"))
			return
		}
		// Signed in as it, it is on.
		writeJSON(w, http.StatusOK, map[string]any{"user": s.builtinView(userOf(r))})
		return
	}
	if off {
		if why := s.builtinOffRefused(); why != "" {
			writeError(w, http.StatusConflict, errors.New(why))
			return
		}
	}
	changed, err := s.userStore().SetBuiltinDisabled(changeContext(r), off)
	switch {
	case errors.Is(err, users.ErrBuiltinLastAdmin):
		writeError(w, http.StatusConflict, err)
		return
	case errors.Is(err, users.ErrNoBuiltinOff), errors.Is(err, clusterauth.ErrBuiltinOffLevel):
		writeError(w, http.StatusConflict, err)
		return
	case err != nil:
		writeUserError(w, err)
		return
	}
	if changed {
		if off {
			// With shared users its session epoch moved on, which ends its
			// sessions on every server; this ends those kept here.
			ended := s.sessions().EndUser(r.Context(), name, "")
			s.audit(r, "user disabled", "user", name, "source", users.SourceBuiltin, "sessions_ended", ended)
		} else {
			s.audit(r, "user enabled", "user", name, "source", users.SourceBuiltin)
		}
		// The Security page's checks about the built-in admin change.
		s.recheckSecurity(r)
	}
	out := map[string]any{"user": s.builtinView(userOf(r))}
	if changed && off {
		s.noteTokensKept(r, name, out)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	name := targetName(r)
	if s.otherTenantsUser(w, name) {
		return
	}
	if s.builtinTarget(w, name) || !s.usersWritable(w) {
		return
	}
	cur, ok := s.userStore().Get(name)
	if !ok {
		writeUserError(w, users.ErrNotFound)
		return
	}
	if strings.EqualFold(cur.Username, userOf(r)) {
		writeError(w, http.StatusConflict, errors.New("you cannot delete your own account; ask another admin"))
		return
	}
	u, err := s.userStore().DeleteIf(changeContext(r), cur.Username, r.Header.Get("If-Match"))
	if err != nil {
		writeUserError(w, err)
		return
	}
	ended := s.sessions().EndUser(r.Context(), u.Username, "")
	s.audit(r, "user deleted", "user", u.Username, "source", u.Source, "role", u.Role, "sessions_ended", ended)
	s.releaseNotebooks(r.Context(), u.Username, userOf(r), u.Tenant == "")
	s.recheckSecurity(r)
	out := map[string]any{"deleted": u.Username}
	s.noteTokensKept(r, u.Username, out)
	writeJSON(w, http.StatusOK, out)
}

// handleResetPassword gives a local user a temporary password, which they
// replace at their next sign-in. Their sessions end.
func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	name := targetName(r)
	var req struct {
		Password string `json:"password"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	if s.otherTenantsUser(w, name) {
		return
	}
	if s.builtinTarget(w, name) || !s.usersWritable(w) {
		return
	}
	cur, ok := s.userStore().Get(name)
	if !ok {
		writeUserError(w, users.ErrNotFound)
		return
	}
	if strings.EqualFold(cur.Username, userOf(r)) {
		writeError(w, http.StatusConflict, errors.New("to change your own password, use Change password in your user menu"))
		return
	}
	name = cur.Username
	generated := ""
	if req.Password == "" {
		generated = users.GeneratePasswordFor(name)
		req.Password = generated
	}
	hashDone, err := s.adminHashSlot(r.Context())
	if err != nil {
		writeSignInError(w, errHashBusy)
		return
	}
	u, err := s.userStore().SetPasswordIf(changeContext(r), name, r.Header.Get("If-Match"), req.Password, true)
	hashDone()
	if err != nil {
		writeUserError(w, err)
		return
	}
	// A passkey signs in without the password, so someone who added one
	// would keep their way in past the reset.
	n, keyErr := s.userStore().RemovePasskeys(changeContext(r), u.Username)
	ended := s.sessions().EndUser(r.Context(), u.Username, "")
	s.audit(r, "password reset", "user", u.Username, "sessions_ended", ended)
	resp := map[string]any{"user": s.viewUser(u, userOf(r))}
	switch {
	case keyErr != nil:
		s.Log.Error("passkeys not removed after a password reset", "user", u.Username, "err", keyErr)
		resp["warning"] = "The password was reset, but their passkeys could not be removed, so they still sign in. Reset their two-step sign-in too."
	case n > 0:
		s.audit(r, "passkeys removed", "user", u.Username, "count", n, "reason", "password reset")
	}
	if generated != "" {
		resp["temporary_password"] = generated
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- directory sign-in settings ----

// settingsView is directory settings as the API shows them: never the
// bind password, only whether one is set.
type settingsView struct {
	users.LDAPSettings
	BindPasswordSet bool `json:"bind_password_set"`
}

// settingsInput is directory settings as the API takes them. An empty or
// missing bind_password keeps the saved one.
type settingsInput struct {
	users.LDAPSettings
	BindPassword string `json:"bind_password"`
}

func (s *Server) directoryView() map[string]any {
	d := s.dir()
	cur := d.Settings()
	presets := map[string]settingsView{}
	for _, typ := range []string{users.TypeActiveDirectory, users.TypeOpenLDAP} {
		p := users.Preset(typ)
		p.Normalize()
		p.Enabled = nil
		presets[typ] = settingsView{LDAPSettings: p}
	}
	warnings := cur.Warnings()
	if p := d.Problem(); p != "" {
		warnings = append([]string{p}, warnings...)
	}
	if warnings == nil {
		warnings = []string{}
	}
	view := map[string]any{
		"settings":        settingsView{LDAPSettings: cur, BindPasswordSet: cur.BindPassword != ""},
		"from_config":     d.FromConfig(),
		"saved":           d.Saved(),
		"warnings":        warnings,
		"presets":         presets,
		"directory_users": s.userStore().Count()[users.SourceDirectory],
	}
	if d.FromConfig() {
		view["config_file"] = s.conf().Path()
	}
	// The version, for If-Match on a change, and where the settings came
	// from: the Users page, a server's signalith.yaml or the founder's
	// files.
	view["etag"] = d.ETag()
	if f := d.From(); f.Source != "" {
		view["from"] = f
	}
	view["shared"] = s.SharedUsers != nil
	return view
}

func (s *Server) handleGetDirectory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.directoryView())
}

// mergeSettings turns input into settings. When no bind password was
// typed, the saved one is kept, but only while the servers, the service
// account and the TLS settings are the saved ones: otherwise anyone who can
// edit the settings could have the saved password sent to a server of
// their choosing. Then again is true and the password must be typed again.
func (s *Server) mergeSettings(in *settingsInput) (set users.LDAPSettings, again bool) {
	cur := s.dir().Settings()
	if in == nil {
		return cur, false
	}
	next := in.LDAPSettings.Clone()
	next.BindPassword = in.BindPassword
	if next.BindPassword == "" && strings.TrimSpace(next.BindDN) != "" && cur.BindPassword != "" {
		if users.SameConnection(cur, next) {
			next.BindPassword = cur.BindPassword
		} else {
			again = true
		}
	}
	return next, again
}

// bindPasswordAgain says why the saved bind password was not used.
const bindPasswordAgain = "enter the service account's password again: the saved one is only used with the saved servers, bind DN and TLS settings"

// explainAgain rewords the missing bind password problem when the saved
// one was held back by mergeSettings.
func explainAgain(problems []users.Problem, again bool) []users.Problem {
	if !again {
		return problems
	}
	for i, p := range problems {
		if p.Field == "bind_password" {
			problems[i].Message = bindPasswordAgain
		}
	}
	return problems
}

// serversOf lists the servers settings point at, for the audit log.
func serversOf(set users.LDAPSettings) string {
	return strings.Join(slices.DeleteFunc([]string{set.URL, set.FailoverURL}, func(v string) bool { return v == "" }), " ")
}

// writeProblems reports settings that need fixing, as a list and by field
// for the form.
func writeProblems(w http.ResponseWriter, problems []users.Problem) {
	msgs := make([]string, 0, len(problems))
	fields := map[string]string{}
	for _, p := range problems {
		msgs = append(msgs, p.Message)
		if _, ok := fields[p.Field]; !ok {
			fields[p.Field] = p.Message
		}
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"error":    "Some settings need fixing: " + strings.Join(msgs, "; ") + ".",
		"problems": msgs,
		"fields":   fields,
	})
}

func (s *Server) handlePutDirectory(w http.ResponseWriter, r *http.Request) {
	d := s.dir()
	if d.FromConfig() {
		writeError(w, http.StatusConflict, users.ErrReadOnly)
		return
	}
	if !s.usersWritable(w) {
		return
	}
	var in settingsInput
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	before := d.Settings()
	next, again := s.mergeSettings(&in)
	err := d.SaveIf(changeContext(r), r.Header.Get("If-Match"), next)
	var se *users.SettingsError
	switch {
	case errors.As(err, &se):
		writeProblems(w, explainAgain(se.Problems, again))
		return
	case errors.Is(err, users.ErrStale):
		writeError(w, http.StatusPreconditionFailed, err)
		return
	case err != nil && sharedError(w, err):
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, errHidden("could not save the directory settings", err))
		return
	}
	after := d.Settings()
	// Check signed-in directory users against the new settings now, rather
	// than at their next request. With shared users, the server that runs
	// the background jobs does that when the settings change.
	for _, name := range s.legacySessionUsers(r.Context()) {
		if u, ok := s.userStore().Get(name); ok && u.Source == users.SourceDirectory && !u.Disabled && u.Refused == "" && after.IsEnabled() {
			s.recheckDirectoryUser(u.Username)
		}
	}
	s.audit(r, "directory settings changed", "enabled", after.IsEnabled(), "servers", serversOf(after),
		"fields", strings.Join(changedSettings(before, after), ","))
	writeJSON(w, http.StatusOK, s.directoryView())
}

// legacySessionUsers lists the users with a session, on a server that
// checks its directory users itself; none with shared users.
func (s *Server) legacySessionUsers(ctx context.Context) []string {
	if s.SharedUsers != nil {
		return nil
	}
	return s.sessions().Users(ctx)
}

// changedSettings names the settings that differ, by their keys. The bind
// password is named but its value never appears.
func changedSettings(a, b users.LDAPSettings) []string {
	var out []string
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	t := va.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		key := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			out = append(out, key)
		}
	}
	return out
}

// testSettings checks settings well enough to test them: switched on or
// not, a test needs a server address, and a user lookup needs the user
// search settings. Group mappings are not needed.
func testSettings(set users.LDAPSettings, forUser bool) []users.Problem {
	set.Normalize()
	off := false
	set.Enabled = &off
	p := set.Problems()
	need := func(field, v, msg string) {
		if v == "" {
			p = append(p, users.Problem{Field: field, Message: msg})
		}
	}
	need("url", set.URL, "enter the server address, like ldaps://dc1.corp.example.com")
	if forUser {
		need("type", set.Type, "choose ad (Active Directory) or openldap")
		need("user_base_dn", set.UserBaseDN, "enter where to search for users, like DC=corp,DC=example,DC=com")
		need("user_filter", set.UserFilter, "enter a user filter containing {username}")
		need("username_attribute", set.UsernameAttribute, "enter the attribute holding the username")
	}
	return p
}

// handleTestDirectory tests the connection and the service account, with
// the settings in the request (unsaved form values) or the saved ones.
func (s *Server) handleTestDirectory(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Settings *settingsInput `json:"settings"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	if s.dir().FromConfig() {
		req.Settings = nil
	}
	set, again := s.mergeSettings(req.Settings)
	if p := testSettings(set, false); len(p) > 0 {
		writeProblems(w, explainAgain(p, again))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	rep := users.TestConnection(ctx, set)
	s.audit(r, "directory connection tested", "servers", serversOf(set), "bind_dn", set.BindDN, "ok", rep.OK)
	writeJSON(w, http.StatusOK, rep)
}

// handleTestDirectoryUser looks a user up as sign-in would, and checks
// their password when one is given.
func (s *Server) handleTestDirectoryUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string         `json:"username"`
		Password string         `json:"password"`
		Settings *settingsInput `json:"settings"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Enter a username to look up.", "fields": map[string]string{"username": "enter a username"}})
		return
	}
	if s.dir().FromConfig() {
		req.Settings = nil
	}
	set, again := s.mergeSettings(req.Settings)
	if p := testSettings(set, true); len(p) > 0 {
		writeProblems(w, explainAgain(p, again))
		return
	}
	var attempt *auth.Attempt
	if req.Password != "" {
		// Testing passwords counts toward the limits, like signing in.
		var err error
		if attempt, err = s.beginAttempt(r, s.client(r), req.Username, ""); err != nil {
			writeSignInError(w, err)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	rep := users.LookupUser(ctx, set, req.Username, req.Password)
	switch {
	case attempt == nil:
	case rep.Code == "wrong_password":
		attempt.Fail()
	case rep.OK:
		attempt.Succeed()
	default:
		attempt.Done()
	}
	warning := ""
	login := users.LoginName(req.Username)
	if s.isBuiltin(login) {
		warning = "This is the built-in admin's name, so sign-in never asks the directory about it."
	} else if u, ok := s.userStore().Get(login); ok && u.Source == users.SourceLocal {
		warning = "A local Signalith user has this name, so sign-in uses the local password and never asks the directory."
	}
	s.audit(r, "directory user looked up", "user", login, "servers", serversOf(set), "ok", rep.OK, "code", rep.Code, "password_checked", rep.PasswordChecked)
	writeJSON(w, http.StatusOK, struct {
		users.UserReport
		Warning string `json:"warning,omitempty"`
	}{rep, warning})
}

// maxTenantUsers is the most users one tenant may have: every tenant's
// users are kept in one shared store, so one tenant's admin must not be
// able to grow it without end (AUTH-04).
const maxTenantUsers = 1000

// tenantUserCount returns how many users tenant t has.
func (s *Server) tenantUserCount(t string) int {
	n := 0
	for _, u := range s.userStore().List() {
		if u.Tenant == t {
			n++
		}
	}
	return n
}
