// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"slices"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/snapshots"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// checkBuiltinPassword: accounts.builtin_password.
func checkBuiltinPassword(f *Facts) *Check {
	a := f.Admin
	fix := &Fix{Steps: []string{"Set a password of its own for the built-in admin, then restart Signalith."},
		Commands: cmds("sudo signalith passwd"+configArg(f, "linux")+" && sudo systemctl restart signalith",
			winExe+" passwd"+configArg(f, "windows")+"; Restart-Service Signalith",
			dockerCompose+" exec signalith signalith passwd\n"+dockerCompose+" restart signalith"),
		Docs: doc(docUsersBuiltin)}
	if a.Shared {
		// The cluster's password: the page changes it, and so does
		// signalith passwd, at once on every server.
		fix = &Fix{Steps: []string{"Sign in as the built-in admin and choose Change password in the account menu. " +
			"The new password is in use at once on every server, with no restart. The command below does the same."},
			Page: &PageLink{ID: "change-password", Label: "Change password"},
			Commands: cmds("sudo signalith passwd"+configArg(f, "linux"),
				winExe+" passwd"+configArg(f, "windows"),
				dockerCompose+" exec signalith signalith passwd"),
			Docs: doc(docUsersBuiltin)}
	}
	removeEnv := "Then remove SIGNALITH_ADMIN_PASSWORD from where Signalith is started."
	switch {
	case a.Public:
		fix.Steps = append(fix.Steps, removeEnv)
		return &Check{State: Risk, Line: "The built-in admin's password is change-me-please, an example anyone can look up.", Fix: fix}
	case a.DockerFirst:
		return &Check{State: Attention, Line: "The built-in admin still has the first password the Docker setup made, which is kept as plain text in a Docker volume.", Fix: fix}
	case a.FromFile:
		fix.Steps = append(fix.Steps, "Then remove SIGNALITH_ADMIN_PASSWORD_FILE from where Signalith is started, and delete the file.")
		return &Check{State: Attention, Line: "The built-in admin's password is read from the file in SIGNALITH_ADMIN_PASSWORD_FILE, as plain text.", Fix: fix}
	case a.FromEnv:
		fix.Steps = append(fix.Steps, removeEnv)
		return &Check{State: Attention, Line: "The built-in admin's password is set in the SIGNALITH_ADMIN_PASSWORD environment variable.", Fix: fix}
	case a.WeakHash:
		return &Check{State: Attention, Line: "The built-in admin's password is stored with a weaker hash than Signalith uses now. Set it again to store it the stronger way.", Fix: fix}
	}
	name := f.Users.BuiltinName
	if name == "" && f.Config != nil {
		name = f.Config.Auth.AdminUser
	}
	line := "The built-in admin (" + name + ") has a password of its own"
	if a.SetAt != nil {
		line += ", last set " + day(*a.SetAt)
	}
	return &Check{State: Good, Line: line + "."}
}

// checkBuiltinUse: accounts.builtin_use. The built-in admin is a
// well-known name with full rights that every install has, so once
// people have admin accounts of their own it is best turned off (CIS
// asks to disable or rename default accounts): an admin turns it on again
// when needed, and signalith passwd on a server does if every admin is
// locked out.
func checkBuiltinUse(f *Facts) *Check {
	u := f.Users
	last := u.BuiltinLastSignIn
	turnOff := "Turn the built-in admin off on the Users page (Actions, Turn off). Turn it on again there when you need it; if every admin is ever locked out, signalith passwd on a server turns it on again."
	if u.BuiltinOff && u.LocalAdmins == 0 {
		// Signalith turns it on again by itself once it sees this.
		return &Check{State: Risk, Line: "The built-in admin is turned off, and no enabled local admin is left to manage Signalith.",
			Fix: &Fix{Steps: []string{"Run signalith passwd on a server: it sets a new password for the built-in admin and turns it on again."},
				Commands: cmds("sudo signalith passwd"+configArg(f, "linux"), winExe+" passwd"+configArg(f, "windows"), dockerCompose+" exec signalith signalith passwd"),
				Docs:     doc(docUsersBuiltin)}}
	}
	if u.BuiltinOff {
		n := u.OtherAdmins
		return &Check{State: Good, Line: "The built-in admin is turned off, and " + itoa(n) +
			plural(n, " person has an admin account of their own.", " people have admin accounts of their own.")}
	}
	if u.LocalAdmins > 0 && last != nil && f.Now.Sub(*last) <= 7*24*time.Hour {
		n := u.OtherAdmins
		return &Check{State: Attention, Line: "The built-in admin signed in " + ago(f.Now, *last) + ", though " + itoa(n) +
			plural(n, " person has an admin account of their own", " people have admin accounts of their own") + ". Keep it for emergencies.",
			Fix: &Fix{Steps: []string{"Sign in with your own admin account day to day.", turnOff},
				Page: &PageLink{ID: "users", Label: "Open Users"}, Docs: doc(docUsersBuiltin)}}
	}
	if u.LocalAdmins > 0 {
		n := u.LocalAdmins
		when := " It has never signed in."
		if u.BuiltinSignInUnknown {
			when = ""
		}
		if last != nil {
			when = " It last signed in " + ago(f.Now, *last) + "."
		}
		return &Check{State: Attention, Line: "The built-in admin is still on, though " + itoa(n) +
			plural(n, " person has a local admin account", " people have local admin accounts") + " of their own." + when,
			Fix: &Fix{Steps: []string{turnOff}, Page: &PageLink{ID: "users", Label: "Open Users"}, Docs: doc(docUsersBuiltin)}}
	}
	if u.Others > 0 || u.OtherAdmins > 0 {
		when := " The built-in admin has never signed in."
		if u.BuiltinSignInUnknown {
			when = ""
		}
		if last != nil {
			when = " The built-in admin last signed in " + ago(f.Now, *last) + "."
		}
		c := &Check{State: Good, Line: "People sign in with their own accounts." + when}
		if u.OtherAdmins > 0 {
			// Directory and single sign-on admins' roles can change outside
			// Signalith, so they don't let the built-in admin be turned off.
			c.Tip = &Fix{Steps: []string{"Give one person a local admin account on the Users page, then turn the built-in admin off."},
				Page: &PageLink{ID: "users", Label: "Open Users"}, Docs: doc(docUsersBuiltin)}
		}
		return c
	}
	return &Check{State: Good, Line: "Only the built-in admin signs in so far.",
		Tip: &Fix{Steps: []string{"Give yourself an admin account on the Users page, then turn the built-in admin off and keep it for emergencies. The audit log then shows who did what."},
			Page: &PageLink{ID: "users", Label: "Open Users"}}}
}

// checkTempPasswords: accounts.temp_passwords.
func checkTempPasswords(f *Facts) *Check {
	u := f.Users
	if !u.Local {
		return nil
	}
	if n := len(u.StaleTemporary); n > 0 {
		return &Check{State: Attention, Line: itoa(n) + plural(n, " person hasn't", " people haven't") +
			" changed the temporary password they were given over a week ago: " + shorten(u.StaleTemporary, 5) + ".",
			Fix: &Fix{Steps: []string{"Remind them to sign in and choose a password, or disable their account until they need it."},
				Page: &PageLink{ID: "users", Label: "Open Users"}, Docs: doc(docUsersLocal)}}
	}
	return &Check{State: Good, Line: "Nobody is left on a temporary password."}
}

// checkShortPasswords: accounts.short_passwords. NIST SP 800-63B-4 asks
// for 15 characters when a password is the only way an account signs in;
// versions before 0.4.3 took 8. Only sign-in sees the password, so an
// account counts once it signed in since.
func checkShortPasswords(f *Facts) *Check {
	u := f.Users
	if !u.Local {
		return nil
	}
	if n := len(u.ShortPasswords); n > 0 {
		return &Check{State: Attention, Line: itoa(n) + plural(n, " account signs", " accounts sign") +
			" in with a password shorter than 15 characters and no second step: " + shorten(u.ShortPasswords, 5) + ".",
			Details: []string{"These passwords were set before 15 characters were asked for. A sign-in on the page asks for a longer one first; over HTTP Basic they still work. " +
				"Accounts with two-step sign-in are not counted, and accounts that have not signed in since the upgrade cannot be told yet."},
			Fix: &Fix{Steps: []string{
				"Ask them to sign in and choose a longer password, or turn on two-step sign-in for them.",
				"For a script that signs in with HTTP Basic, give its account a longer password or use an API token.",
			}, Page: &PageLink{ID: "users", Label: "Open Users"}, Docs: docLabeled(docUsersShort, "Short passwords from before")}}
	}
	return &Check{State: Good, Line: "No account without a second step signed in with a password shorter than 15 characters."}
}

// checkDirectory: accounts.directory.
func checkDirectory(f *Facts) *Check {
	d := f.Directory
	if d == nil || d.Enabled != nil && !*d.Enabled || strings.TrimSpace(d.URL) == "" {
		return nil
	}
	page := &PageLink{ID: "users", Tab: "directory", Label: "Open Directory sign-in"}
	var hosts []string
	ldaps := true
	for _, raw := range []string{d.URL, d.FailoverURL} {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		scheme, host, _ := urlParts(raw)
		if !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
		if scheme != "ldaps" {
			ldaps = false
			if !d.StartTLS {
				return &Check{State: Risk, Line: "Directory passwords cross the network to " + host + " unencrypted: the address is ldap:// without StartTLS.",
					Fix: &Fix{Steps: []string{"Use an ldaps:// address, or turn on StartTLS."}, Page: page, Docs: doc(docUsersDirectory)}}
			}
		}
	}
	if d.TLSSkipVerify {
		return &Check{State: Risk, Line: "Signalith doesn't check the directory server's certificate, so someone on the network could pose as it and collect passwords.",
			Fix: &Fix{Steps: []string{"Give the directory's CA certificate, then turn off Skip certificate check."}, Page: page, Docs: doc(docUsersDirectory)}}
	}
	how := "LDAPS"
	if !ldaps {
		how = "StartTLS"
	}
	c := &Check{State: Good, Line: "Directory sign-in uses " + how + " to " + joinAnd(hosts) + " and checks its certificate."}
	if strings.EqualFold(d.DefaultRole, "viewer") {
		c.Details = []string{"Anyone in the directory can sign in as a viewer."}
	}
	return c
}

// checkSessions: accounts.sessions. NIST SP 800-63B rev 4 asks, at AAL2,
// for a sign-out after at most 1 hour without use and a new sign-in at
// least every 24 hours.
func checkSessions(f *Facts) *Check {
	idle, maxAge := f.Config.SessionIdle(), f.Config.SessionMaxAge()
	const baseline = "NIST SP 800-63B (AAL2) asks for "
	if idle > config.DefaultSessionIdle {
		c := &Check{State: Attention, Line: "People stay signed in for up to " + span(idle) + " without using Signalith. " + baseline + "at most 1 hour.",
			Fix: &Fix{Steps: []string{"Set Sign out after to 1h or less."}, Setting: "auth.session_timeout"}}
		if maxAge > config.DefaultSessionMaxAge {
			c.Fix.Steps = append(c.Fix.Steps, "Set Sign in again after to 24h or less.")
		}
		return c
	}
	if maxAge > config.DefaultSessionMaxAge {
		return &Check{State: Attention, Line: "A sign-in lasts up to " + span(maxAge) + " before people must sign in again. " + baseline + "at most 24 hours.",
			Fix: &Fix{Steps: []string{"Set Sign in again after to 24h or less."}, Setting: "auth.session_max_age"}}
	}
	return &Check{State: Good, Line: "People are signed out after " + span(idle) + " without use, unless they choose Keep me signed in, and every sign-in ends after " + span(maxAge) + "."}
}

// checkAPITokens: accounts.api_tokens. A token that never expires keeps
// working, leaked or forgotten, until someone revokes it.
func checkAPITokens(f *Facts) *Check {
	t := f.APITokens
	if t == nil || t.Active == 0 {
		return nil
	}
	if n := len(t.NeverExpire); n > 0 {
		return &Check{State: Attention, Line: itoa(n) + plural(n, " API token never expires", " API tokens never expire") + ": " + shorten(t.NeverExpire, 5) + ".",
			Fix: &Fix{Steps: []string{
				"On Settings > API tokens, make a new token for each of these tools, one that expires (90 days unless you pick another time).",
				"Put the new token in the tool's settings, then revoke the old one.",
			}, Page: &PageLink{ID: "apitokens", Label: "Open API tokens"}, Docs: doc(docAPITokens)}}
	}
	return &Check{State: Good, Line: "Every API token expires (" + itoa(t.Active) + " active)."}
}

// checkMFA: accounts.mfa.
func checkMFA(f *Facts) *Check {
	if unchecked := f.Config.SSOMFAUnchecked(); len(unchecked) > 0 {
		setting := "auth.oidc.require_mfa"
		if !strings.Contains(unchecked[0], "OpenID") {
			setting = "auth.saml.mfa_context"
		}
		line := "Admins who use single sign-on cannot sign in as admins: Signalith does not check their second factor at the identity provider."
		detail := "Two-step sign-in is required of admins, and Signalith cannot ask single sign-on users for a code of its own, so it gives the admin role at a single sign-on only when it checks the provider's. " +
			"Local admins and the built-in admin are not affected."
		if f.Config.MFARequiredMode() == "everyone" {
			line = "Nobody can sign in with single sign-on: Signalith does not check their second factor at the identity provider."
			detail = "Two-step sign-in is required of everyone, and Signalith cannot ask single sign-on users for a code of its own, so it lets them in only when it checks the provider's. " +
				"Local users and the built-in admin are not affected."
		}
		return &Check{State: Attention, Line: line,
			Details: []string{detail},
			Fix: &Fix{Steps: []string{
				"Have the identity provider ask Signalith's users for a second factor.",
				"On Settings > Single sign-on, turn on " + strings.Join(unchecked, " and ") + ".",
			}, Setting: setting, Docs: docLabeled(docUsersMFA, "Two-step sign-in")}}
	}
	switch f.Config.MFARequiredMode() {
	case "everyone":
		return &Check{State: Good, Line: "Everyone who signs in with a password also enters a code from an authenticator app."}
	case "admins":
		return &Check{State: Good, Line: "Admins who sign in with a password also enter a code from an authenticator app.",
			Details: []string{"Other users can turn two-step sign-in on for themselves from the user menu."}}
	}
	return &Check{State: Attention, Line: "Admins can sign in with a password alone.",
		Details: []string{"Users can turn two-step sign-in on for themselves from the user menu, but nobody has to."},
		Fix: &Fix{Steps: []string{"Set Require two-step sign-in to admins or everyone."}, Setting: "auth.mfa_required",
			Docs: docLabeled(docUsersMFA, "Two-step sign-in")}}
}

// checkAgentTokens: accounts.agent_tokens.
func checkAgentTokens(f *Facts) *Check {
	t := f.AgentTokens
	if t == nil {
		t = &AgentTokenFacts{}
		for _, tok := range f.Config.Ingest.Tokens {
			t.Legacy = append(t.Legacy, LegacyTokenFact{Public: config.IsPublicIngestToken(tok), Length: len(tok)})
		}
	}
	var accepted []LegacyTokenFact
	for _, l := range t.Legacy {
		if !l.Refused {
			accepted = append(accepted, l)
		}
	}
	if len(accepted) == 0 && t.Active == 0 && !f.PublicTokenAccepted && (t.Loaded || f.AgentTokens == nil) {
		return nil
	}
	fix := &Fix{Steps: []string{
		"Open Add data and give each agent a configuration with its own token.",
		"Under Agent tokens, choose Stop accepting on the shared token once its Last used is older than the last agent you updated.",
		"That's all: a token that is no longer accepted can't be used. You may also delete it from signalith.yaml (ingest.tokens) or SIGNALITH_INGEST_TOKEN; on the Docker quick start, leave docker-compose.yml as it is.",
	}, Page: &PageLink{ID: "data", Label: "Open Add data"}, Docs: docLabeled(docTokensReplace, "Replace a shared token")}
	details := []string{"Every agent set up with a shared token uses the same secret, so a copy taken from any one of them works for all of them."}
	for _, l := range accepted {
		if l.Public {
			return &Check{State: Risk, Line: "Agents can send events with change-this-ingest-token, an example token anyone can look up.", Details: details, Fix: fix}
		}
	}
	if f.PublicTokenAccepted {
		// Accepted for agents an older Docker quick start set up, while
		// agents on plain HTTP are (see api.retiredTokenAccepted).
		why := "This Docker quick start was upgraded from an older version, whose agents all send it."
		if u := f.Config.DockerUpgrade(); u != nil && u.Index != "" {
			why = "This Docker quick start was upgraded from an older version, whose agents all send it: when it was updated, OpenSearch held events from the older version, the oldest from " + day(u.IndexMade) + "."
		}
		return &Check{State: Risk, Line: "Agents can still send events over plain HTTP with change-this-ingest-token, an example token anyone can look up.",
			Details: []string{why, "Signalith accepts it so those agents keep working, and only over plain HTTP. Refusing agents on plain HTTP ends it for good."},
			Fix: &Fix{Steps: []string{"Choose Refuse them under Agents on plain HTTP once every agent has its configuration from Add data. The Health page names any agent still sending that way."},
				Setting: "server.tls.plaintext_ingest", Page: &PageLink{ID: "data", Label: "Open Add data"}, Docs: doc(docHTTPSOldToken)}}
	}
	if f.Docker {
		details = append(details, oldTokenRefused(f.Config))
	}
	if len(accepted) > 0 {
		shortest, recent := 0, false
		for _, l := range accepted {
			if shortest == 0 || l.Length < shortest {
				shortest = l.Length
			}
			if !l.LastUsed.IsZero() && f.Now.Sub(l.LastUsed) < 7*24*time.Hour {
				recent = true
			}
		}
		if shortest < 24 {
			return &Check{State: Attention, Line: "An agent token is only " + itoa(shortest) + plural(shortest, " character", " characters") +
				" long, so it's easier to guess. Tokens Signalith makes have 56.", Details: details, Fix: fix}
		}
		if !t.Loaded {
			return &Check{State: Attention, Line: "A shared agent token is accepted; how it was used couldn't be read from OpenSearch.", Details: details, Fix: fix}
		}
		if recent {
			return &Check{State: Attention, Line: "Some agents still send with a shared token.", Details: details, Fix: fix}
		}
		if !everUsed(accepted) && (t.Active > 0 || f.Docker) {
			// A token no agent ever sent with, such as the one the Docker
			// quick start's setup makes: nothing to replace, only one
			// secret less to keep.
			return &Check{State: Good, Line: "No agent sends with a shared token, though one is still accepted.",
				Details: []string{"Signalith hasn't seen any agent send with it. New agents get their own token from Add data."},
				Tip: &Fix{Steps: []string{"Under Agent tokens on Add data, choose Stop accepting on the shared token, so a copy of it can never be used."},
					Page: &PageLink{ID: "data", Label: "Open Add data"}, Docs: docLabeled(docTokensReplace, "Replace a shared token")}}
		}
		return &Check{State: Attention, Line: "A shared agent token is still accepted, though no agent has used it in the last 7 days.", Details: details, Fix: fix}
	}
	if !t.Loaded {
		return &Check{State: Unknown, Line: "Couldn't read the agent tokens from OpenSearch."}
	}
	details = []string{"Each token is kept only as a SHA-256 fingerprint, and revoking one refuses it on every server within a few seconds."}
	if len(t.Legacy) > 0 {
		details = append(details, "The shared token in the configuration is no longer accepted, so it can't be used. Leaving it there is fine.")
	}
	if f.Docker {
		details = append(details, oldTokenRefused(f.Config))
	}
	return &Check{State: Good, Line: "Each agent group sends with its own token (" + itoa(t.Active) + " active).", Details: details,
		Tip: &Fix{Docs: doc(docTokensHow)}}
}

// everUsed reports whether any agent has sent with one of these tokens.
func everUsed(ls []LegacyTokenFact) bool {
	for _, l := range ls {
		if !l.LastUsed.IsZero() {
			return true
		}
	}
	return false
}

// oldTokenRefused says why a Docker quick start refuses the example token
// older ones gave every agent.
func oldTokenRefused(c *config.Config) string {
	const token = "The example token older Docker quick starts gave every agent, change-this-ingest-token, "
	u := c.DockerUpgrade()
	switch c.OldToken() {
	case config.OldTokenUndecided:
		return token + "is refused for now: Signalith hasn't yet been able to ask OpenSearch whether this install was upgraded from an older version. " +
			"Agents that send it keep their events and send them again."
	case config.OldTokenEnded:
		return token + "is refused for good: this install was upgraded from an older version, and agents on plain HTTP have been refused since " + day(u.Ended) + "."
	case config.OldTokenAccepted:
		return token + "is refused while agents on plain HTTP are. Refusing them ends it for good."
	}
	return token + "is refused: this install started new, so none of its agents has it."
}

// checkOpenSearchRole: accounts.opensearch_role.
// checkOpenSearchCRL: accounts.opensearch_crl.
func checkOpenSearchCRL(f *Facts) *Check {
	l := f.CRL
	if l == nil {
		return nil
	}
	fix := &Fix{Steps: []string{
		"On the Docker quick start, run docker compose -f deploy/docker/docker-compose.yml up -d, which makes it again.",
		"Otherwise, when the cluster keeps OpenSearch's certificate authority, Signalith writes it again within a minute; to copy it to OpenSearch's nodes yourself, run signalith cluster opensearch-ca crl -o crl.pem on a server.",
	}, Setting: "opensearch.crl_file", LockedBy: f.SettingEnv["opensearch.crl_file"], Docs: doc(docServersCRL)}
	const refuses = " While OpenSearch checks it, it refuses every certificate sign-in, Signalith's included."
	switch {
	case l.Missing:
		return &Check{State: Risk, Line: "OpenSearch's revocation list " + l.File + " is missing." + refuses, Fix: fix}
	case l.Err != "":
		return &Check{State: Risk, Line: "OpenSearch's revocation list " + l.File + " cannot be used: " + l.Err + "." + refuses, Fix: fix}
	case !l.NextUpdate.IsZero() && l.NextUpdate.Sub(f.Now) < 30*24*time.Hour:
		return &Check{State: Attention, Line: "OpenSearch's revocation list expires on " + l.NextUpdate.Format(time.DateOnly) + ", with OpenSearch's certificate authority." + refuses,
			Fix: &Fix{Steps: []string{"Make OpenSearch's certificates again from a new certificate authority before then: bootstrap-docker -new-ca on the Docker quick start."}, Docs: doc(docOSCerts)}}
	case f.Runtime != nil && f.Runtime.CRLProblem != "":
		// The file reads well, but the server knows it is behind.
		return &Check{State: Risk, Line: f.Runtime.CRLProblem, Fix: fix}
	}
	line := "OpenSearch checks client certificates against a revocation list Signalith keeps, so a removed server's certificate stops working at once."
	if l.Revoked > 0 {
		line += " It names " + itoa(l.Revoked) + plural(l.Revoked, " certificate.", " certificates.")
	}
	return &Check{State: Good, Line: line}
}

func checkOpenSearchRole(f *Facts) *Check {
	o := f.OpenSearch
	if o.Anonymous == "open" || o.AuthNoPlugin || !o.AuthProbed && !o.DemoAdmin {
		return nil
	}
	fix := &Fix{Steps: []string{"Give Signalith its own OpenSearch account with the signalith_server role, ideally signing in with a certificate."}, Docs: doc(docOSRoles)}
	if o.DemoAdmin {
		return &Check{State: Risk, Line: "Signalith signs in to OpenSearch as admin with the password admin, which anyone can look up.", Fix: fix}
	}
	if o.AuthErr != "" {
		// Only a refusal of the account itself is about its roles.
		const couldnt = "Signalith couldn't ask OpenSearch what its account may do"
		c := &Check{State: Unknown, Line: couldnt + ".", Details: []string{osWhy(o.AuthErr)}}
		switch {
		case o.SecurityNotLoaded:
			c.Line, c.Details = couldnt+": OpenSearch's security settings aren't loaded, so it turns everyone away for now.", nil
			c.Fix = notLoadedFix(f)
		case !osAnswered(o.AuthErr):
			c.Fix = reachFix()
		case o.AuthRefusal == store.RefusedPermission:
			c.Fix = &Fix{Steps: []string{"Check the roles mapped to Signalith's account in OpenSearch's security settings."}, Docs: doc(docOSRoles)}
		case o.AuthRefusal == store.RefusedSignIn:
			c.Line = couldnt + ": OpenSearch doesn't accept its sign-in."
			setting := "opensearch.password"
			if f.Config.OpenSearch.Username == "" {
				setting = "opensearch.cert_file"
			}
			c.Fix = &Fix{Steps: []string{"Check the OpenSearch user name and password, or the client certificate, on the Settings page, then re-check."},
				Setting: setting, Docs: doc(docOSPoint)}
		case o.AuthRefusal == store.RefusedBusy:
			c.Line = couldnt + ": OpenSearch was too busy to answer in time."
			c.Fix = &Fix{Steps: []string{"Re-check in a few minutes. " + store.BusyFix}}
		default:
			c.Fix = &Fix{Steps: []string{"Re-check in a few minutes. If OpenSearch keeps answering this way, its log may say why. " + store.OpenSearchLog}}
		}
		return c
	}
	user := o.AuthUser
	if user == "" {
		user = "its account"
	}
	if slices.ContainsFunc(o.AuthRoles, func(r string) bool { return r == "all_access" || r == "security_manager" }) || slices.Contains(o.AuthBackend, "admin") {
		return &Check{State: Attention, Line: "Signalith signs in to OpenSearch as " + user + ", which can do anything there. If its password or key leaked, so would all of OpenSearch.", Fix: fix}
	}
	if !f.Config.Backup.Snapshots && slices.Contains(o.AuthRoles, snapshots.Role) {
		// An install from before 0.4.0 kept the role mapped from the start
		// (DEP-209).
		step := "If you do not want scheduled snapshots, take the role away: on an OpenSearch from signalith opensearch install (the Windows installer and the Linux packages), run signalith opensearch snapshot-role off as an administrator; on your own OpenSearch, remove the " + snapshots.Role + " role mapping."
		switch {
		case f.Docker:
			step = "If you do not want scheduled snapshots, take the role away: docker compose -f deploy/docker/docker-compose.yml exec opensearch sh snapshot.sh unregister. The repository and its snapshots stay."
		case f.Kubernetes:
			step = "If you do not want scheduled snapshots, take the role away: set opensearch.snapshotRole: false in the Helm chart's values and upgrade the release."
		}
		return &Check{State: Attention,
			Line: "Signalith signs in to OpenSearch as " + user + ", which has the " + snapshots.Role + " role and so may delete snapshots, although scheduled snapshots are off. If its password or key leaked, so could your snapshots.",
			Fix:  &Fix{Steps: []string{step}, Docs: doc(docBackupRole)}}
	}
	return &Check{State: Good, Line: "Signalith signs in to OpenSearch as " + user + ", an account without admin rights."}
}

// checkAuditWriter: accounts.audit_writer. The audit records in
// OpenSearch are append-only for Signalith's own login (roles.yml); they
// are added with a login of their own, which may add them but not change
// or delete them (ASVS V7.3.3, AU-9).
func checkAuditWriter(f *Facts) *Check {
	rt := f.Runtime
	if rt == nil || !rt.AuditShared || !rt.AuditReported {
		return nil
	}
	if rt.AuditCN != "" {
		how := "an audit certificate the cluster issued it"
		switch {
		case rt.AuditOwn:
			how = "the certificate in opensearch.audit_cert_file"
		case rt.AuditUser:
			how = "the user in opensearch.audit_username"
		case rt.AuditInstall:
			how = "the audit certificate this install made next to Signalith's client certificate"
		}
		return &Check{State: Good, Line: "This server adds its audit records to OpenSearch as " + rt.AuditCN + ", " + how +
			", which may add records but not change or delete them; with the roles in roles.yml, Signalith's own login may read them but not change or delete them."}
	}
	c := &Check{State: Attention,
		Line: "This server has no audit login, so it writes its audit records to OpenSearch with Signalith's own login. With this version's roles_mapping.yml OpenSearch refuses that, and the records wait in this server's spool until it has one; with older roles, they are not append-only: whoever holds that login can overwrite them. Changes show in the audit integrity check, but are not prevented."}
	if rt.AuditProblem != "" {
		c.Details = []string{"No audit certificate from the cluster yet: " + rt.AuditProblem}
	}
	var steps []string
	switch {
	case f.Docker:
		steps = append(steps, "Run the setup again, which makes the audit certificate CN=signalith-audit next to Signalith's own: docker compose -f deploy/docker/docker-compose.yml up -d. "+
			"If it says the CA's key was not kept, run bootstrap-docker -new-ca (docs/opensearch-security.md, Replacing the CA).")
	case f.Kubernetes:
		steps = append(steps, "Upgrade the Helm release: its setup job makes the audit certificate CN=signalith-audit. With an external OpenSearch, add auditUsername and auditPassword (or opensearch-audit.pem and opensearch-audit-key.pem) to the Secret in opensearch.external.existingSecret, for a user with only the signalith_audit_writer role.")
	default:
		steps = append(steps, "If Signalith made OpenSearch's certificates (signalith opensearch install, the Windows installer and the Linux packages), run signalith opensearch install again as an administrator: it makes the audit certificate CN=signalith-audit. "+
			"Or hand their certificate authority to the cluster: signalith cluster opensearch-ca import <root-ca-key.pem>. Each server then gets an audit certificate, CN=signalith-audit-<name>, within a minute.")
	}
	steps = append(steps, "Otherwise, make an OpenSearch user with only the signalith_audit_writer role and give it to Signalith: a certificate in opensearch.audit_cert_file and opensearch.audit_key_file, or a user name and password in opensearch.audit_username and opensearch.audit_password.")
	if rt.AuditProblem != "" {
		steps = append([]string{"Load OpenSearch's security settings again if the reason above says so (roles.yml and roles_mapping.yml)."}, steps...)
	}
	c.Fix = &Fix{Steps: steps, Setting: "opensearch.audit_cert_file", LockedBy: f.SettingEnv["opensearch.audit_cert_file"], Docs: doc(docOSAuditLogin)}
	return c
}

// checkAuditAlerts: accounts.audit_alerts. The audit integrity alert
// (records lost, refused or changed, the hourly check unable to run) is
// on by default and shows on the Health page; without a channel nobody
// hears of it while no one looks, which is what someone covering their
// tracks counts on.
func checkAuditAlerts(f *Facts) *Check {
	rt := f.Runtime
	if rt == nil || rt.AuditAlerts == "" {
		return nil
	}
	fix := &Fix{Steps: []string{"On the Notifications page, add a channel your security team watches and pick it for Audit records lost or settings tampered with, under Audit alerts."},
		Page: &PageLink{ID: "notify", Label: "Open Notifications"}, Docs: doc(docNotifyAudit)}
	switch rt.AuditAlerts {
	case AuditAlertsOff:
		return &Check{State: Risk, Line: "The Audit records lost or settings tampered with alert is turned off, so nobody is told when audit records are lost, refused by OpenSearch or changed, or when the hourly audit check cannot run.",
			Fix: fix}
	case AuditAlertsInApp:
		return &Check{State: Attention, Line: "The Audit records lost or settings tampered with alert only shows on the Health page: it goes to no channel, so nobody is told while no one is looking.",
			Fix: fix}
	}
	return &Check{State: Good, Line: "The Audit records lost or settings tampered with alert goes to " + joinAnd(rt.AuditAlertChannels) + ", and shows on the Health page."}
}
