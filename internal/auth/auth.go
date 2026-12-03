// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package auth keeps sign-in sessions for the web UI and limits password
// guessing. Sessions live in memory: a restart from the Settings page keeps
// them, but stopping the server signs everyone out; API clients can keep
// using HTTP Basic auth.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sort"
	"strings"
	"sync"
	"time"
)

// Session is one signed-in browser.
type Session struct {
	User     string
	Created  time.Time
	LastSeen time.Time
	// Remember keeps the session through idle periods, for a "keep me
	// signed in" sign-in. It still ends MaxAge after sign-in.
	Remember bool
	// Version identifies the password the user signed in with ("" when
	// there is none to follow), so a session can end when the password
	// changes on another server that shares the users file.
	Version string
	// Epoch is the user's session epoch at sign-in (users.User.
	// SessionEpoch): a session made in an older epoch has ended.
	Epoch int64
	// Method is how the user signed in: local, directory or builtin.
	Method string
	// Degraded marks a session made while OpenSearch could not be
	// reached, kept by one server only until it can be written through.
	Degraded bool
	// Tenant is the tenant the session works in: a tenant user's own,
	// or the one a provider user switched to ("" is the default tenant).
	Tenant string
	// Client is the address the user signed in from, "" when unknown.
	Client string
	// MFA is set on a single sign-on session when Signalith checked, at
	// that sign-in, that the identity provider asked for a second factor
	// (auth.oidc.require_mfa or auth.saml.mfa_context).
	MFA bool
}

// Info describes one session in a list of a user's sessions (List). It
// never holds the session's token, nor the hash it is stored under.
type Info struct {
	// ID names the session in the list, to end it (End).
	ID       string    `json:"id"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"last_seen"`
	Client   string    `json:"client,omitempty"`
	Method   string    `json:"method,omitempty"`
	Remember bool      `json:"remember"`
	// Current is the session of the request that asked for the list.
	Current bool `json:"current,omitempty"`
}

// ListID is the ID a session stored under the key stored has in a list
// of sessions (Info.ID): a hash of the key, so the list gives away
// neither the token nor what it is stored under.
func ListID(stored string) string {
	sum := sha256.Sum256([]byte("signalith session list\x00" + stored))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// SortInfo puts the current session first, then the most recently used.
func SortInfo(list []Info) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Current != list[j].Current {
			return list[i].Current
		}
		return list[i].LastSeen.After(list[j].LastSeen)
	})
}

// NewSession is what a session starts with.
type NewSession struct {
	User     string
	Remember bool
	// Version, Epoch and Method are as in Session.
	Version string
	Epoch   int64
	Method  string
	// Client is the address the user signed in from.
	Client string
	// Tenant and MFA are as in Session.
	Tenant string
	MFA    bool
}

// Sessions stores sessions by a hash of their token, so the tokens
// themselves are never kept.
type Sessions struct {
	// Idle ends a session after this long without a request.
	Idle time.Duration
	// MaxAge ends any session this long after sign-in.
	MaxAge time.Duration
	// Limit bounds how many sessions are kept; the least recently used go
	// first.
	Limit int
	// PerUser bounds the sessions of one user; that user's oldest go
	// first, so no account can push out the sessions of others.
	PerUser int
	Now     func() time.Time

	mu   sync.Mutex
	byID map[[32]byte]*Session
	// forward, when set, takes each new session instead of the store
	// (see Forward).
	forward func(Held)
}

// DefaultPerUser is how many sessions one user may hold, as many as the
// sessions shared through OpenSearch keep (clusterauth.MaxPerUser).
const DefaultPerUser = 50

// DefaultMaxAge is how long a session lasts after sign-in, remembered or
// not, until SetMaxAge says otherwise: NIST SP 800-63B asks for a new
// sign-in at least every 24 hours at AAL2.
const DefaultMaxAge = 24 * time.Hour

// NewSessions returns a store with the given idle timeout and the default
// maximum age.
func NewSessions(idle time.Duration) *Sessions {
	return &Sessions{Idle: idle, MaxAge: DefaultMaxAge, Limit: 10000, PerUser: DefaultPerUser, Now: time.Now, byID: map[[32]byte]*Session{}}
}

func hash(token string) [32]byte { return sha256.Sum256([]byte(token)) }

// Create starts a session and returns its token.
func (s *Sessions) Create(user string, remember bool) string {
	return s.Start(NewSession{User: user, Remember: remember})
}

// Start starts the session n and returns its token.
func (s *Sessions) Start(n NewSession) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	now := s.Now()
	ss := &Session{User: n.User, Created: now, LastSeen: now, Remember: n.Remember, Version: n.Version, Epoch: n.Epoch, Method: n.Method, Tenant: n.Tenant, Client: n.Client, MFA: n.MFA}
	s.mu.Lock()
	if f := s.forward; f != nil {
		s.mu.Unlock()
		f(Held{Hash: hash(token), Session: *ss})
		return token
	}
	defer s.mu.Unlock()
	s.pruneLocked(now)
	s.trimUserLocked(n.User)
	if len(s.byID) >= s.Limit {
		s.evictLocked(len(s.byID) - s.Limit + 1)
	}
	s.byID[hash(token)] = ss
	return token
}

// Lookup returns the session for a token and marks it used. Expired
// sessions are removed and not returned.
func (s *Sessions) Lookup(token string) (Session, bool) {
	return s.lookup(token, true)
}

// Peek returns the session for a token like Lookup, but does not mark it
// used: for requests a page makes on its own, such as a refresh every
// 30 seconds, which must not keep an unattended browser signed in past
// the idle timeout.
func (s *Sessions) Peek(token string) (Session, bool) {
	return s.lookup(token, false)
}

func (s *Sessions) lookup(token string, used bool) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	id := hash(token)
	ss, ok := s.byID[id]
	if !ok {
		return Session{}, false
	}
	if s.expired(ss, now) {
		delete(s.byID, id)
		return Session{}, false
	}
	if used {
		ss.LastSeen = now
	}
	return *ss, true
}

// SetIdle changes how long a session lasts without a request, for every
// session, the current ones included.
func (s *Sessions) SetIdle(idle time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Idle = idle
}

// SetMaxAge changes how long a session lasts after sign-in, remembered or
// not, for every session, the current ones included.
func (s *Sessions) SetMaxAge(maxAge time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.MaxAge = maxAge
}

// MaxAgeNow returns MaxAge, safe to call while SetMaxAge may run.
func (s *Sessions) MaxAgeNow() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.MaxAge
}

// SetVersion records which password a session's user has now (see
// Session.Version).
func (s *Sessions) SetVersion(token, version string) {
	if token == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss, ok := s.byID[hash(token)]; ok {
		ss.Version = version
	}
}

// SetTenant moves a session to another tenant (see Session.Tenant), and
// reports whether the session exists.
func (s *Sessions) SetTenant(token, tenant string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.byID[hash(token)]
	if ok {
		ss.Tenant = tenant
	}
	return ok
}

// Delete ends a session.
func (s *Sessions) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byID, hash(token))
}

// EndUser ends every session of a user except the one with token keep
// ("" keeps none), and reports how many ended. Usernames ignore case.
func (s *Sessions) EndUser(user, keep string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	keepID := hash(keep)
	n := 0
	for id, ss := range s.byID {
		if strings.EqualFold(ss.User, user) && (keep == "" || id != keepID) {
			delete(s.byID, id)
			n++
		}
	}
	return n
}

// List lists the sessions of user that have not expired, the one of the
// token current marked. Usernames ignore case.
func (s *Sessions) List(user, current string) []Info {
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := hash(current)
	out := []Info{}
	for id, ss := range s.byID {
		if strings.EqualFold(ss.User, user) && !s.expired(ss, now) {
			out = append(out, Info{ID: ListID(string(id[:])), Created: ss.Created, LastSeen: ss.LastSeen, Client: ss.Client,
				Method: ss.Method, Remember: ss.Remember, Current: current != "" && id == cur})
		}
	}
	SortInfo(out)
	return out
}

// End ends the session of user with the list ID id (Info.ID), and
// reports whether there was one.
func (s *Sessions) End(user, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, ss := range s.byID {
		if strings.EqualFold(ss.User, user) && ListID(string(key[:])) == id {
			delete(s.byID, key)
			return true
		}
	}
	return false
}

// Users lists the users with a session that has not expired, each once,
// in lower case.
func (s *Sessions) Users() []string {
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	out := []string{}
	for _, ss := range s.byID {
		u := strings.ToLower(ss.User)
		if !s.expired(ss, now) && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// Held is a session as the store keeps it, under the SHA-256 of its
// token.
type Held struct {
	Hash [32]byte
	Session
}

// Take removes every session and returns those that have not expired:
// for a server that moves them to another store when it starts keeping
// its sessions elsewhere.
func (s *Sessions) Take() []Held {
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Held
	for id, ss := range s.byID {
		if !s.expired(ss, now) {
			out = append(out, Held{Hash: id, Session: *ss})
		}
	}
	clear(s.byID)
	return out
}

// Forward hands each session started from now on to f instead of
// keeping it, or keeps them again when f is nil: for a server that moved
// its sessions to another store (Take), whose sign-ins already under way
// when it switched still finish here. Call it before Take, so every
// session is either taken or handed to f.
func (s *Sessions) Forward(f func(Held)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forward = f
}

// Len reports how many sessions are stored.
func (s *Sessions) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID)
}

func (s *Sessions) expired(ss *Session, now time.Time) bool {
	if now.Sub(ss.Created) >= s.MaxAge {
		return true
	}
	return !ss.Remember && now.Sub(ss.LastSeen) >= s.Idle
}

func (s *Sessions) pruneLocked(now time.Time) {
	for id, ss := range s.byID {
		if s.expired(ss, now) {
			delete(s.byID, id)
		}
	}
}

// trimUserLocked ends the oldest sessions of user until a new one fits
// under PerUser. Usernames ignore case.
func (s *Sessions) trimUserLocked(user string) {
	if s.PerUser <= 0 {
		return
	}
	type entry struct {
		id      [32]byte
		created time.Time
	}
	var mine []entry
	for id, ss := range s.byID {
		if strings.EqualFold(ss.User, user) {
			mine = append(mine, entry{id, ss.Created})
		}
	}
	if len(mine) < s.PerUser {
		return
	}
	sort.Slice(mine, func(i, j int) bool { return mine[i].created.Before(mine[j].created) })
	for _, e := range mine[:len(mine)-s.PerUser+1] {
		delete(s.byID, e.id)
	}
}

func (s *Sessions) evictLocked(n int) {
	type entry struct {
		id   [32]byte
		seen time.Time
	}
	all := make([]entry, 0, len(s.byID))
	for id, ss := range s.byID {
		all = append(all, entry{id, ss.LastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seen.Before(all[j].seen) })
	for _, e := range all[:min(n, len(all))] {
		delete(s.byID, e.id)
	}
}
