// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"

	"github.com/jrsamsanchez/signalith/internal/tenants"
)

// Where a user's password is checked.
const (
	// SourceLocal users have a password stored by Signalith.
	SourceLocal = "local"
	// SourceDirectory users sign in with their LDAP or Active Directory
	// password; Signalith keeps a record of them from their first sign-in.
	SourceDirectory = "directory"
	// SourceSSO users sign in with an OpenID Connect identity provider
	// (single sign-on); Signalith keeps a record of them from their first
	// sign-in.
	SourceSSO = "sso"
	// SourceBuiltin is the admin account from signalith.yaml. It is never
	// stored here; the API lists it so people can see it exists.
	SourceBuiltin = "builtin"
)

// User is one person who can sign in. It never holds a password hash.
type User struct {
	// Username is lower case and unique; sign-in ignores case.
	Username string `json:"username"`
	Name     string `json:"name,omitempty"`
	Email    string `json:"email,omitempty"`
	Role     Role   `json:"role"`
	Source   string `json:"source"`
	// Tenant is the tenant a tenant user belongs to and may only ever act
	// in; empty for the provider's own users (the built-in admin, and
	// directory and single sign-on users), who work in the default tenant
	// and may switch to any (see docs/multi-tenant.md).
	Tenant string `json:"tenant,omitempty"`
	// AllTenants is set when an admin let this provider analyst work in
	// every tenant (switch into it and read and change its data).
	// Provider admins may always; analysts only with this grant, and
	// tenant users and viewers never (AUTH-02).
	AllTenants bool `json:"all_tenants,omitempty"`
	// Disabled users cannot sign in, and their sessions end.
	Disabled bool `json:"disabled,omitempty"`
	// MustChangePassword sends the user to choose a new password right
	// after signing in, and refuses everything else until they do.
	MustChangePassword bool `json:"must_change_password,omitempty"`
	// DN is a directory user's entry, as found at their last sign-in.
	DN string `json:"dn,omitempty"`
	// Subject is who a single sign-on user is at their identity
	// provider: its issuer, a space and their subject (sub) there. Only
	// that identity can sign in as them.
	Subject string `json:"subject,omitempty"`
	// ExternalID is a single sign-on user's id at the identity provider
	// that provisions them (SCIM), as it sent it. A provisioned user with
	// no Subject yet has not signed in: their first sign-in with the same
	// username binds the identity.
	ExternalID string `json:"external_id,omitempty"`
	// InactiveAtIdP is true when provisioning disabled the user (they are
	// inactive at the identity provider). Provisioning re-enables only
	// users it disabled: an admin's disable here stays until an admin
	// enables them.
	InactiveAtIdP bool `json:"inactive_at_idp,omitempty"`
	// Refused says why a directory user has no access since the directory
	// was last asked about them: not found there (deleted, or disabled in
	// Active Directory), disabled or expired there, or in no mapped group.
	// It clears when they next sign in successfully.
	Refused string    `json:"refused,omitempty"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
	// TempSignInSet is when an admin last gave the user a temporary
	// password (MustChangePassword), which expires counting from then.
	// Other changes to the user leave it as it is. It is zero for a
	// user with no temporary password, and for one whose temporary
	// password an older version set: that expires counting from Updated,
	// as it did then.
	TempSignInSet time.Time  `json:"temp_sign_in_set,omitzero"`
	LastSignIn    *time.Time `json:"last_sign_in,omitempty"`
	// ShortPasswordSeen is when a sign-in of a local user last showed
	// that their password is shorter than MinPasswordLength (set before
	// that was the minimum), zero when it is not or nobody knows. Only
	// that is kept of it, nothing else about the password. A new password
	// clears it, and so does a sign-in with a long one.
	ShortPasswordSeen time.Time `json:"short_password_seen,omitzero"`
	// SessionEpoch moves on whenever the user's sessions must end on
	// every server: a new password, disabled, refused by the directory.
	// Sessions record the epoch they were made in.
	SessionEpoch int64 `json:"-"`
}

// NewUser is what an admin enters to add a local user.
type NewUser struct {
	Username           string
	Name               string
	Email              string
	Role               Role
	Password           string
	MustChangePassword bool
	// Tenant makes a tenant user (see User.Tenant); empty for a provider
	// user.
	Tenant string
	// AllTenants lets a provider analyst work in every tenant
	// (User.AllTenants); not for a tenant user.
	AllTenants bool
}

// Change edits a user; nil fields stay as they are.
type Change struct {
	Name     *string
	Email    *string
	Role     *Role
	Disabled *bool
	// AllTenants grants or takes back work in every tenant (User.AllTenants).
	AllTenants *bool
}

var (
	ErrNotFound = errors.New("there is no user with that name")
	ErrExists   = errors.New("that username is taken; choose another")
	// ErrLastAdmin stops a change that would leave nobody able to manage
	// Signalith.
	ErrLastAdmin = errors.New("Signalith needs at least one enabled admin; make someone else an admin first")
	// ErrManaged refuses edits to what the directory decides.
	ErrManaged = errors.New("the name, email, role and password of directory users come from the directory; here you can only disable or delete them")
	// ErrManagedSSO refuses edits to what the identity provider decides.
	ErrManagedSSO = errors.New("the name, email and role of single sign-on users come from the identity provider at each sign-in; here you can only disable or delete them")
	// ErrReserved refuses the built-in admin's name.
	ErrReserved = errors.New("that name belongs to the built-in admin from signalith.yaml; choose another")
)

// FieldError is a value that cannot be used, with the field it belongs
// to (username, name, email, role or password), so a form can mark it.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string { return e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

func fieldError(field string, err error) error {
	if err == nil {
		return nil
	}
	return &FieldError{Field: field, Err: err}
}

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

// NormalizeUsername returns the stored form of a username: trimmed and
// lower case.
func NormalizeUsername(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// ValidUsername checks a new local username.
func ValidUsername(name string) error {
	if !usernamePattern.MatchString(name) {
		return errors.New("usernames are 1-64 letters, digits, dots, dashes, underscores or @, starting with a letter or digit")
	}
	return nil
}

// ErrTenantSuffix refuses a provider user whose name ends like a tenant
// user's.
var ErrTenantSuffix = errors.New("names ending in @ and a word with no dot, like alice@acme, are kept for tenant users; " +
	"use a full email address or a name without @")

// TenantUsername returns the name a tenant's user is kept under: what
// was typed with "@" and the tenant ID after it, so no tenant's user
// can take, or find out about, a name of the provider's or of another
// tenant. A name already ending in "@<tenant>" is kept as it is; any
// other @ is refused.
func TenantUsername(name, tenant string) (string, error) {
	name = NormalizeUsername(name)
	local, found := strings.CutSuffix(name, "@"+tenant)
	if found && local == "" {
		found = false
	}
	if !found {
		local = name
	}
	if strings.Contains(local, "@") {
		return "", fmt.Errorf("a tenant user's name cannot have @ in it: Signalith adds @%s itself", tenant)
	}
	full := local + "@" + tenant
	if err := ValidUsername(full); err != nil {
		return "", fmt.Errorf("usernames are letters, digits, dots, dashes or underscores, starting with a letter or digit, and at most %d long here", 63-len(tenant))
	}
	return full, nil
}

// tenantLike reports whether name ends in "@" and something that could
// be a tenant ID (TenantUsername): names the provider's users cannot take.
func tenantLike(name string) bool {
	i := strings.LastIndexByte(name, '@')
	if i < 0 {
		return false
	}
	suffix := name[i+1:]
	return suffix == tenants.Default || tenants.ValidID(suffix) == nil
}

func validName(name string) error {
	if len([]rune(name)) > 100 {
		return errors.New("keep the name under 100 characters")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("the name cannot contain control characters")
		}
	}
	return nil
}

func validEmail(email string) error {
	if email == "" {
		return nil
	}
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || len(email) > 254 {
		return fmt.Errorf("%q is not an email address like name@example.com", email)
	}
	return nil
}

// MinPasswordLength is the shortest new password Signalith accepts: the
// 15 characters NIST SP 800-63B-4 asks for when a password is the only
// way an account signs in. Sign-in never checks it.
const MinPasswordLength = 15

// minKeptPasswordLength is the shortest password HashPassword hashes: the
// minimum of earlier versions, so a password set then keeps working when
// it is hashed again (at a higher cost after sign-in, or from
// SIGNALITH_ADMIN_PASSWORD at every start).
const minKeptPasswordLength = 8

// HashPassword returns a bcrypt hash of a password, normalized
// (NormalizePassword), after checking its length against the minimum of
// earlier versions. A password someone is choosing goes through
// CheckNewPassword first, which asks for MinPasswordLength.
func HashPassword(pw string) (string, error) {
	pw = NormalizePassword(pw)
	if err := checkLength(pw, minKeptPasswordLength); err != nil {
		return "", err
	}
	h, err := bcrypt.GenerateFromPassword(bcryptInput(pw), hashCost)
	return string(h), err
}

// HashCost is the bcrypt cost of new password hashes: 12, as OWASP's
// password storage guidance asks of bcrypt (bcrypt.DefaultCost is 10).
// A local user's hash of a lower cost is made again at this cost the
// next time the password is checked and right (Store.CheckPassword).
const HashCost = 12

// hashCost is the bcrypt cost of new password hashes: always HashCost,
// except in a test binary that asks for UseFastHashesInTests.
var hashCost = HashCost

// UseFastHashesInTests makes new password hashes (and the dummy hash
// WasteTime checks against) use bcrypt.MinCost, so a package whose tests
// create many users finishes in time under the race detector. Call it
// from TestMain, before m.Run. It panics outside a test binary, so a
// production binary always hashes at HashCost.
func UseFastHashesInTests() {
	if !testing.Testing() {
		panic("users: UseFastHashesInTests called outside a test binary")
	}
	hashCost = bcrypt.MinCost
}

// ComparePassword reports whether pw is the password hash was made from by
// HashPassword (or by any bcrypt tool, for a password of up to 72 bytes).
// A hash made before passwords were normalized matches the password as it
// was typed then, so nobody whose password has such characters is locked
// out.
func ComparePassword(hash, pw string) bool {
	if hash == "" {
		return false
	}
	n := NormalizePassword(pw)
	if bcrypt.CompareHashAndPassword([]byte(hash), bcryptInput(n)) == nil {
		return true
	}
	return n != pw && bcrypt.CompareHashAndPassword([]byte(hash), bcryptInput(pw)) == nil
}

// NormalizePassword returns pw in Unicode normalization form NFKC, as NIST
// SP 800-63B asks, so a password typed on another keyboard or system
// that composes accents or full-width characters differently still
// matches. A password over maxNormalizeBytes is returned as it is: it is
// far over MaxPasswordLength, so it is refused or cannot match, and
// normalizing a megabyte sent to the sign-in page would cost the server
// half a second of work.
func NormalizePassword(pw string) string {
	if len(pw) > maxNormalizeBytes {
		return pw
	}
	return norm.NFKC.String(pw)
}

// maxNormalizeBytes is the longest password NormalizePassword changes:
// 16 KB, many times MaxPasswordLength in any script.
const maxNormalizeBytes = 16 << 10

// bcryptLimit is the most bytes of a password bcrypt reads.
const bcryptLimit = 72

// bcryptInput is what bcrypt hashes for pw. A password of up to 72 bytes
// is hashed as it is, so its hash is the one every version of Signalith and
// every bcrypt tool makes. A longer one (64 characters of a non-Latin
// script can be 192 bytes) is first reduced to a keyed SHA-256 of all of
// it, base64 encoded, so no part of it is cut off. The key keeps such a
// hash from being matched against plain SHA-256 hashes leaked elsewhere.
func bcryptInput(pw string) []byte {
	if len(pw) <= bcryptLimit {
		return []byte(pw)
	}
	m := hmac.New(sha256.New, []byte("signalith bcrypt input v1"))
	m.Write([]byte(pw))
	return []byte(base64.RawStdEncoding.EncodeToString(m.Sum(nil)))
}

// dummyHash is compared against when a user does not exist, so a wrong
// username takes as long to refuse as a wrong password.
var dummyHash = sync.OnceValue(func() []byte { return dummyHashAt(hashCost) })

// dummyHashes are dummy hashes by bcrypt cost (dummyHashAt).
var (
	dummyMu     sync.Mutex
	dummyHashes = map[int][]byte{}
)

// dummyHashAt returns a hash of no real password at cost, made once.
func dummyHashAt(cost int) []byte {
	cost = min(max(cost, bcrypt.MinCost), bcrypt.MaxCost)
	dummyMu.Lock()
	defer dummyMu.Unlock()
	if h, ok := dummyHashes[cost]; ok {
		return h
	}
	h, _ := bcrypt.GenerateFromPassword([]byte("not-a-real-password"), cost)
	dummyHashes[cost] = h
	return h
}

// dummyKey picks a dummy cost for a name (Store.WasteTime). It is new
// each time the server starts, so the cost a name gets cannot be worked
// out ahead.
var dummyKey = func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}()

// dummyCost is the bcrypt cost Store.WasteTime checks name at; false when
// no hash is stored.
func (s *Store) dummyCost(name string) (int, bool) {
	s.mu.RLock()
	costs := s.costs
	s.mu.RUnlock()
	if len(costs) == 0 {
		return 0, false
	}
	m := hmac.New(sha256.New, dummyKey)
	m.Write([]byte(NormalizeUsername(name)))
	sum := m.Sum(nil)
	return costs[binary.BigEndian.Uint64(sum[:8])%uint64(len(costs))], true
}

// WasteTime is the package's WasteTime for a sign-in as name, a user that
// does not exist, at a bcrypt cost that stored hashes have: each name
// gets one of the stored hashes' costs, picked by a keyed hash of the
// name, so unknown names take as long as the stored users do, in the same
// proportions. Without it, users whose hashes an older version made at a
// lower cost (and who have not signed in since) would be told apart from
// names that do not exist by how quickly they are refused (AUTHRT-12).
func (s *Store) WasteTime(name, pw string) {
	h := dummyHash
	if cost, ok := s.dummyCost(name); ok {
		h = func() []byte { return dummyHashAt(cost) }
	}
	n := NormalizePassword(pw)
	_ = bcrypt.CompareHashAndPassword(h(), bcryptInput(n))
	if n != pw {
		_ = bcrypt.CompareHashAndPassword(h(), bcryptInput(pw))
	}
}

// WasteTime does the work of checking a password without a user, so
// sign-in failures take the same time whatever the reason.
// It checks twice where ComparePassword would.
func WasteTime(pw string) {
	n := NormalizePassword(pw)
	_ = bcrypt.CompareHashAndPassword(dummyHash(), bcryptInput(n))
	if n != pw {
		_ = bcrypt.CompareHashAndPassword(dummyHash(), bcryptInput(pw))
	}
}

// GeneratePasswordFor returns GeneratePassword's kind of password that
// CheckNewPassword accepts for username: a random one can, now and then,
// contain a short user name, which the rules refuse.
func GeneratePasswordFor(username string) string {
	pw := GeneratePassword()
	for i := 0; i < 100 && CheckNewPassword(username, pw) != nil; i++ {
		pw = GeneratePassword()
	}
	return pw
}

// GeneratePassword returns a random temporary password such as
// "kq7m-3xhp-9tvd-w2fa": 16 characters (about 79 bits) from letters and
// digits that are hard to confuse, in groups of four to read out easily.
func GeneratePassword() string {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	// Bytes of 248 (31*8) and above are drawn again, so every character
	// is equally likely.
	const limit = 256 - 256%len(alphabet)
	var sb strings.Builder
	buf := make([]byte, 32)
	n := 0
	for n < 16 {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		for _, v := range buf {
			if int(v) >= limit {
				continue
			}
			if n > 0 && n%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[int(v)%len(alphabet)])
			if n++; n == 16 {
				break
			}
		}
	}
	return sb.String()
}

// Store keeps the users in a Backend, with a copy in memory for reads:
// the users file (Open), memory only (NewMemory), or the shared
// configuration of a cluster. The rules (unique names, the reserved
// name, at least one enabled admin, what the directory decides) are
// checked here, on the user as the backend has it at the moment of the
// change.
type Store struct {
	// BuiltinAdmin is the built-in admin's name from signalith.yaml. The
	// name is reserved, and that account counts as an enabled admin unless
	// it is turned off (SetBuiltinDisabled).
	BuiltinAdmin string
	// Builtin, when set, names the built-in admin and its password hash
	// instead of BuiltinAdmin: the servers of a cluster keep it in the
	// shared settings. ok is false while it is not known.
	Builtin func() (name, hash string, ok bool)
	// SignIns, when set, records sign-ins instead of the backend: the
	// servers of a cluster keep them apart from the users, so a sign-in
	// does not change the user. builtin is true for the built-in admin.
	SignIns func(ctx context.Context, name string, builtin bool)
	// Hold, when set, is taken around each change made on the Users page
	// or by a user to their password (not sign-ins, which may be lost):
	// release ends it, and an error refuses the change. A server holds
	// off the move of the users file into the shared settings with it.
	Hold func() (release func(), err error)
	Now  func() time.Time
	// offMu guards seenOff, whether the last copy had the built-in admin
	// turned off, ownOff, a change this store is making, and noticed (see
	// SetBuiltinNoticed).
	offMu   sync.Mutex
	seenOff *bool
	ownOff  *bool
	noticed func(off bool, why string)

	b    Backend
	path string

	// loadMu lets one copy be made from the backend at a time, so an
	// older one is never put in use after a newer one.
	loadMu sync.Mutex
	mu     sync.RWMutex
	users  map[string]*User
	hashes map[string]string // username -> bcrypt hash, local users only
	// costs holds the bcrypt cost of each of hashes, in no set order
	// (Store.WasteTime).
	costs []int
	mfa   map[string]*MFA
	etags map[string]string

	// recheck is how often reads look for changes to the file, checked
	// when they last did, and reading whether one such read is under way.
	recheck   time.Duration
	checkMu   sync.Mutex
	checked   time.Time
	checkedOK bool
	reading   bool
}

// recheckEvery is how often reads look for changes another server made.
const recheckEvery = time.Second

// New returns a store over a backend, with the users it holds now.
func New(b Backend) (*Store, error) {
	s := &Store{Now: time.Now, b: b, users: map[string]*User{}, hashes: map[string]string{}, mfa: map[string]*MFA{}, etags: map[string]string{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	b.OnChange(func() { _ = s.load() })
	return s, nil
}

// NewMemory returns a store that keeps users only in memory.
func NewMemory() *Store {
	s, _ := New(newFileBackend(""))
	return s
}

// Open loads the users file, or starts empty if it does not exist yet.
// A file that cannot be read is an error rather than an empty list, so a
// damaged file is never overwritten.
func Open(path string) (*Store, error) {
	f := newFileBackend(path)
	if _, err := f.reloadLocked(); err != nil {
		return nil, err
	}
	s, err := New(f)
	if err != nil {
		return nil, err
	}
	s.path = path
	s.recheck = recheckEvery
	s.checked, s.checkedOK = time.Now(), true
	return s, nil
}

// load makes the copy for reads again from the backend.
func (s *Store) load() error {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	recs, err := s.b.Load()
	if err != nil {
		return err
	}
	people, hashes, etags, mfa := make(map[string]*User, len(recs)), map[string]string{}, make(map[string]string, len(recs)), map[string]*MFA{}
	var costs []int
	for name, r := range recs {
		u := r.User
		u.SessionEpoch = r.Epoch
		people[name] = &u
		etags[name] = r.ETag
		if r.Hash != "" && u.Source == SourceLocal {
			hashes[name] = r.Hash
			if c, err := bcrypt.Cost([]byte(r.Hash)); err == nil {
				costs = append(costs, c)
			}
		}
		if r.MFA != nil {
			mfa[name] = r.MFA.clone()
		}
	}
	s.mu.Lock()
	slices.Sort(costs)
	s.users, s.hashes, s.etags, s.mfa, s.costs = people, hashes, etags, mfa, costs
	s.mu.Unlock()
	s.builtinAfterLoad()
	return nil
}

// fresh brings the users up to date with changes another server made to
// the file, looking at most once every recheck. A file that cannot be
// read just then leaves the users as they were.
//
// The file is read by one caller at a time, so a shared folder that stops
// answering holds up that one read, never every sign-in and page: the
// others go on with the users as last read.
func (s *Store) fresh() {
	r, ok := s.b.(interface{ refresh() })
	if !ok || s.path == "" {
		return
	}
	s.checkMu.Lock()
	due := !s.reading && (!s.checkedOK || time.Since(s.checked) >= s.recheck)
	if due {
		s.checked, s.checkedOK, s.reading = time.Now(), true, true
	}
	s.checkMu.Unlock()
	if !due {
		return
	}
	defer func() {
		s.checkMu.Lock()
		s.reading = false
		s.checkMu.Unlock()
	}()
	r.refresh()
}

// Path returns the users file, or "" for a store that keeps users
// elsewhere.
func (s *Store) Path() string { return s.path }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) sortedNamesLocked() []string {
	names := make([]string, 0, len(s.users))
	for n := range s.users {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Get returns a user by name, ignoring case.
func (s *Store) Get(name string) (User, bool) {
	s.fresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[NormalizeUsername(name)]
	if !ok {
		return User{}, false
	}
	return *u, true
}

// ETag returns the version of the user name as last read, for a change
// that must not undo another made since (UpdateIf and the like); "" when
// there is no such user.
func (s *Store) ETag(name string) string {
	s.fresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.etags[NormalizeUsername(name)]
}

// List returns every user, sorted by username.
func (s *Store) List() []User {
	s.fresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.users))
	for _, n := range s.sortedNamesLocked() {
		out = append(out, *s.users[n])
	}
	return out
}

// builtinName returns the built-in admin's name, or "" when there is
// none.
func (s *Store) builtinName() string {
	if s.Builtin != nil {
		name, _, ok := s.Builtin()
		if !ok {
			return ""
		}
		return name
	}
	return s.BuiltinAdmin
}

func (s *Store) reserved(name string) bool {
	b := s.builtinName()
	return b != "" && strings.EqualFold(name, b)
}

// hold takes Hold, when set.
func (s *Store) hold() (func(), error) {
	if s.Hold == nil {
		return func() {}, nil
	}
	return s.Hold()
}

// Create adds a local user.
func (s *Store) Create(ctx context.Context, in NewUser) (User, error) {
	name := NormalizeUsername(in.Username)
	if in.Tenant != "" {
		if err := tenants.ValidID(in.Tenant); err != nil {
			return User{}, fieldError("tenant", err)
		}
		full, err := TenantUsername(name, in.Tenant)
		if err != nil {
			return User{}, fieldError("username", err)
		}
		name = full
	}
	if err := ValidUsername(name); err != nil {
		return User{}, fieldError("username", err)
	}
	if in.Tenant == "" && tenantLike(name) {
		return User{}, fieldError("username", ErrTenantSuffix)
	}
	if s.reserved(name) {
		return User{}, fieldError("username", ErrReserved)
	}
	if _, taken := s.Get(name); taken {
		return User{}, fieldError("username", ErrExists)
	}
	in.Name, in.Email = strings.TrimSpace(in.Name), strings.TrimSpace(in.Email)
	if err := validName(in.Name); err != nil {
		return User{}, fieldError("name", err)
	}
	if err := validEmail(in.Email); err != nil {
		return User{}, fieldError("email", err)
	}
	if !in.Role.Valid() {
		return User{}, fieldError("role", fmt.Errorf("role %q must be viewer, analyst or admin", in.Role))
	}
	if err := CheckNewPassword(name, in.Password); err != nil {
		return User{}, fieldError("password", err)
	}
	if in.AllTenants && (in.Tenant != "" || in.Role != Analyst) {
		return User{}, fieldError("all_tenants", errors.New("only a provider's analysts are let work in all tenants"))
	}
	hash, err := HashPassword(in.Password)
	if err != nil {
		return User{}, fieldError("password", err)
	}
	release, err := s.hold()
	if err != nil {
		return User{}, err
	}
	defer release()
	now := s.now()
	r, err := s.b.Create(ctx, Actor(ctx), Record{User: User{Username: name, Name: in.Name, Email: in.Email, Role: in.Role, Source: SourceLocal, Tenant: in.Tenant, AllTenants: in.AllTenants,
		MustChangePassword: in.MustChangePassword, TempSignInSet: tempSignInSet(in.MustChangePassword, now), Created: now, Updated: now}, Hash: hash, Epoch: 1})
	if errors.Is(err, ErrExists) {
		return User{}, fieldError("username", ErrExists)
	}
	if err != nil {
		return User{}, err
	}
	return recordUser(r), nil
}

// recordUser returns the user of a record, with its session epoch.
func recordUser(r Record) User {
	u := r.User
	u.SessionEpoch = r.Epoch
	return u
}

// adminsLeft counts the enabled admins if the named user had role and
// disabled instead. The built-in admin counts unless it is turned off.
func (s *Store) adminsLeft(name string, role Role, disabled bool) int {
	builtin := s.builtinName()
	if builtin != "" && s.builtinOff() {
		builtin = ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	if builtin != "" {
		n++
	}
	if _, ok := s.users[name]; !ok && role == Admin && !disabled {
		// A user this copy does not hold yet.
		n++
	}
	for _, u := range s.users {
		r, off := u.Role, u.Disabled
		if u.Username == name {
			r, off = role, disabled
		}
		// Directory users' roles depend on groups that may have changed
		// since they last signed in, so only local admins count, and
		// only the provider's own: a tenant's admins manage only their
		// tenant.
		if u.Source == SourceLocal && r == Admin && !off && u.Tenant == "" {
			n++
		}
	}
	return n
}

// Update changes a user's details, role or disabled state. Directory
// users can only be disabled or enabled.
func (s *Store) Update(ctx context.Context, name string, ch Change) (User, error) {
	return s.UpdateIf(ctx, name, "", ch)
}

// UpdateIf is Update for a user read at etag (ETag): ErrStale, or an
// error naming who changed it, when it changed since. An empty etag
// changes the user as it is now.
func (s *Store) UpdateIf(ctx context.Context, name, etag string, ch Change) (User, error) {
	name = NormalizeUsername(name)
	release, err := s.hold()
	if err != nil {
		return User{}, err
	}
	defer release()
	r, err := s.b.Change(ctx, Actor(ctx), name, etag, func(r *Record) error {
		cur := r.User
		u := cur
		if ch.Name != nil {
			u.Name = strings.TrimSpace(*ch.Name)
		}
		if ch.Email != nil {
			u.Email = strings.TrimSpace(*ch.Email)
		}
		if ch.Role != nil {
			u.Role = *ch.Role
		}
		if ch.Disabled != nil {
			u.Disabled = *ch.Disabled
		}
		if ch.AllTenants != nil {
			if *ch.AllTenants && cur.Tenant != "" {
				return fieldError("all_tenants", errors.New("a tenant's users work only in their own tenant"))
			}
			u.AllTenants = *ch.AllTenants
		}
		if u.Role != cur.Role {
			// A grant is for the analyst it was given to: a role change
			// takes it back, so it never wakes up later (AUTH-02). One
			// request cannot do both, so nothing is dropped silently.
			if ch.AllTenants != nil && *ch.AllTenants {
				return fieldError("all_tenants", errors.New("change the role first, then let the analyst work in all tenants"))
			}
			u.AllTenants = false
		}
		if u.AllTenants && u.Role != Analyst {
			return fieldError("all_tenants", errors.New("only analysts are let work in all tenants; admins always may"))
		}
		if cur.Source == SourceDirectory && (u.Name != cur.Name || u.Email != cur.Email || u.Role != cur.Role) {
			return ErrManaged
		}
		if cur.Source == SourceSSO && (u.Name != cur.Name || u.Email != cur.Email || u.Role != cur.Role) {
			return ErrManagedSSO
		}
		// Only what changes is checked: a name or email the directory or
		// identity provider set may not pass, and must not stop an admin
		// from disabling the user.
		if u.Name != cur.Name {
			if err := validName(u.Name); err != nil {
				return fieldError("name", err)
			}
		}
		if u.Email != cur.Email {
			if err := validEmail(u.Email); err != nil {
				return fieldError("email", err)
			}
		}
		if !u.Role.Valid() {
			return fieldError("role", fmt.Errorf("role %q must be viewer, analyst or admin", u.Role))
		}
		wasAdmin := cur.Source == SourceLocal && cur.Role == Admin && !cur.Disabled && cur.Tenant == ""
		if wasAdmin && (u.Role != Admin || u.Disabled) && s.adminsLeft(name, u.Role, u.Disabled) == 0 {
			return ErrLastAdmin
		}
		if u == cur {
			return ErrNoChange
		}
		if u.Disabled && !cur.Disabled {
			// Their sessions end everywhere.
			r.Epoch++
		}
		if u.Disabled != cur.Disabled {
			// The admin decides now, not provisioning.
			u.InactiveAtIdP = false
		}
		u.Updated = s.now()
		r.User = u
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return recordUser(r), nil
}

// Delete removes a user and returns what was removed.
func (s *Store) Delete(ctx context.Context, name string) (User, error) {
	return s.DeleteIf(ctx, name, "")
}

// DeleteIf is Delete for a user read at etag (see UpdateIf).
func (s *Store) DeleteIf(ctx context.Context, name, etag string) (User, error) {
	name = NormalizeUsername(name)
	release, err := s.hold()
	if err != nil {
		return User{}, err
	}
	defer release()
	var gone User
	err = s.b.Delete(ctx, Actor(ctx), name, etag, func(r Record) error {
		cur := r.User
		if cur.Source == SourceLocal && cur.Role == Admin && !cur.Disabled && cur.Tenant == "" && s.adminsLeft(name, Viewer, true) == 0 {
			return ErrLastAdmin
		}
		gone = recordUser(r)
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return gone, nil
}

// tempSignInSet is User.TempSignInSet for a password set at now: now for
// a temporary one, else zero.
func tempSignInSet(mustChange bool, now time.Time) time.Time {
	if mustChange {
		return now
	}
	return time.Time{}
}

// TempSignInSince returns when the user's temporary password was set, the
// time its expiry counts from: TempSignInSet, or Updated for a user whose
// temporary password an older version set.
func (u User) TempSignInSince() time.Time {
	if !u.TempSignInSet.IsZero() {
		return u.TempSignInSet
	}
	return u.Updated
}

// SetPassword gives a local user a new password. mustChange makes it a
// temporary one the user replaces at their next sign-in. Their sessions
// end everywhere.
func (s *Store) SetPassword(ctx context.Context, name, password string, mustChange bool) (User, error) {
	return s.SetPasswordIf(ctx, name, "", password, mustChange)
}

// SetPasswordIf is SetPassword for a user read at etag (see UpdateIf).
func (s *Store) SetPasswordIf(ctx context.Context, name, etag, password string, mustChange bool) (User, error) {
	name = NormalizeUsername(name)
	if u, ok := s.Get(name); !ok {
		return User{}, ErrNotFound
	} else if u.Source != SourceLocal {
		return User{}, ErrManaged
	}
	if err := CheckNewPassword(name, password); err != nil {
		return User{}, fieldError("password", err)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return User{}, fieldError("password", err)
	}
	release, err := s.hold()
	if err != nil {
		return User{}, err
	}
	defer release()
	r, err := s.b.Change(ctx, Actor(ctx), name, etag, func(r *Record) error {
		if r.Source != SourceLocal {
			return ErrManaged
		}
		r.MustChangePassword = mustChange
		r.Updated = s.now()
		r.TempSignInSet = tempSignInSet(mustChange, r.Updated)
		r.ShortPasswordSeen = time.Time{}
		r.Hash = hash
		r.Epoch++
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return recordUser(r), nil
}

// CheckPassword reports whether password is the local user's password. It
// takes as long for a user that does not exist.
func (s *Store) CheckPassword(name, password string) bool {
	s.fresh()
	s.mu.RLock()
	hash, ok := s.hashes[NormalizeUsername(name)]
	s.mu.RUnlock()
	if !ok {
		s.WasteTime(name, password)
		return false
	}
	if !ComparePassword(hash, password) {
		return false
	}
	s.rehash(name, hash, password)
	return true
}

// rehash makes a local user's password hash again at hashCost when it is
// of a lower cost (made by an older version), now that the password is
// known to be right. It is done before the caller goes on, so what it
// records of the password (a session's, a known browser's) is the new
// hash's. A failure only leaves the old hash in place.
func (s *Store) rehash(name, hash, password string) {
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost >= hashCost {
		return
	}
	// The new hash is made before the hold is taken, as SetPassword does:
	// the hold keeps the users file from moving into the shared settings
	// mid-change, and bcrypt's quarter second need not hold that off.
	// Nothing read before the hold is trusted after it: the change below
	// replaces only the very hash that was checked.
	h, err := HashPassword(password)
	if err != nil {
		return
	}
	release, err := s.hold()
	if err != nil {
		return
	}
	defer release()
	_, _ = s.b.Change(context.Background(), "signalith", NormalizeUsername(name), "", func(r *Record) error {
		// Only the hash that was checked is replaced: one changed
		// meanwhile stays.
		if r.Source != SourceLocal || r.Hash != hash {
			return ErrNoChange
		}
		r.Hash = h
		return nil
	})
}

// PasswordVersion changes whenever the user's password does, so a cache
// of checked passwords can include it in its keys.
func (s *Store) PasswordVersion(name string) string {
	s.fresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hashes[NormalizeUsername(name)]
}

// signInWrites limits how often a sign-in time is written, so a script
// signing in on every request does not rewrite the file each time.
const signInWrites = time.Minute

// RecordSignIn notes when a user signed in. It changes only that, in the
// user as it is now: a user another server disabled or deleted meanwhile
// stays disabled or deleted.
func (s *Store) RecordSignIn(ctx context.Context, name string) {
	name = NormalizeUsername(name)
	if s.SignIns != nil {
		s.SignIns(ctx, name, false)
		return
	}
	now := s.now()
	_, _ = s.b.Change(ctx, Actor(ctx), name, "", func(r *Record) error {
		if r.LastSignIn != nil && now.Sub(*r.LastSignIn) < signInWrites {
			return ErrNoChange
		}
		r.LastSignIn = &now
		return nil
	})
}

// NoteShortPassword records whether the password a local user just
// signed in with is shorter than MinPasswordLength (User.
// ShortPasswordSeen). It writes only when that changes.
func (s *Store) NoteShortPassword(ctx context.Context, name string, short bool) {
	name = NormalizeUsername(name)
	if u, ok := s.Get(name); !ok || u.Source != SourceLocal || short == !u.ShortPasswordSeen.IsZero() {
		return
	}
	now := s.now()
	_, _ = s.b.Change(ctx, Actor(ctx), name, "", func(r *Record) error {
		if r.Source != SourceLocal || short == !r.ShortPasswordSeen.IsZero() {
			return ErrNoChange
		}
		if short {
			r.ShortPasswordSeen = now
		} else {
			r.ShortPasswordSeen = time.Time{}
		}
		return nil
	})
}

// RecordBuiltinSignIn notes when the built-in admin signed in.
func (s *Store) RecordBuiltinSignIn(ctx context.Context) {
	if s.SignIns != nil {
		s.SignIns(ctx, s.builtinName(), true)
		return
	}
	if f, ok := s.b.(*fileBackend); ok {
		f.recordBuiltin(s.now())
	}
}

// BuiltinLastSignIn returns when the built-in admin last signed in.
func (s *Store) BuiltinLastSignIn() *time.Time {
	s.fresh()
	if f, ok := s.b.(*fileBackend); ok {
		return f.builtinLastSignIn()
	}
	return nil
}

// SeeDirectoryUser records a directory user who just signed in: added on
// their first sign-in, then kept up to date with the name, email and role
// the directory gives. A disabled user is returned unchanged, and a name
// taken by a local user is refused.
func (s *Store) SeeDirectoryUser(ctx context.Context, d DirectoryUser) (User, error) {
	name := NormalizeUsername(d.Username)
	if name == "" || s.reserved(name) {
		return User{}, ErrReserved
	}
	for try := 1; ; try++ {
		now := s.now()
		r, err := s.b.Change(ctx, Actor(ctx), name, "", func(r *Record) error {
			if r.Source != SourceDirectory {
				return ErrExists
			}
			if r.Disabled {
				return ErrNoChange
			}
			u := r.User
			changed := u.Name != d.Name || u.Email != d.Email || u.Role != d.Role || u.DN != d.DN || u.Refused != ""
			if u.Role != d.Role {
				// A role change takes back work in all tenants (AUTH-02).
				u.AllTenants = false
			}
			u.Name, u.Email, u.Role, u.DN, u.Refused = d.Name, d.Email, d.Role, d.DN, ""
			if changed {
				u.Updated = now
			}
			if s.SignIns != nil {
				// The sign-in is recorded apart.
				if !changed {
					return ErrNoChange
				}
			} else {
				if !changed && u.LastSignIn != nil && now.Sub(*u.LastSignIn) < signInWrites {
					return ErrNoChange
				}
				u.LastSignIn = &now
			}
			r.User = u
			return nil
		})
		if !errors.Is(err, ErrNotFound) {
			if err != nil {
				return User{}, err
			}
			s.signedIn(ctx, r)
			return recordUser(r), nil
		}
		// Their first sign-in.
		if tenantLike(name) {
			return User{}, ErrTenantSuffix
		}
		r, err = s.b.Create(ctx, Actor(ctx), Record{User: User{Username: name, Source: SourceDirectory, Name: d.Name, Email: d.Email,
			Role: d.Role, DN: d.DN, Created: now, Updated: now, LastSignIn: &now}, Epoch: 1})
		if errors.Is(err, ErrExists) && try < 3 {
			// Someone else added them just now: change that one.
			continue
		}
		if err != nil {
			return User{}, err
		}
		s.signedIn(ctx, r)
		return recordUser(r), nil
	}
}

// signedIn records a directory user's sign-in through SignIns, when set.
func (s *Store) signedIn(ctx context.Context, r Record) {
	if s.SignIns != nil && !r.Disabled {
		s.SignIns(ctx, r.Username, false)
	}
}

// RefreshDirectoryUser updates a directory user from a new look at the
// directory (without their password): name, email, DN and role, and it
// clears Refused. It reports whether anything changed.
func (s *Store) RefreshDirectoryUser(ctx context.Context, name string, d DirectoryUser) (User, bool, error) {
	name = NormalizeUsername(name)
	release, err := s.hold()
	if err != nil {
		return User{}, false, err
	}
	defer release()
	changed := false
	r, err := s.b.Change(ctx, Actor(ctx), name, "", func(r *Record) error {
		if r.Source != SourceDirectory {
			return ErrNotFound
		}
		u := r.User
		u.Name, u.Email, u.Role, u.DN, u.Refused = d.Name, d.Email, d.Role, d.DN, ""
		if u.Role != r.Role {
			u.AllTenants = false // as in UpdateIf (AUTH-02)
		}
		if u == r.User {
			return ErrNoChange
		}
		u.Updated = s.now()
		r.User, changed = u, true
		return nil
	})
	if err != nil {
		return User{}, false, err
	}
	return recordUser(r), changed, nil
}

// RefuseDirectoryUser records that the directory no longer lets a
// directory user in, and why; their sessions end everywhere. It reports
// whether that is news.
func (s *Store) RefuseDirectoryUser(ctx context.Context, name, reason string) (User, bool, error) {
	name = NormalizeUsername(name)
	if reason == "" {
		reason = "refused by the directory"
	}
	release, err := s.hold()
	if err != nil {
		return User{}, false, err
	}
	defer release()
	changed := false
	r, err := s.b.Change(ctx, Actor(ctx), name, "", func(r *Record) error {
		if r.Source != SourceDirectory {
			return ErrNotFound
		}
		if r.Refused == reason {
			return ErrNoChange
		}
		r.Refused = reason
		r.Updated = s.now()
		r.Epoch++
		changed = true
		return nil
	})
	if err != nil {
		return User{}, false, err
	}
	return recordUser(r), changed, nil
}

// Count returns how many users come from each source.
func (s *Store) Count() map[string]int {
	s.fresh()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]int{SourceLocal: 0, SourceDirectory: 0, SourceSSO: 0}
	for _, u := range s.users {
		out[u.Source]++
	}
	return out
}
