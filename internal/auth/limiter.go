// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Limiter slows password guessing without giving anyone a way to keep the
// real user out. It counts failed sign-ins in these buckets:
//
//   - per address: MaxPerAddress failures within Window, whatever the
//     accounts, lock the address for Lockout (one address trying many
//     accounts). A known browser is not held to it, since its cookie is
//     only good for its own account, and neither is a known address
//     (below) for its own account, so an unlisted shared address cannot
//     keep out the people who already sign in from it;
//   - per address and account: Max failures within Window lock that
//     account for that address;
//   - per account, from browsers and addresses that have not signed in to
//     it before: after MaxPerAccount failures within SlowWindow, from any
//     addresses, each further try must wait, 1 second after the first
//     and twice as long after each failure since, up to MaxSlow. The
//     account is never locked: it is only slowed down for strangers;
//   - per known browser: a browser that signed in to the account before
//     (Client.Browser) is not slowed by that count. It has a bucket of
//     its own instead, where Max failures lock it for that account.
//     Known browsers together have MaxPerAccount failures within
//     SlowWindow; past that they count as strangers until those failures
//     are older than that, so the guesses an account can take stay
//     bounded however many browsers once signed in to it;
//   - per known address: an address that signed in to the account within
//     KnownFor, with the same password (Client.Version), is not slowed by
//     the strangers' count either. Known addresses together have a budget
//     of their own of MaxPerAccount failures within SlowWindow, apart from
//     the browsers', since anyone else at such an address (a NAT, a hotel
//     network) could use it up: that must not make the user's own browser
//     a stranger.
//
// An address that stands for many people (Client.Shared: a proxy, load
// balancer or NAT) has neither of the first two buckets and is never known:
// its sign-ins are counted per account, so nobody behind it can lock the
// others out. It has a ceiling instead: past MaxPerShared failures within
// a minute, further attempts from it are paced to MaxPerShared a minute
// (one at a time, each a minute/MaxPerShared after the last failure), so it
// cannot be used to guess across accounts or keep the server checking
// passwords as fast as it can. Nothing is locked. The ceiling is checked
// before the password, so it does not hold back a known browser or anyone
// signing in to an account that was signed in to from that shared address
// before (with the same password): junk-name failures from one person
// behind a NAT then cannot keep everyone else behind it out (RT-01,
// AUTHRT-02). Such a pair is not known in any other way: its failures
// still count toward the account's strangers' slow-down.
//
// Failures in a row are counted per account too, from anyone, whatever
// the window: past MaxInARow failures since the account's last successful
// sign-in (NIST SP 800-63B 5.2.2, SH-06), strangers must wait MaxSlow
// after each failure, however long ago the others were, until someone
// signs in to the account or InARowFor passes without a failure. Known
// browsers and known addresses are not held to it, so a guesser cannot
// keep the real user out; the second step has a cap of its own, kept
// with the user (users.MaxCodeFailures).
//
// A successful sign-in clears only the failures of its own address (or
// browser) and account, so signing in to one account never helps guess
// another. Attempts still being checked count too, so parallel requests
// cannot all slip in before the first failure is recorded.
//
// The servers of a cluster count across servers: each divides Max,
// MaxPerAddress, MaxPerAccount and MaxInARow by the servers that take sign-ins
// (Divisor), tells the others when a lock trips (OnLock), and refuses
// what the others locked (External).
type Limiter struct {
	Max           int
	MaxPerAddress int
	MaxPerAccount int
	Window        time.Duration
	Lockout       time.Duration
	// SlowWindow is how long a failure from a stranger counts toward
	// slowing the account down, and MaxSlow the longest wait.
	SlowWindow time.Duration
	MaxSlow    time.Duration
	// KnownFor is how long an address stays known for an account after a
	// successful sign-in from it.
	KnownFor time.Duration
	// MaxPerShared is the most failures within a minute from a shared
	// address; 0 for no ceiling.
	MaxPerShared int
	// MaxInARow is the most failures in a row for an account, from
	// anyone, before strangers must wait MaxSlow after each; 0 for no
	// such limit. InARowFor is how long without a failure until the
	// count starts again.
	MaxInARow int
	InARowFor time.Duration
	Now       func() time.Time
	// Divisor, when set, returns how many servers take sign-ins: Max,
	// MaxPerAddress and MaxPerAccount are each divided by it (rounded up,
	// and at least 3 unless they are lower), so a guesser spreading tries
	// over every server gets about as many as one server allows. It is
	// called outside the limiter's lock.
	Divisor func() int
	// OnLock, when set, is called (outside the limiter's lock) when an
	// address, an address and account, or a known browser is locked
	// (scope "addr", "addracct" or "browser"), and when strangers' wait
	// for an account reaches MaxSlow (scope "slow"), with the bucket's
	// LockKey and when the lock or wait ends.
	OnLock func(scope, key string, until time.Time)

	mu      sync.Mutex
	buckets map[string]*bucket
	known   map[string]time.Time // address and account: last sign-in
	// inARow counts each account's failures in a row (MaxInARow).
	inARow map[string]*streak
	// external holds the locks other servers reported, by LockKey.
	external map[string]time.Time
	// lockSecret keys LockKey (SetLockSecret).
	lockSecret []byte
	// pruned is when buckets with nothing left in them were last let go.
	pruned time.Time
}

// Lock scopes (Limiter.OnLock).
const (
	ScopeAddress        = "addr"
	ScopeAddressAccount = "addracct"
	ScopeBrowser        = "browser"
	ScopeSlow           = "slow"
)

// LockKey is the key a bucket is known by outside the limiter: an HMAC
// under secret (a key the servers of a cluster share), so neither
// addresses nor account names can be read back from it, and the same on
// every server. Without a secret it is a plain digest, which never leaves
// the server.
func LockKey(secret []byte, bucket string) string {
	if len(secret) == 0 {
		sum := sha256.Sum256([]byte(bucket))
		return hex.EncodeToString(sum[:])
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(bucket))
	return hex.EncodeToString(m.Sum(nil))
}

// SetLockSecret sets the secret LockKey is keyed with.
func (l *Limiter) SetLockSecret(secret []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lockSecret = bytes.Clone(secret)
}

// longestLock is the longest a lock or wait the limiter itself makes
// lasts: a lock another server reports for longer is cut to it.
func (l *Limiter) longestLock() time.Duration { return max(l.Lockout, l.MaxSlow) }

// scopeOf returns the lock scope of a bucket key.
func scopeOf(key string) string {
	switch key[0] {
	case 'a':
		return ScopeAddress
	case 'p':
		return ScopeAddressAccount
	case 'b':
		return ScopeBrowser
	}
	return ScopeSlow
}

// External replaces the locks other servers reported, by LockKey, with
// when each ends: Begin refuses an attempt that would count in a locked
// bucket (ReasonLocked), or in an account's strangers' bucket while it
// is slowed (ReasonSlowed). A success here does not lift them; they end
// by time.
// A lock that would end later than this limiter's own longest lock
// from now is cut to it, so a forged one cannot lock anyone out for long.
func (l *Limiter) External(locks map[string]time.Time) {
	limit := l.Now().Add(l.longestLock())
	for k, until := range locks {
		if until.After(limit) {
			locks[k] = limit
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.external = locks
}

// limits are the limits of one attempt, after Divisor.
type limits struct {
	max, perAddress, perAccount, inARow int
}

func (l *Limiter) limits() limits {
	n := 1
	if l.Divisor != nil {
		n = l.Divisor()
	}
	return limits{max: share(l.Max, n), perAddress: share(l.MaxPerAddress, n), perAccount: share(l.MaxPerAccount, n),
		inARow: share(l.MaxInARow, n)}
}

// share is a server's part of a limit base shared by n servers: base/n
// rounded up, at least 3, never above base.
func share(base, n int) int {
	if n <= 1 || base <= 0 {
		return base
	}
	return min(base, max(3, (base+n-1)/n))
}

type bucket struct {
	failures    []time.Time
	pending     int
	lockedUntil time.Time
	window      time.Duration
}

// NewLimiter allows 10 failures per address and account and 30 per address
// within 15 minutes, then refuses for 15 minutes; and slows an account down
// for browsers and addresses that never signed in to it after 30 failures
// within an hour, up to a 15 minute wait, or after 100 failures in a row
// (until a sign-in, or a day without a failure), to a 15 minute wait. A
// shared address may fail 300 times a minute.
func NewLimiter() *Limiter {
	return &Limiter{Max: 10, MaxPerAddress: 30, MaxPerAccount: 30, Window: 15 * time.Minute, Lockout: 15 * time.Minute,
		SlowWindow: time.Hour, MaxSlow: 15 * time.Minute, KnownFor: 30 * 24 * time.Hour, MaxPerShared: 300,
		MaxInARow: 100, InARowFor: 24 * time.Hour,
		Now: time.Now, buckets: map[string]*bucket{}, known: map[string]time.Time{}}
}

// streak is an account's failures in a row, and when the last was.
type streak struct {
	n    int
	last time.Time
}

// maxStreaks is the most accounts whose failures in a row are kept.
const maxStreaks = 50000

// Client is who a sign-in attempt comes from.
type Client struct {
	// Address is what the client is counted under, such as its IPv4
	// address or its IPv6 /64 network.
	Address string
	// Shared is set when Address stands for many people (a proxy, load
	// balancer or NAT), so it is never locked or limited as one client.
	Shared bool
	// Browser names a browser that signed in to the account before, from
	// its known-browser cookie, or a signed-in session; "" for anyone
	// else.
	Browser string
	// Version stands for the account's current password. An address is
	// known for an account only while the password it signed in with is
	// the current one.
	Version string
}

// Busy is the wait Begin reports when the limit is only reached by attempts
// still being checked: the client should try again in a moment.
const Busy = 5 * time.Second

// slowStart is the first wait once an account is slowed down; each
// failure after it doubles the wait, up to MaxSlow.
const slowStart = time.Second

// Why an attempt was refused (Refusal.Reason).
const (
	// ReasonBusy: too many attempts are being checked at once.
	ReasonBusy = "busy"
	// ReasonLocked: too many failures from this address, or from this
	// address or browser for this account.
	ReasonLocked = "locked"
	// ReasonSlowed: too many failures for this account from browsers and
	// addresses that have not signed in to it before.
	ReasonSlowed = "slowed"
)

// Refusal is the error Begin returns when an attempt may not start yet.
type Refusal struct {
	Wait   time.Duration
	Reason string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("sign-in refused (%s) for %s", r.Reason, r.Wait.Round(time.Second))
}

// Failure is what one wrong password led to.
type Failure struct {
	// Locked is set when it locked the address, or the account for this
	// address or browser.
	Locked bool
	// AddressLocked is set when it locked the address for every account.
	AddressLocked bool
	// Slowed is how long strangers must now wait before trying this
	// account again; 0 when they need not.
	Slowed time.Duration
	// SlowStarted is set when this failure started the account's
	// slow-down for strangers (the first failure past MaxPerAccount, or
	// the one that reached MaxInARow), rather than adding to one already
	// on.
	SlowStarted bool
	// InARow is the account's failures in a row on this server since
	// its last successful sign-in (0 when MaxInARow is 0).
	InARow int
}

// Started reports whether this failure began a lock or slow-down, the
// moment worth recording however many failures are recorded already.
func (f Failure) Started() bool { return f.Locked || f.SlowStarted }

// LockedOut reports whether further tries are refused or slowed for a
// while.
func (f Failure) LockedOut() bool { return f.Locked || f.Slowed > 0 }

// Bucket kinds.
const (
	kindLock    = iota // locks for Lockout at its limit
	kindKnown          // known browsers' or known addresses' failures for an account
	kindSlow           // strangers' failures for an account
	kindCeiling        // a shared address's failures: waits, never locks
)

// sharedWindow is the window of MaxPerShared.
const sharedWindow = time.Minute

type slot struct {
	key    string
	kind   int
	limit  int
	window time.Duration
}

// Attempt is one sign-in being checked. End it with exactly one of Fail,
// Succeed or Done.
type Attempt struct {
	l       *Limiter
	slots   []slot
	own     string // the address-and-account or browser bucket
	address string // known after a success; "" for a shared address
	account string
	version string
	// shared is the shared address, known for the account after a
	// success only to pass its ceiling.
	shared string
	// inARow is MaxInARow for the attempt, after Divisor.
	inARow int
	done   bool
}

// AccountKey is what the limiter keeps of an account name: a digest of
// it, ignoring case and spacing, so a bucket costs the same whatever
// length of name a guesser sends.
func AccountKey(account string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(account))))
	return hex.EncodeToString(sum[:16])
}

// pruneEvery is how often Begin lets go of buckets with nothing left in
// them, however few there are.
const pruneEvery = time.Minute

// Begin starts an attempt to sign in to account from c, or returns a
// *Refusal saying how long until one is allowed. Account names ignore case
// and spacing.
func (l *Limiter) Begin(c Client, account string) (*Attempt, error) {
	account = AccountKey(account)
	lim := l.limits()
	now := l.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	if len(l.buckets) > 50000 || now.Sub(l.pruned) >= pruneEvery || now.Before(l.pruned) {
		l.pruneLocked(now)
		l.pruned = now
	}
	a := &Attempt{l: l, account: account, version: c.Version}
	known := !c.Shared && l.knownLocked(c.Address, account, c.Version, now)
	if c.Shared {
		a.shared = c.Address
	}
	// A known browser, or an account signed in to from this shared
	// address before, is not held to its ceiling.
	if c.Shared && c.Address != "" && l.MaxPerShared > 0 && c.Browser == "" &&
		!l.knownLocked(sharedKnown+c.Address, account, c.Version, now) {
		a.slots = append(a.slots, slot{"s\x00" + c.Address, kindCeiling, l.MaxPerShared, sharedWindow})
	}
	if !c.Shared {
		a.address = c.Address
		// Someone who signed in to this account from here before is not
		// held to the address's count: an unlisted NAT or proxy cannot
		// then be used to keep its regular users out.
		if c.Browser == "" && !known {
			a.slots = append(a.slots, slot{"a\x00" + c.Address, kindLock, lim.perAddress, l.Window})
		}
	}
	switch {
	case c.Browser != "":
		a.own = "b\x00" + c.Browser + "\x00" + account
	case !c.Shared:
		a.own = "p\x00" + c.Address + "\x00" + account
	}
	if a.own != "" {
		a.slots = append(a.slots, slot{a.own, kindLock, lim.max, l.Window})
	}
	// Known browsers and known addresses each have MaxPerAccount guesses
	// per SlowWindow; past that they count as strangers.
	budget := ""
	switch {
	case c.Browser != "":
		budget = "k\x00" + account
	case known:
		budget = "n\x00" + account
	}
	if b := l.buckets[budget]; budget != "" && b != nil && lim.perAccount > 0 && len(b.recent(now))+b.pending >= lim.perAccount {
		budget = ""
	}
	if budget != "" {
		a.slots = append(a.slots, slot{budget, kindKnown, lim.perAccount, l.SlowWindow})
	} else {
		a.slots = append(a.slots, slot{"u\x00" + account, kindSlow, lim.perAccount, l.SlowWindow})
	}
	a.inARow = lim.inARow

	var refused *Refusal
	refuse := func(wait time.Duration, reason string) {
		if refused == nil || wait > refused.Wait {
			refused = &Refusal{Wait: wait, Reason: reason}
		}
	}
	for _, s := range a.slots {
		if until, ok := l.external[LockKey(l.lockSecret, s.key)]; ok && until.After(now) && s.limit > 0 {
			switch s.kind {
			case kindLock:
				refuse(until.Sub(now), ReasonLocked)
			case kindSlow:
				refuse(until.Sub(now), ReasonSlowed)
			}
		}
		b, ok := l.buckets[s.key]
		if !ok || s.limit <= 0 {
			continue
		}
		n := len(b.recent(now))
		switch s.kind {
		case kindLock:
			if w := b.lockedUntil.Sub(now); w > 0 {
				refuse(w, ReasonLocked)
			} else if n+b.pending >= s.limit {
				refuse(Busy, ReasonBusy)
			}
		case kindSlow:
			if n+b.pending < s.limit {
				continue
			}
			if b.pending > 0 {
				// Once slowed, one try at a time.
				refuse(Busy, ReasonBusy)
			} else if w := b.failures[n-1].Add(l.slowWait(n, s.limit)).Sub(now); w > 0 {
				refuse(w, ReasonSlowed)
			}
		case kindCeiling:
			if n+b.pending < s.limit {
				continue
			}
			// Past the ceiling, attempts are paced rather than held off
			// for the rest of the minute: one at a time, each a
			// window/limit after the last failure.
			if n == 0 || b.pending > 0 {
				refuse(Busy, ReasonBusy)
			} else if w := b.failures[n-1].Add(s.window / time.Duration(s.limit)).Sub(now); w > 0 {
				refuse(max(w, time.Second), ReasonBusy)
			}
		}
	}
	// A stranger to an account with too many failures in a row waits
	// MaxSlow after each, one at a time.
	if st := l.streakLocked(account, now); budget == "" && st != nil && lim.inARow > 0 && st.n >= lim.inARow {
		if b := l.buckets["u\x00"+account]; b != nil && b.pending > 0 {
			refuse(Busy, ReasonBusy)
		} else if w := st.last.Add(l.MaxSlow).Sub(now); w > 0 {
			refuse(w, ReasonSlowed)
		}
	}
	if refused != nil {
		return nil, refused
	}
	for _, s := range a.slots {
		b, ok := l.buckets[s.key]
		if !ok {
			b = &bucket{window: s.window}
			l.buckets[s.key] = b
		}
		b.pending++
	}
	return a, nil
}

// slowWait is how long a stranger waits after the n-th failure counted for
// an account (n >= limit, MaxPerAccount for the attempt).
func (l *Limiter) slowWait(n, limit int) time.Duration {
	steps := min(max(n-limit, 0), 30)
	w := slowStart << steps
	if l.MaxSlow > 0 && w > l.MaxSlow {
		w = l.MaxSlow
	}
	return w
}

// knownLocked reports whether account was signed in to from address
// within KnownFor, with the password version stands for; the caller
// holds l.mu.
func (l *Limiter) knownLocked(address, account, version string, now time.Time) bool {
	t, ok := l.known[knownKey(address, account, version)]
	return ok && now.Sub(t) < l.KnownFor
}

// knownKey is the key of l.known for an address, account and password
// version.
func knownKey(address, account, version string) string {
	return address + "\x00" + account + "\x00" + version
}

// endLocked releases the attempt's place and reports whether it was
// still open; the caller holds l.mu.
func (a *Attempt) endLocked() bool {
	if a == nil || a.done {
		return false
	}
	a.done = true
	for _, s := range a.slots {
		if b, ok := a.l.buckets[s.key]; ok && b.pending > 0 {
			b.pending--
		}
	}
	return true
}

// Fail records a wrong password and says what it led to.
func (a *Attempt) Fail() Failure {
	var f Failure
	if a == nil {
		return f
	}
	l := a.l
	now := l.Now()
	type lock struct {
		scope, key string
		until      time.Time
	}
	var locks []lock
	l.mu.Lock()
	defer func() {
		l.mu.Unlock()
		if l.OnLock != nil {
			for _, k := range locks {
				l.OnLock(k.scope, k.key, k.until)
			}
		}
	}()
	if !a.endLocked() {
		return f
	}
	for _, s := range a.slots {
		b := l.buckets[s.key]
		if b == nil {
			b = &bucket{window: s.window}
			l.buckets[s.key] = b
		}
		b.failures = append(b.recent(now), now)
		if s.limit <= 0 {
			continue
		}
		switch n := len(b.failures); {
		case s.kind == kindLock && n >= s.limit:
			b.lockedUntil = now.Add(l.Lockout)
			b.failures = nil
			f.Locked = true
			f.AddressLocked = f.AddressLocked || strings.HasPrefix(s.key, "a\x00")
			locks = append(locks, lock{scopeOf(s.key), LockKey(l.lockSecret, s.key), b.lockedUntil})
		case s.kind == kindSlow && n >= s.limit:
			f.Slowed = l.slowWait(n, s.limit)
			f.SlowStarted = f.SlowStarted || n == s.limit
			if l.MaxSlow > 0 && f.Slowed >= l.MaxSlow {
				locks = append(locks, lock{ScopeSlow, LockKey(l.lockSecret, s.key), now.Add(f.Slowed)})
			}
		}
	}
	if a.inARow > 0 {
		st := l.streakLocked(a.account, now)
		if st == nil {
			l.keepStreaksLocked(a.inARow)
			st = &streak{}
			l.inARow[a.account] = st
		}
		st.n++
		st.last = now
		f.InARow = st.n
		if st.n >= a.inARow && l.MaxSlow > 0 {
			f.SlowStarted = f.SlowStarted || st.n == a.inARow
			if f.Slowed < l.MaxSlow {
				f.Slowed = l.MaxSlow
				// The other servers slow strangers down too.
				locks = append(locks, lock{ScopeSlow, LockKey(l.lockSecret, "u\x00"+a.account), now.Add(l.MaxSlow)})
			}
		}
	}
	return f
}

// streakLocked returns account's failures in a row, or nil when there
// are none, or none within InARowFor; the caller holds l.mu.
func (l *Limiter) streakLocked(account string, now time.Time) *streak {
	st := l.inARow[account]
	if st == nil {
		return nil
	}
	if l.InARowFor > 0 && now.Sub(st.last) >= l.InARowFor {
		delete(l.inARow, account)
		return nil
	}
	return st
}

// keepStreaksLocked makes room for one more account's failures in a
// row: when maxStreaks are kept, those below limit go first, since they
// slow no one down yet; the caller holds l.mu.
func (l *Limiter) keepStreaksLocked(limit int) {
	if l.inARow == nil {
		l.inARow = map[string]*streak{}
	}
	if len(l.inARow) < maxStreaks {
		return
	}
	now := l.Now()
	for k, st := range l.inARow {
		if st.n < limit || l.InARowFor > 0 && now.Sub(st.last) >= l.InARowFor {
			delete(l.inARow, k)
		}
	}
	for k := range l.inARow {
		if len(l.inARow) < maxStreaks*9/10 {
			break
		}
		delete(l.inARow, k)
	}
}

// Succeed ends an attempt with the right password. It clears the failures
// of this address (or browser) and account only, and from then on the
// address is known for the account while its password stays the same,
// unless the address is shared.
func (a *Attempt) Succeed() {
	if a == nil {
		return
	}
	l := a.l
	now := l.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !a.endLocked() {
		return
	}
	// Someone signed in: the account's failures in a row end.
	delete(l.inARow, a.account)
	if b, ok := l.buckets[a.own]; ok && a.own != "" {
		b.failures = nil
		if b.pending == 0 && b.lockedUntil.IsZero() {
			delete(l.buckets, a.own)
		}
	}
	address := a.address
	if address == "" {
		if a.shared == "" {
			return
		}
		// Known only to pass the shared address's ceiling.
		address = sharedKnown + a.shared
	}
	if l.known == nil {
		l.known = map[string]time.Time{}
	}
	if len(l.known) >= 50000 {
		for k, t := range l.known {
			if now.Sub(t) >= l.KnownFor {
				delete(l.known, k)
			}
		}
		// Still full: forget some, so the newest is always kept.
		for k := range l.known {
			if len(l.known) < 45000 {
				break
			}
			delete(l.known, k)
		}
	}
	l.known[knownKey(address, a.account, a.version)] = now
}

// sharedKnown prefixes a shared address in l.known, so it is never taken
// for the same address unshared.
const sharedKnown = "s\x00"

// Done ends an attempt that neither failed nor succeeded, such as one the
// directory could not answer.
func (a *Attempt) Done() {
	if a == nil {
		return
	}
	a.l.mu.Lock()
	defer a.l.mu.Unlock()
	a.endLocked()
}

// recent returns the failures still inside the bucket's window.
func (b *bucket) recent(now time.Time) []time.Time {
	keep := b.failures[:0]
	for _, t := range b.failures {
		if now.Sub(t) < b.window {
			keep = append(keep, t)
		}
	}
	b.failures = keep
	return keep
}

func (l *Limiter) pruneLocked(now time.Time) {
	for k, b := range l.buckets {
		if b.pending == 0 && len(b.recent(now)) == 0 && !now.Before(b.lockedUntil) {
			delete(l.buckets, k)
		}
	}
}
