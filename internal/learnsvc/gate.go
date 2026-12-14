// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net/mail"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// Limits of the gate (design section 4.3).
const (
	ChallengeBits      = 16 // proof of work: leading zero bits
	challengeTTL       = 5 * time.Minute
	verifyTTL          = 30 * time.Minute
	leaveTTL           = 30 * 24 * time.Hour
	perAddressHour     = 1 // of one kind (sign-up, final link, leave)
	perAddressDay      = 3
	unconfirmedSilence = 3 // unconfirmed mails before 7 days of silence
	perNetworkHour     = 30
	perDomainHour      = 30
	budgetNew          = 300
	budgetVerified     = 100
	// One network (a /24 or /56, and an IPv6 /48 as a whole), and one
	// mail domain other than the big providers from one network, may use
	// only a share of each class's mails a day, so no single source can
	// spend the budgets above and shut everyone else out (WEB-01). A
	// share fits a class or an office behind one address: each learner
	// needs one sign-up mail and one final link, counted apart. A mail
	// domain as a whole gets domainMailDay, so one network cannot close
	// it for everyone else.
	sourceMailDay = 60
	domainMailDay = 150
	// The last newReserve sign-up mails of a day go only to networks with
	// fewer than reserveFirst sign-up mails that day, so a few sources
	// cannot spend the whole budget. finalReserve of the verified budget
	// is kept for final links to addresses not yet mailed that day, at
	// most reserveFirst from one network.
	newReserve   = 100
	finalReserve = 30
	reserveFirst = 3
	// The proof of work grows by a bit for every powStep sign-up mails
	// past half the day's budget, and by powSourceBits more for a network
	// past a third of its share, up to powMaxExtra bits in all.
	powStep        = 30
	powSourceBits  = 2
	powMaxExtra    = 4
	PassLifetime   = 365 * 24 * time.Hour
	ConsentVersion = "2026-12-07"
)

// Gate is the learner side: challenge, enrol, verify and leave.
type Gate struct {
	Store *Store
	Keys  *Keys
	Now   func() time.Time
}

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Challenge returns a stateless, signed proof-of-work challenge.
func (g *Gate) Challenge() string {
	ch, _ := g.challenge(ChallengeBits)
	return ch
}

// ChallengeFor is the challenge for a request from network: harder as the
// day's sign-up mails and the network's share fill (WEB-01). It returns
// the challenge and the bits its solution needs.
func (g *Gate) ChallengeFor(ctx context.Context, network []byte) (string, int) {
	return g.challenge(ChallengeBits + g.extraBits(ctx, network))
}

func (g *Gate) challenge(bits int) (string, int) {
	exp := g.now().Add(challengeTTL).Unix()
	body := NewToken()[:22] + "." + strconv.FormatInt(exp, 10)
	if bits > ChallengeBits {
		body += "." + strconv.Itoa(bits)
	} else {
		bits = ChallengeBits
	}
	sig := base64.RawURLEncoding.EncodeToString(mac(g.Keys.Token[:], "challenge", body)[:16])
	return body + "." + sig, bits
}

func (g *Gate) extraBits(ctx context.Context, network []byte) int {
	n := g.now().Unix()
	var newToday, fromNet int
	err := g.Store.db.QueryRowContext(ctx, `SELECT count(*) FROM mail_log WHERE verified = 0 AND at > ?`, n-86400).Scan(&newToday)
	if err != nil {
		return 0
	}
	g.Store.db.QueryRowContext(ctx, `SELECT count(*) FROM limit_log WHERE kind = 'netmail-new' AND key = ? AND at > ?`,
		mac(g.Keys.Token[:], "net", string(network)), n-86400).Scan(&fromNet)
	extra := 0
	if over := newToday - budgetNew/2; over >= powStep {
		extra = over / powStep
	}
	if fromNet >= sourceMailDay/3 {
		extra += powSourceBits
	}
	return min(extra, powMaxExtra)
}

// errSilent marks an enrol that is refused without telling the caller,
// who always hears "check your inbox".
var errSilent = errors.New("learnsvc: refused silently")

// checkChallenge verifies the challenge and its solution and spends it.
func (g *Gate) checkChallenge(tx *sql.Tx, ch, solution string) error {
	parts := strings.Split(ch, ".")
	if len(parts) < 3 || len(parts) > 4 || len(ch) > 128 || len(solution) > 20 {
		return errSilent
	}
	body := strings.Join(parts[:len(parts)-1], ".")
	want := base64.RawURLEncoding.EncodeToString(mac(g.Keys.Token[:], "challenge", body)[:16])
	if !hmac.Equal([]byte(want), []byte(parts[len(parts)-1])) {
		return errSilent
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || g.now().Unix() > exp {
		return errSilent
	}
	bits := ChallengeBits
	if len(parts) == 4 {
		// Signed with the challenge, so it cannot be lowered.
		if b, err := strconv.Atoi(parts[2]); err == nil && b > bits {
			bits = b
		}
	}
	if leadingZeroBits(sha256.Sum256([]byte(ch+":"+solution))) < bits {
		return errSilent
	}
	res, err := tx.Exec(`INSERT OR IGNORE INTO spent(hash, expires) VALUES(?, ?)`, mac(g.Keys.Token[:], "spent", ch), exp)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errSilent
	}
	return nil
}

func leadingZeroBits(sum [32]byte) int {
	n := 0
	for i := 0; i < len(sum); i += 8 {
		w := binary.BigEndian.Uint64(sum[i : i+8])
		if w != 0 {
			return n + bits.LeadingZeros64(w)
		}
		n += 64
	}
	return n
}

// CleanAddress returns the bare address, or an error for anything that is
// not one plain addr-spec (design section 4.6). Unicode is normalised to
// NFC and the domain to its ASCII (IDNA) form, so one mailbox is one row
// whichever way it is typed (P-06).
func CleanAddress(s string) (string, error) {
	bad := errors.New("not an address")
	s = norm.NFC.String(strings.TrimSpace(s))
	if s == "" || len(s) > 254 {
		return "", bad
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) || strings.ContainsRune(`<>(),;"\[]`, r) {
			return "", bad
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", bad
	}
	at := strings.LastIndexByte(s, '@')
	if at < 1 || at > 64 || at == len(s)-1 {
		return "", bad
	}
	// Local parts are ASCII only: the mail is sent without SMTPUTF8, and
	// look-alike forms of one mailbox cannot become two rows (P-06).
	for i := 0; i < at; i++ {
		if s[i] >= 0x80 {
			return "", bad
		}
	}
	domain, err := idna.Lookup.ToASCII(s[at+1:])
	if err != nil {
		return "", bad
	}
	domain = strings.ToLower(domain)
	labels := strings.Split(domain, ".")
	if len(labels) < 2 || len(labels[len(labels)-1]) < 2 {
		return "", bad
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", bad
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", bad
			}
		}
	}
	// The address is kept and mailed as typed (domain in its ASCII form);
	// its lookup ignores case, so a learner who types it differently later
	// still finds their row to delete it.
	return s[:at] + "@" + domain, nil
}

// canonical is the form an address is limited by: the tag after '+'
// dropped and, for Gmail, the dots too, so victim+1@ and victim+2@ share
// one limit (G-18). It is used for limits only, never stored.
func canonical(addr string) (local, domain string) {
	at := strings.LastIndexByte(addr, '@')
	local, domain = strings.ToLower(addr[:at]), addr[at+1:]
	if i := strings.IndexByte(local, '+'); i > 0 {
		local = local[:i]
	}
	if domain == "gmail.com" || domain == "googlemail.com" {
		local, domain = strings.ReplaceAll(local, ".", ""), "gmail.com"
	}
	return local, domain
}

// ErrBusy is the honest answer to a network or service-wide limit, which
// says nothing about any address (G-12).
var ErrBusy = errors.New("too many sign-ups right now from your network or in all; please try again in an hour")

type limitCheck struct {
	kind  string
	key   []byte
	since int64
	max   int
}

func overLimit(tx *sql.Tx, c limitCheck) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM limit_log WHERE kind = ? AND key = ? AND at > ?`, c.kind, c.key, c.since).Scan(&n)
	return n >= c.max, err
}

func logLimit(tx *sql.Tx, n int64, kinds []string, keys ...[]byte) error {
	for i, k := range kinds {
		if _, err := tx.Exec(`INSERT INTO limit_log(kind, key, at) VALUES(?, ?, ?)`, k, keys[i], n); err != nil {
			return err
		}
	}
	return nil
}

// Enrol handles the start form. For anything about the address itself
// (unknown, known, limited, suppressed) it returns nil, so the reply never
// tells anyone whether an address is known. A malformed request, a paused
// service, or a network or service-wide limit is an error the page shows.
func (g *Gate) Enrol(ctx context.Context, rawAddr string, updates bool, ch, solution string, network []byte) error {
	return g.send(ctx, "verify", rawAddr, updates, ch, solution, network)
}

// RequestLeave mails fresh delete and never-mail links to an address that
// is stored, for a learner whose links have expired (G-07). It answers
// exactly as Enrol does.
func (g *Gate) RequestLeave(ctx context.Context, rawAddr, ch, solution string, network []byte) error {
	return g.send(ctx, "leave", rawAddr, false, ch, solution, network)
}

func (g *Gate) send(ctx context.Context, kind, rawAddr string, updates bool, ch, solution string, network []byte) error {
	if kind == "verify" {
		if paused, _ := g.Paused(ctx); paused {
			return ErrPaused
		}
	}
	// While the final is closed or sign-ups are paused, a final link still
	// goes to an address with an open attempt, so it can be finished, and
	// every address hears the same reply (FB-04).
	closed := false
	if kind == "final" {
		paused, _ := g.Paused(ctx)
		closed = paused || !switchOn(ctx, g.Store, finalSwitch)
	}
	addr, err := CleanAddress(rawAddr)
	if err != nil {
		return ErrBadAddress
	}
	now := g.now()
	lookup := g.Keys.LookupOf(addr)
	local, domain := canonical(addr)
	canonKey := mac(g.Keys.Lookup[:], "canonical", local+"@"+domain)
	src := source{
		network:   string(network),
		domain:    domain,
		big:       bigProvider[domain],
		domainKey: mac(g.Keys.Lookup[:], "domain", domain),
		domNetKey: mac(g.Keys.Lookup[:], "domain-net", domain+" "+string(network)),
		netKey:    mac(g.Keys.Token[:], "net", string(network)),
	}
	if w := widerNetwork(network); w != "" {
		src.wide = w
		src.wideKey = mac(g.Keys.Token[:], "net48", w)
	}
	// A silent refusal still commits: the challenge stays spent and the
	// network count stays counted, so one solved challenge cannot be
	// replayed against an address limit for free.
	silent, busy := false, false
	err = g.Store.Tx(ctx, func(tx *sql.Tx) error {
		err := g.sendTx(tx, kind, addr, updates, ch, solution, now, lookup, canonKey, src, closed)
		switch err {
		case errSilent:
			silent = true
			return nil
		case ErrBusy:
			// Committed as well: the challenge is spent and the network
			// counted, so a busy answer cannot be probed for free (P-01).
			busy = true
			return nil
		}
		return err
	})
	if closed && err == nil && !busy {
		return ErrFinalClosed
	}
	if silent {
		return nil
	}
	if busy && err == nil {
		return ErrBusy
	}
	return err
}

func (g *Gate) sendTx(tx *sql.Tx, kind, addr string, updates bool, ch, solution string, now time.Time, lookup, canonKey []byte, src source, closed bool) error {
	netKey, domainKey := src.netKey, src.domainKey
	n := now.Unix()
	{
		if err := g.checkChallenge(tx, ch, solution); err != nil {
			return err
		}
		// Every request past the challenge counts against its network,
		// answered or not.
		if over, err := overLimit(tx, limitCheck{"net", netKey, n - 3600, perNetworkHour}); err != nil {
			return err
		} else if err := logLimit(tx, n, []string{"net"}, netKey); err != nil {
			return err
		} else if over {
			return ErrBusy
		}
		var newToday, verifiedToday int
		if err := tx.QueryRow(`SELECT count(CASE WHEN verified = 0 THEN 1 END), count(CASE WHEN verified = 1 THEN 1 END) FROM mail_log WHERE at > ?`, n-86400).Scan(&newToday, &verifiedToday); err != nil {
			return err
		}
		// The mail domain says nothing about the address and gets an
		// honest answer (P-02). The day's budgets count mails, which
		// depend on the address, so they refuse silently below (R3-01).
		if !bigProvider[domainOf(addr)] {
			if over, err := overLimit(tx, limitCheck{"domain", domainKey, n - 3600, perDomainHour}); err != nil {
				return err
			} else if over {
				return ErrBusy
			}
		}
		// The domain counts the request, not the mail: a count that grew
		// only when a mail went out would tell a stored address from an
		// unknown one (R-04).
		if err := logLimit(tx, n, []string{"domain"}, domainKey); err != nil {
			return err
		}
		// From here on, every refusal is silent.
		var supp int
		if err := tx.QueryRow(`SELECT count(*) FROM suppressed WHERE lookup = ?`, lookup).Scan(&supp); err != nil {
			return err
		} else if supp > 0 {
			return errSilent
		}
		for _, c := range []limitCheck{
			// The hour counts each kind of mail by itself, so a sign-up
			// mail does not hold back the final link asked for right after
			// it; the day counts every mail to the address together.
			{"addr-" + kind, canonKey, n - 3600, perAddressHour},
			{"addr", canonKey, n - 86400, perAddressDay},
			{"unconf", canonKey, n - 7*86400, unconfirmedSilence},
		} {
			if over, err := overLimit(tx, c); err != nil {
				return err
			} else if over {
				return errSilent
			}
		}
		var id, verified int64
		err := tx.QueryRow(`SELECT id, verified_at FROM addresses WHERE lookup = ?`, lookup).Scan(&id, &verified)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// The class budgets are checked before anything is stored, so an
		// address is not kept when nothing is mailed (R-11).
		isVerified, reserve := 0, ""
		if err == nil && verified > 0 {
			isVerified = 1
			if verifiedToday >= budgetVerified {
				return errSilent
			}
			if verifiedToday >= budgetVerified-finalReserve {
				// The reserve: final links only, to an address not mailed
				// yet today.
				var mailed int
				if err := tx.QueryRow(`SELECT count(*) FROM mail_log WHERE address_id = ? AND verified = 1 AND at > ?`, id, n-86400).Scan(&mailed); err != nil {
					return err
				}
				if kind != "final" || mailed > 0 {
					return errSilent
				}
				reserve = "finalreserve"
			}
		} else if newToday >= budgetNew {
			return errSilent
		} else if newToday >= budgetNew-newReserve {
			reserve = "newreserve"
		}
		// In a reserve, only the first few mails of a network that day
		// (WEB-01). For sign-up mails that counts every sign-up mail of
		// the network, for final links only those from the reserve.
		if reserve != "" {
			checks := []limitCheck{{"finalreserve", src.netKey, n - 86400, reserveFirst}, {"finalreserve", src.wideKey, n - 86400, reserveFirst}}
			if reserve == "newreserve" {
				checks = []limitCheck{{"netmail-new", src.netKey, n - 86400, reserveFirst}, {"net48mail-new", src.wideKey, n - 86400, reserveFirst}}
			}
			for _, c := range checks {
				if c.key == nil {
					continue
				}
				if over, err := overLimit(tx, c); err != nil {
					return err
				} else if over {
					return errSilent
				}
			}
		}
		// A source's share of the day's mails of this class. Mails depend
		// on the address, so this refuses silently too (R3-01).
		shares := sourceShares(isVerified, src)
		for _, c := range shares {
			if over, err := overLimit(tx, limitCheck{c.kind, c.key, n - 86400, c.max}); err != nil {
				return err
			} else if over {
				return errSilent
			}
		}
		switch {
		case errors.Is(err, sql.ErrNoRows) && (kind == "leave" || kind == "final"):
			return errSilent
		case kind == "final" && verified == 0:
			// The final link goes only to a confirmed address (D2).
			return errSilent
		case kind == "final" && closed:
			// Closed: only to finish an attempt that is open.
			var open int
			if err := tx.QueryRow(`SELECT count(*) FROM attempts WHERE address_id = ? AND status IN ('issued', 'loaded') AND deadline >= ?`, id, n).Scan(&open); err != nil {
				return err
			}
			if open == 0 {
				return errSilent
			}
		case errors.Is(err, sql.ErrNoRows):
			enc, err := g.Keys.SealEmail(addr, lookup)
			if err != nil {
				return err
			}
			res, err := tx.Exec(`INSERT INTO addresses(lookup, enc, created_at, last_used) VALUES(?, ?, ?, ?)`, lookup, enc, n, n)
			if err != nil {
				return err
			}
			id, _ = res.LastInsertId()
		case verified == 0 && kind == "verify":
			// A new link restarts the day an unconfirmed row is kept for,
			// so the sweep cannot delete it under a fresh link (P-05).
			if _, err := tx.Exec(`UPDATE addresses SET created_at = ? WHERE id = ?`, n, id); err != nil {
				return err
			}
		}
		if err := logLimit(tx, n, []string{"addr", "addr-" + kind}, canonKey, canonKey); err != nil {
			return err
		}
		// Every mail counts as unanswered until one of its links is used,
		// for verified addresses too, so nobody is mailed for ever (P-07).
		if err := logLimit(tx, n, []string{"unconf"}, canonKey); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO mail_log(address_id, at, verified) VALUES(?, ?, ?)`, id, n, isVerified); err != nil {
			return err
		}
		for _, c := range shares {
			if err := logLimit(tx, n, []string{c.kind}, c.key); err != nil {
				return err
			}
			if err := shareAlert(tx, g.Keys, now, c, n); err != nil {
				return err
			}
		}
		if reserve == "finalreserve" {
			for _, k := range [][]byte{src.netKey, src.wideKey} {
				if k != nil {
					if err := logLimit(tx, n, []string{"finalreserve"}, k); err != nil {
						return err
					}
				}
			}
		}
		used, budget, class := newToday+1, budgetNew, "new"
		if isVerified == 1 {
			used, budget, class = verifiedToday+1, budgetVerified, "verified"
		}
		if err := budgetAlert(tx, g.Keys, now, class, used, budget); err != nil {
			return err
		}
		tok := ""
		if kind == "final" {
			tok = NewToken()
			if _, err := tx.Exec(`INSERT INTO tokens(hash, kind, address_id, expires) VALUES(?, 'final', ?, ?)`, g.Keys.TokenHash("final", tok), id, now.Add(finalLinkTTL).Unix()); err != nil {
				return err
			}
		}
		if kind == "verify" {
			tok = NewToken()
			tk := "verify"
			if updates {
				tk = "verify+updates"
			}
			if _, err := tx.Exec(`INSERT INTO tokens(hash, kind, address_id, expires) VALUES(?, ?, ?, ?)`, g.Keys.TokenHash("verify", tok), tk, id, now.Add(verifyTTL).Unix()); err != nil {
				return err
			}
		}
		return queueLearnerMail(tx, g.Keys, kind, id, tok, n)
	}
}

// source is where a mail request comes from, and the keys its limits
// are counted under.
type source struct {
	network, wide, domain string
	big                   bool
	netKey, wideKey       []byte
	domainKey, domNetKey  []byte
}

// share is one source's count of a class's mails a day.
type share struct {
	kind string
	key  []byte
	max  int
	what string // the source, as the owner's alert names it
}

// sourceShares lists the shares a mail of class verified (0 or 1) counts
// against: its network, its IPv6 /48 when it has one, and, unless it is a
// big provider, its mail domain from that network and as a whole.
func sourceShares(verified int, src source) []share {
	class := []string{"new", "verified"}[verified]
	out := []share{{"netmail-" + class, src.netKey, sourceMailDay, "network " + src.network}}
	if src.wideKey != nil {
		out = append(out, share{"net48mail-" + class, src.wideKey, sourceMailDay, "IPv6 network " + src.wide})
	}
	if !src.big {
		out = append(out,
			share{"domnetmail-" + class, src.domNetKey, sourceMailDay, "mail domain " + src.domain + " from network " + src.network},
			share{"dommail-" + class, src.domainKey, domainMailDay, "mail domain " + src.domain})
	}
	return out
}

// widerNetwork returns the IPv6 /48 a /56 network is in, "" for any other.
func widerNetwork(network []byte) string {
	p, err := netip.ParsePrefix(string(network))
	if err != nil || !p.Addr().Is6() || p.Bits() < 48 {
		return ""
	}
	w, err := p.Addr().Prefix(48)
	if err != nil {
		return ""
	}
	return w.String()
}

// shareAlert tells the owner, once a day for each source, that it used its
// share of a class's mails (WEB-01): learners from it are then turned away
// silently until the day's window moves on, so the owner is told which
// source it is, to tell a class from misuse.
func shareAlert(tx *sql.Tx, k *Keys, now time.Time, c share, n int64) error {
	if over, err := overLimit(tx, limitCheck{c.kind, c.key, n - 86400, c.max}); err != nil || !over {
		return err
	}
	if told, err := overLimit(tx, limitCheck{"sharealert-" + c.kind, c.key, n - 86400, 1}); err != nil || told {
		return err
	}
	if err := logLimit(tx, n, []string{"sharealert-" + c.kind}, c.key); err != nil {
		return err
	}
	// The source goes in the owner's mail only; the event log, kept
	// longer, names the kind of source and not who it is.
	if err := event(tx, now, "budget.share", "One source used its share of today's mails; learners from it are turned away until tomorrow."); err != nil {
		return err
	}
	text := fmt.Sprintf("Sign-up mail from %s used its share of today's mails (%d). Further learners from it are turned away silently until tomorrow. "+
		"If that is a class or an office rather than misuse, tell them to try again tomorrow.", c.what, c.max)
	return queueOwner(tx, k, now, "Signalith learn: a source used its share of today's mails", text+"\n\nTime: "+now.UTC().Format(time.RFC1123))
}

// bigProvider lists public mail providers that the per-domain cap would
// close for everyone; the per-address, per-network and daily limits still
// apply to them (P-02).
var bigProvider = map[string]bool{
	"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true,
	"msn.com": true, "yahoo.com": true, "icloud.com": true, "me.com": true, "proton.me": true,
	"protonmail.com": true, "aol.com": true, "gmx.com": true, "gmx.de": true, "web.de": true,
	"yandex.com": true, "mail.com": true, "zoho.com": true, "fastmail.com": true,
}

func domainOf(addr string) string { return addr[strings.LastIndexByte(addr, '@')+1:] }

// budgetAlert tells the owner once a day when a class of the daily mail
// budget reaches 80% and once when it is used up (P-03).
func budgetAlert(tx *sql.Tx, k *Keys, now time.Time, class string, used, budget int) error {
	day := now.UTC().Format("2006-01-02")
	for _, step := range []struct {
		pct        int
		text, more string
	}{{80, "reached 80% of", ""}, {100, "used up", " Until the day's window moves on, those learners are turned away silently: their page tells them to try again tomorrow if nothing comes."}} {
		if used*100 < budget*step.pct {
			continue
		}
		key := fmt.Sprintf("budget_alert_%s_%d", class, step.pct)
		var last string
		tx.QueryRow(`SELECT value FROM state WHERE key = ?`, key).Scan(&last)
		if last == day {
			continue
		}
		if err := setState(tx, key, []byte(day)); err != nil {
			return err
		}
		if err := alert(tx, k, now, "budget."+class, fmt.Sprintf("Sign-up mail to %s addresses %s today's budget (%d).%s", class, step.text, budget, step.more)); err != nil {
			return err
		}
	}
	return nil
}

// Errors the pages may show.
var (
	ErrBadAddress = errors.New("that does not look like an email address")
	ErrPaused     = errors.New("the course sign-up is paused for now; please try again later")
	ErrLink       = errors.New("this link has expired or was already used")
)

// PeekVerify returns the address a verification link is for, so the page
// can show it before the learner confirms (a link sent to someone else's
// address is then plain to see).
func (g *Gate) PeekVerify(ctx context.Context, tok string) (string, error) {
	var enc, lookup []byte
	err := g.Store.db.QueryRowContext(ctx, `SELECT a.enc, a.lookup FROM tokens t JOIN addresses a ON a.id = t.address_id
		WHERE t.hash = ? AND t.kind LIKE 'verify%' AND t.expires > ?`, g.Keys.TokenHash("verify", tok), g.now().Unix()).Scan(&enc, &lookup)
	if err != nil {
		return "", ErrLink
	}
	return g.Keys.OpenEmail(enc, lookup)
}

// Verify spends a verification link and returns a course pass.
func (g *Gate) Verify(ctx context.Context, tok string) (string, error) {
	n := g.now().Unix()
	h := g.Keys.TokenHash("verify", tok)
	err := g.Store.Tx(ctx, func(tx *sql.Tx) error {
		var kind string
		var id int64
		if err := tx.QueryRow(`SELECT kind, address_id FROM tokens WHERE hash = ? AND kind LIKE 'verify%' AND expires > ?`, h, n).Scan(&kind, &id); err != nil {
			return ErrLink
		}
		if _, err := tx.Exec(`DELETE FROM tokens WHERE hash = ?`, h); err != nil {
			return err
		}
		var enc, lookup []byte
		if err := tx.QueryRow(`SELECT enc, lookup FROM addresses WHERE id = ?`, id).Scan(&enc, &lookup); err != nil {
			return ErrLink
		}
		if addr, err := g.Keys.OpenEmail(enc, lookup); err == nil {
			l, d := canonical(addr)
			if _, err := tx.Exec(`DELETE FROM limit_log WHERE kind = 'unconf' AND key = ?`, mac(g.Keys.Lookup[:], "canonical", l+"@"+d)); err != nil {
				return err
			}
		}
		updates := 0
		if kind == "verify+updates" {
			updates = 1
		}
		_, err := tx.Exec(`UPDATE addresses SET verified_at = CASE WHEN verified_at = 0 THEN ? ELSE verified_at END,
			last_used = ?, updates = ?, consent_version = ?, consent_at = ? WHERE id = ?`,
			n, n, updates, ConsentVersion, n, id)
		return err
	})
	if err != nil {
		return "", err
	}
	return g.Pass(), nil
}

// Pass returns a new course pass: a compact JWS (EdDSA) over the time it
// was issued and expires, with no personal data (design section 4.4).
func (g *Gate) Pass() string {
	now := g.now()
	head, _ := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{"EdDSA", g.Keys.PassKeyID(), "signalith-course-pass"})
	body, _ := json.Marshal(struct {
		Iat int64 `json:"iat"`
		Exp int64 `json:"exp"`
	}{now.Unix(), now.Add(PassLifetime).Unix()})
	in := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(body)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(g.Keys.Pass, []byte(in)))
}

// Leave spends a "delete my data" or "never mail me again" link. Both
// delete the address; "never" also keeps its lookup value on the
// suppression list. The lookup goes on the deletion log either way, so a
// restore from an older backup deletes it again.
func (g *Gate) Leave(ctx context.Context, kind, tok string) error {
	if kind != "delete" && kind != "never" {
		return ErrLink
	}
	n := g.now().Unix()
	h := g.Keys.TokenHash(kind, tok)
	return g.Store.Tx(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRow(`SELECT address_id FROM tokens WHERE hash = ? AND kind = ? AND expires > ?`, h, kind, n).Scan(&id); err != nil {
			return ErrLink
		}
		var lookup []byte
		if err := tx.QueryRow(`SELECT lookup FROM addresses WHERE id = ?`, id).Scan(&lookup); err != nil {
			return ErrLink
		}
		return deleteAddress(tx, id, lookup, kind == "never", n)
	})
}

func deleteAddress(tx *sql.Tx, id int64, lookup []byte, suppress bool, n int64) error {
	if err := keepCooldown(tx, id, lookup, n); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM tokens WHERE address_id = ?`, `DELETE FROM mail_queue WHERE address_id = ?`, `DELETE FROM attempts WHERE address_id = ?`, `DELETE FROM mail_log WHERE address_id = ?`, `DELETE FROM addresses WHERE id = ?`} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO deletions(lookup, at) VALUES(?, ?)`, lookup, n); err != nil {
		return err
	}
	if suppress {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO suppressed(lookup) VALUES(?)`, lookup); err != nil {
			return err
		}
	}
	return nil
}

// Paused reports whether the owner, or the 21-day self-pause, has paused
// new enrolments.
func (g *Gate) Paused(ctx context.Context) (bool, error) {
	v, ok, err := g.Store.GetState(ctx, "paused")
	return ok && string(v) != "", err
}
