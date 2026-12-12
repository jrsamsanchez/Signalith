// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/learnfinal"
)

// The final and the badge (design sections 5 and 6; build spec D2 to D6).
// Both are off until the owner turns them on from the owner page.
const (
	finalSwitch     = "final_on"
	badgeSwitch     = "badge_on"
	finalLinkTTL    = 30 * time.Minute
	finalSessionTTL = 8 * time.Hour
	finalClock      = 4 * time.Hour  // from "I've loaded it"
	finalBackstop   = 24 * time.Hour // from issue, if never pressed
	finalDownloads  = 5
	finalAnswerMax  = 256 // bytes of one answer
	finalStartsHour = 5   // starts and restarts per network
	finalStartsDay  = 20
	finalStartsAll  = 1000 // starts a day, service-wide
	badgesPerNetDay = 10
	reissuesPerDay  = 5 // reissue asks per pass, wrong names included
)

// Errors the final page may show. Each is only ever said to someone who
// holds a session from a mailed link, so none tells a stranger anything
// about an address.
var (
	ErrFinalOff    = learnerError("The final exam is not open yet; please try again later.")
	ErrBadgeOff    = learnerError("Badges are not being issued right now; your pass is kept, so come back to this page later.")
	ErrSession     = learnerError("Your session for the final has ended: ask for a new link on this page.")
	ErrAttempt     = learnerError("This attempt is not open any more (it was submitted, restarted, opened in another tab, or ran out of time); reload the page.")
	ErrDownloads   = learnerError("This attempt's file was downloaded 5 times already.")
	ErrBadAnswers  = learnerError("Those answers could not be read.")
	ErrNotLoaded   = learnerError("Download the file before you say it is loaded.")
	ErrNoRestart   = learnerError("This attempt was restarted once already.")
	ErrBadgeDone   = learnerError("This pass has its badge already; it was mailed to you.")
	ErrBadgeName   = learnerError("That name does not match this pass's badge. Type it exactly as it is on the badge, with the same capitals, spaces and accents.")
	ErrNoReissue   = learnerError("This pass's badge cannot be mailed again from here. Write to the course owner at the address on the privacy page.")
	ErrReissueBusy = learnerError("This pass asked for its badge again too often today. Try again tomorrow.")

	// ErrFinalClosed is every address's reply to a link request while the
	// final is closed or paused: a link goes only to finish an open attempt.
	ErrFinalClosed = learnerError("The final exam is not open to new attempts right now. If you have an attempt in progress, a link to finish it is on its way to your inbox.")
)

// learnerError is a refusal whose text is safe and useful to show.
type learnerError string

func (e learnerError) Error() string { return string(e) }
func (learnerError) Showable()       {}

// gradePlan grades answers against a plan; tests stand in for it, so they
// do not depend on the generator's answers.
var gradePlan = func(p *learnfinal.Plan, answers map[string]string) int { return p.Grade(answers) }

// Final runs the final exam and the badge for learners.
type Final struct {
	Store *Store
	Keys  *Keys
	Gate  *Gate
	Badge *BadgeKey
	Now   func() time.Time
}

func (f *Final) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func switchOn(ctx context.Context, st *Store, key string) bool {
	v, ok, err := st.GetState(ctx, key)
	return err == nil && ok && string(v) == "1"
}

func switchOnTx(tx *sql.Tx, key string) bool {
	var v []byte
	err := tx.QueryRow(`SELECT value FROM state WHERE key = ?`, key).Scan(&v)
	return err == nil && string(v) == "1"
}

// Request mails a final link to a verified address. It answers exactly as
// Enrol does: "check your inbox" whatever the address is (D2).
func (f *Final) Request(ctx context.Context, rawAddr, ch, solution string, network []byte) error {
	return f.Gate.send(ctx, "final", rawAddr, false, ch, solution, network)
}

// OpenSession spends a final link and returns an attempt session token,
// tied to the address the link was mailed to.
//
// It works while the final is closed: a link is mailed then only to an
// address with an open attempt, so it can be finished (FB-04).
func (f *Final) OpenSession(ctx context.Context, tok string) (string, error) {
	if tok == "" || len(tok) > 64 {
		return "", ErrLink
	}
	now := f.now()
	n := now.Unix()
	h := f.Keys.TokenHash("final", tok)
	sess := NewToken()
	err := f.Store.Tx(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRow(`SELECT address_id FROM tokens WHERE hash = ? AND kind = 'final' AND expires > ?`, h, n).Scan(&id); err != nil {
			return ErrLink
		}
		if _, err := tx.Exec(`DELETE FROM tokens WHERE hash = ?`, h); err != nil {
			return err
		}
		var enc, lookup []byte
		if err := tx.QueryRow(`SELECT enc, lookup FROM addresses WHERE id = ? AND verified_at > 0`, id).Scan(&enc, &lookup); err != nil {
			return ErrLink
		}
		// The link was answered: the address no longer counts as unanswered.
		if addr, err := f.Keys.OpenEmail(enc, lookup); err == nil {
			l, d := canonical(addr)
			if _, err := tx.Exec(`DELETE FROM limit_log WHERE kind = 'unconf' AND key = ?`, mac(f.Keys.Lookup[:], "canonical", l+"@"+d)); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE addresses SET last_used = ? WHERE id = ?`, n, id); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO tokens(hash, kind, address_id, expires) VALUES(?, 'fsession', ?, ?)`, f.Keys.TokenHash("fsession", sess), id, now.Add(finalSessionTTL).Unix())
		return err
	})
	if err != nil {
		return "", err
	}
	return sess, nil
}

// session returns the address a live session belongs to.
func (f *Final) session(tx *sql.Tx, sess string, n int64) (int64, error) {
	if sess == "" || len(sess) > 64 {
		return 0, ErrSession
	}
	var id int64
	err := tx.QueryRow(`SELECT t.address_id FROM tokens t JOIN addresses a ON a.id = t.address_id
		WHERE t.hash = ? AND t.kind = 'fsession' AND t.expires > ? AND a.verified_at > 0`, f.Keys.TokenHash("fsession", sess), n).Scan(&id)
	if err != nil {
		return 0, ErrSession
	}
	return id, nil
}

type attemptRow struct {
	hash                   []byte
	ref                    []byte
	plan                   []byte
	issued, loaded, dead   int64
	downloads              int
	status                 string
	restartUsed, badgeDone int
	badgeRef               []byte // sealed badge id and issue time, for a reissue
}

// state is the attempt's status as of n: an open attempt past its
// deadline has expired, whether or not that was written down yet.
func (a *attemptRow) state(n int64) string {
	if (a.status == "issued" || a.status == "loaded") && n > a.dead {
		return "expired"
	}
	return a.status
}

func (a *attemptRow) open(n int64) bool { s := a.state(n); return s == "issued" || s == "loaded" }

const attemptCols = `id, ref, plan, issued_at, loaded_at, deadline, downloads, status, restart_used, badge_issued, badge_ref`

func scanAttempt(row interface{ Scan(...any) error }) (*attemptRow, error) {
	a := &attemptRow{}
	err := row.Scan(&a.hash, &a.ref, &a.plan, &a.issued, &a.loaded, &a.dead, &a.downloads, &a.status, &a.restartUsed, &a.badgeDone, &a.badgeRef)
	return a, err
}

// attempt finds an attempt by its id, only among the session's address's.
func (f *Final) attempt(tx *sql.Tx, addrID int64, id string) (*attemptRow, error) {
	if id == "" || len(id) > 64 {
		return nil, ErrAttempt
	}
	a, err := scanAttempt(tx.QueryRow(`SELECT `+attemptCols+` FROM attempts WHERE id = ? AND address_id = ?`, f.Keys.TokenHash("attempt", id), addrID))
	if err != nil {
		return nil, ErrAttempt
	}
	return a, nil
}

func newAttemptID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64(b)
}

// An attempt's scenario seed is never stored on its own (FB-03, FB-08).
// The row keeps a random ref, and the seed is an HMAC of it under the
// token key, so the database alone does not give the seed; the seed is
// kept only inside the sealed plan. Both the ref and the plan are wiped
// when the attempt ends, so a later copy of the database (or a backup,
// which holds the keys too) cannot rebuild a finished attempt's answers.
const attemptRefSize = 16

// newAttemptRef returns a random ref and the seed it gives, never 0.
func (f *Final) newAttemptRef() ([]byte, uint64) {
	for {
		ref := make([]byte, attemptRefSize)
		if _, err := rand.Read(ref); err != nil {
			panic(err)
		}
		if s := f.attemptSeed(ref); s != 0 {
			return ref, s
		}
	}
}

// attemptSeed is the scenario seed of an attempt's ref.
func (f *Final) attemptSeed(ref []byte) uint64 {
	return binary.BigEndian.Uint64(mac(f.Keys.Token[:], "final-seed", string(ref)))
}

func (f *Final) sealPlan(ref []byte, p *learnfinal.Plan) ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return f.Keys.SealSecret("plan:"+hex.EncodeToString(ref), b)
}

func (f *Final) openPlan(a *attemptRow) (*learnfinal.Plan, error) {
	if len(a.ref) != attemptRefSize {
		return nil, ErrAttempt
	}
	b, err := f.Keys.OpenSecret("plan:"+hex.EncodeToString(a.ref), a.plan)
	if err != nil {
		return nil, err
	}
	p := &learnfinal.Plan{}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, err
	}
	return p, nil
}

// fileName is the attempt's download name: fixed for the attempt (its id
// changes on every start, its ref does not), and telling nothing about
// its id, ref or seed.
func (f *Final) fileName(a *attemptRow) string {
	return "final-" + hex.EncodeToString(mac(f.Keys.Token[:], "file", string(a.ref))[:4]) + ".jsonl.gz"
}

// AttemptView is what the final page gets: never an answer, a seed or a
// score.
type AttemptView struct {
	Attempt          string `json:"attempt"`
	Status           string `json:"status"`
	Format           int    `json:"format"`
	Now              int64  `json:"now"`
	IssuedAt         int64  `json:"issued_at"`
	LoadedAt         int64  `json:"loaded_at"`
	Deadline         int64  `json:"deadline"`
	ClockHours       int    `json:"clock_hours"`
	DownloadsLeft    int    `json:"downloads_left"`
	RestartAvailable bool   `json:"restart_available"`
	BadgeOpen        bool   `json:"badge_open"`
	// BadgeIssued: this pass has its badge; the page offers to mail it
	// again (Reissue) when the pass keeps what a reissue needs.
	BadgeIssued bool           `json:"badge_issued,omitempty"`
	Reissue     bool           `json:"reissue,omitempty"`
	File        string         `json:"file,omitempty"`
	Briefing    *BriefingView  `json:"briefing,omitempty"`
	Questions   []QuestionView `json:"questions,omitempty"`
}

// BriefingView is the briefing as JSON.
type BriefingView struct {
	Assets []map[string]string `json:"assets"`
	Intel  []map[string]string `json:"intel"`
	Rules  []string            `json:"rules"`
}

// QuestionView is one question as JSON.
type QuestionView struct {
	ID      string   `json:"id"`
	Text    string   `json:"text"`
	Kind    string   `json:"kind"`
	Choices []string `json:"choices,omitempty"`
}

func (f *Final) view(tx *sql.Tx, id string, a *attemptRow, n int64) (*AttemptView, error) {
	v := &AttemptView{Attempt: id, Status: a.state(n), Format: learnfinal.Format, Now: n, IssuedAt: a.issued, LoadedAt: a.loaded,
		Deadline: a.dead, ClockHours: int(finalClock / time.Hour), DownloadsLeft: max(0, finalDownloads-a.downloads),
		RestartAvailable: a.restartUsed == 0 && a.open(n), BadgeOpen: switchOnTx(tx, badgeSwitch),
		BadgeIssued: a.status == "passed" && a.badgeDone == 1, Reissue: a.status == "passed" && a.badgeDone == 1 && len(a.badgeRef) > 0}
	if !a.open(n) {
		return v, nil
	}
	p, err := f.openPlan(a)
	if err != nil {
		return nil, err
	}
	v.File = f.fileName(a)
	b := p.Briefing()
	v.Briefing = &BriefingView{Assets: []map[string]string{}, Intel: []map[string]string{}, Rules: b.Rules}
	for _, x := range b.Assets {
		v.Briefing.Assets = append(v.Briefing.Assets, map[string]string{"name": x.Name, "kind": x.Kind, "owner": x.Owner, "priority": x.Priority})
	}
	for _, x := range b.Intel {
		v.Briefing.Intel = append(v.Briefing.Intel, map[string]string{"kind": x.Kind, "value": x.Value, "note": x.Note})
	}
	for _, q := range p.Questions() {
		v.Questions = append(v.Questions, QuestionView{ID: q.ID, Text: q.Text, Kind: q.Kind, Choices: q.Choices})
	}
	return v, nil
}

// rotate gives an attempt a new id, so the page that asks last holds the
// only working one; the old id stops working.
func (f *Final) rotate(tx *sql.Tx, a *attemptRow) (string, error) {
	id := newAttemptID()
	h := f.Keys.TokenHash("attempt", id)
	if _, err := tx.Exec(`UPDATE attempts SET id = ? WHERE id = ?`, h, a.hash); err != nil {
		return "", err
	}
	a.hash = h
	return id, nil
}

// cooldown is how long an address waits after its fails-th failed or
// expired attempt (design section 5.8).
func cooldown(fails int) time.Duration {
	switch {
	case fails <= 0:
		return 0
	case fails == 1:
		return 24 * time.Hour
	case fails == 2:
		return 72 * time.Hour
	}
	return 7 * 24 * time.Hour
}

// Start returns the address's open attempt (or its pass that waits for a
// badge) under a new id, or, past the cool-down, makes a new attempt.
// Closing the final or pausing sign-ups stops only new attempts: an open
// attempt can still be resumed and finished, so it does not run out into
// a fail and a cool-down while the owner has the final closed (FB-04).
func (f *Final) Start(ctx context.Context, sess string, network []byte) (*AttemptView, error) {
	var closedErr error
	if !switchOn(ctx, f.Store, finalSwitch) {
		closedErr = ErrFinalOff
	} else if paused, _ := f.Gate.Paused(ctx); paused {
		closedErr = ErrPaused
	}
	now := f.now()
	n := now.Unix()
	var out *AttemptView
	busy := false
	err := f.Store.Tx(ctx, func(tx *sql.Tx) error {
		addr, err := f.session(tx, sess, n)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE attempts SET status = 'expired', finished_at = deadline, plan = x'', ref = x'' WHERE address_id = ? AND status IN ('issued', 'loaded') AND deadline < ?`, addr, n); err != nil {
			return err
		}
		for _, q := range []string{
			`SELECT ` + attemptCols + ` FROM attempts WHERE address_id = ? AND status IN ('issued', 'loaded') ORDER BY issued_at DESC LIMIT 1`,
			`SELECT ` + attemptCols + ` FROM attempts WHERE address_id = ? AND status = 'passed' ORDER BY issued_at DESC LIMIT 1`,
		} {
			a, err := scanAttempt(tx.QueryRow(q, addr))
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			// A pass with its badge comes back too: its page offers to mail
			// the badge again.
			id, err := f.rotate(tx, a)
			if err != nil {
				return err
			}
			out, err = f.view(tx, id, a, n)
			return err
		}
		if closedErr != nil {
			return closedErr
		}
		wait, err := f.cooldownUntil(tx, addr)
		if err != nil {
			return err
		}
		if now.Before(wait) {
			return learnerError("You can start a new attempt after " + wait.UTC().Format("Monday 2 January 15:04 UTC") + ". Each attempt is a new scenario.")
		}
		if err := f.startLimits(tx, network, n); err != nil {
			if errors.Is(err, ErrBusy) {
				busy = true
				return nil
			}
			return err
		}
		id, a, err := f.newAttempt(tx, addr, 0, now)
		if err != nil {
			return err
		}
		if err := event(tx, now, "final.start", "An attempt of the final was started."); err != nil {
			return err
		}
		out, err = f.view(tx, id, a, n)
		return err
	})
	if busy && err == nil {
		return nil, ErrBusy
	}
	return out, err
}

// cooldownUntil is when the address may start a new attempt: after its
// failed and expired attempts' cool-down, and after any cool-down that
// outlived a "Delete my data" of the same address (FB-11).
func (f *Final) cooldownUntil(tx *sql.Tx, addr int64) (time.Time, error) {
	var fails int
	var last int64
	if err := tx.QueryRow(`SELECT count(*), coalesce(max(finished_at), 0) FROM attempts WHERE address_id = ? AND status IN ('failed', 'expired')`, addr).Scan(&fails, &last); err != nil {
		return time.Time{}, err
	}
	var kept, keptFails int64
	err := tx.QueryRow(`SELECT c.until, c.fails FROM cooldowns c JOIN addresses a ON a.lookup = c.lookup WHERE a.id = ?`, addr).Scan(&kept, &keptFails)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, err
	}
	var wait time.Time
	if fails > 0 {
		wait = time.Unix(last, 0).Add(cooldown(fails + int(keptFails)))
	}
	if k := time.Unix(kept, 0); kept > 0 && k.After(wait) {
		wait = k
	}
	return wait, nil
}

// keepCooldown is called as an address is deleted: a cool-down that is
// still running is kept under the address's lookup value, as the
// never-mail list is, holding only when it ends and how many fails led
// to it, so "Delete my data" cannot be used to skip it (FB-11). The row
// is swept when the cool-down ends.
//
// An attempt still open when its address is deleted is abandoned, and
// counts as a fail ending now, so deleting is not a free restart.
func keepCooldown(tx *sql.Tx, addr int64, lookup []byte, n int64) error {
	var fails int
	var last int64
	if err := tx.QueryRow(`SELECT count(*), coalesce(max(CASE WHEN status IN ('failed', 'expired') THEN finished_at WHEN deadline < ? THEN deadline ELSE ? END), 0)
		FROM attempts WHERE address_id = ? AND status IN ('failed', 'expired', 'issued', 'loaded')`, n, n, addr).Scan(&fails, &last); err != nil {
		return err
	}
	var kept, keptFails int64
	err := tx.QueryRow(`SELECT until, fails FROM cooldowns WHERE lookup = ?`, lookup).Scan(&kept, &keptFails)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	until := kept
	if fails > 0 {
		until = max(until, time.Unix(last, 0).Add(cooldown(fails+int(keptFails))).Unix())
	}
	if until <= n {
		return nil
	}
	_, err = tx.Exec(`INSERT INTO cooldowns(lookup, until, fails) VALUES(?, ?, ?) ON CONFLICT(lookup) DO UPDATE SET until = excluded.until, fails = excluded.fails`, lookup, until, int64(fails)+keptFails)
	return err
}

// startLimits counts a start against its network and the day; a busy
// answer still commits the count, so it cannot be probed for free.
func (f *Final) startLimits(tx *sql.Tx, network []byte, n int64) error {
	netKey := mac(f.Keys.Token[:], "net", string(network))
	over := false
	for _, c := range []limitCheck{
		{"fstart", netKey, n - 3600, finalStartsHour},
		{"fstart", netKey, n - 86400, finalStartsDay},
		{"fstart-all", []byte("all"), n - 86400, finalStartsAll},
	} {
		o, err := overLimit(tx, c)
		if err != nil {
			return err
		}
		over = over || o
	}
	if err := logLimit(tx, n, []string{"fstart"}, netKey); err != nil {
		return err
	}
	if over {
		return ErrBusy
	}
	return logLimit(tx, n, []string{"fstart-all"}, []byte("all"))
}

func (f *Final) newAttempt(tx *sql.Tx, addr int64, restartUsed int, now time.Time) (string, *attemptRow, error) {
	ref, seed := f.newAttemptRef()
	p, err := learnfinal.NewPlan(seed, now.UTC().Truncate(time.Minute))
	if err != nil {
		return "", nil, err
	}
	a := &attemptRow{ref: ref, issued: now.Unix(), dead: now.Add(finalBackstop).Unix(), status: "issued", restartUsed: restartUsed}
	if a.plan, err = f.sealPlan(a.ref, p); err != nil {
		return "", nil, err
	}
	id := newAttemptID()
	a.hash = f.Keys.TokenHash("attempt", id)
	_, err = tx.Exec(`INSERT INTO attempts(id, address_id, ref, plan, issued_at, deadline, status, restart_used) VALUES(?, ?, ?, ?, ?, ?, 'issued', ?)`,
		a.hash, addr, a.ref, a.plan, a.issued, a.dead, restartUsed)
	return id, a, err
}

// File counts a download and returns the attempt's events, gzipped.
func (f *Final) File(ctx context.Context, sess, id string) (string, []byte, error) {
	n := f.now().Unix()
	var a *attemptRow
	err := f.Store.Tx(ctx, func(tx *sql.Tx) error {
		addr, err := f.session(tx, sess, n)
		if err != nil {
			return err
		}
		if a, err = f.attempt(tx, addr, id); err != nil {
			return err
		}
		if !a.open(n) {
			return ErrAttempt
		}
		res, err := tx.Exec(`UPDATE attempts SET downloads = downloads + 1 WHERE id = ? AND downloads < ?`, a.hash, finalDownloads)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k != 1 {
			return ErrDownloads
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	p, err := f.openPlan(a)
	if err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Name = ""
	zw.ModTime = time.Time{}
	if _, err := zw.Write(p.Events()); err != nil {
		return "", nil, err
	}
	if err := zw.Close(); err != nil {
		return "", nil, err
	}
	return f.fileName(a), buf.Bytes(), nil
}

// Loaded starts the attempt's clock: four hours from now.
func (f *Final) Loaded(ctx context.Context, sess, id string) (*AttemptView, error) {
	now := f.now()
	n := now.Unix()
	var out *AttemptView
	err := f.Store.Tx(ctx, func(tx *sql.Tx) error {
		addr, err := f.session(tx, sess, n)
		if err != nil {
			return err
		}
		a, err := f.attempt(tx, addr, id)
		if err != nil {
			return err
		}
		if !a.open(n) {
			return ErrAttempt
		}
		if a.state(n) == "issued" {
			if a.downloads == 0 {
				return ErrNotLoaded
			}
			a.loaded, a.dead, a.status = n, now.Add(finalClock).Unix(), "loaded"
			if _, err := tx.Exec(`UPDATE attempts SET loaded_at = ?, deadline = ?, status = 'loaded' WHERE id = ? AND status = 'issued'`, a.loaded, a.dead, a.hash); err != nil {
				return err
			}
		}
		out, err = f.view(tx, id, a, n)
		return err
	})
	return out, err
}

// Restart replaces an open attempt with a new scenario, once per chain.
func (f *Final) Restart(ctx context.Context, sess, id string, network []byte) (*AttemptView, error) {
	if !switchOn(ctx, f.Store, finalSwitch) {
		return nil, ErrFinalOff
	}
	if paused, _ := f.Gate.Paused(ctx); paused {
		return nil, ErrPaused
	}
	now := f.now()
	n := now.Unix()
	var out *AttemptView
	busy := false
	err := f.Store.Tx(ctx, func(tx *sql.Tx) error {
		addr, err := f.session(tx, sess, n)
		if err != nil {
			return err
		}
		a, err := f.attempt(tx, addr, id)
		if err != nil {
			return err
		}
		if !a.open(n) {
			return ErrAttempt
		}
		if a.restartUsed != 0 {
			return ErrNoRestart
		}
		if err := f.startLimits(tx, network, n); err != nil {
			if errors.Is(err, ErrBusy) {
				busy = true
				return nil
			}
			return err
		}
		res, err := tx.Exec(`UPDATE attempts SET status = 'restarted', finished_at = ?, plan = x'', ref = x'' WHERE id = ? AND status IN ('issued', 'loaded') AND restart_used = 0`, n, a.hash)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k != 1 {
			return ErrAttempt
		}
		nid, na, err := f.newAttempt(tx, addr, 1, now)
		if err != nil {
			return err
		}
		if err := event(tx, now, "final.restart", "An attempt of the final was restarted with a new scenario."); err != nil {
			return err
		}
		out, err = f.view(tx, nid, na, n)
		return err
	})
	if busy && err == nil {
		return nil, ErrBusy
	}
	return out, err
}

// cleanAnswers checks the submitted answers' shape: at most one string
// per question, each short.
func cleanAnswers(v any) (map[string]string, error) {
	in, ok := v.(map[string]any)
	if !ok || len(in) > learnfinal.NumQuestions {
		return nil, ErrBadAnswers
	}
	out := make(map[string]string, len(in))
	for k, x := range in {
		s, ok := x.(string)
		if !ok || len(k) > 32 || len(s) > finalAnswerMax {
			return nil, ErrBadAnswers
		}
		out[k] = s
	}
	return out, nil
}

// Submit grades an attempt once and answers only "pass", "fail" or, after
// the deadline, "expired": never a score (design section 5.7).
func (f *Final) Submit(ctx context.Context, sess, id string, answers map[string]string) (string, error) {
	now := f.now()
	n := now.Unix()
	result := ""
	err := f.Store.Tx(ctx, func(tx *sql.Tx) error {
		addr, err := f.session(tx, sess, n)
		if err != nil {
			return err
		}
		a, err := f.attempt(tx, addr, id)
		if err != nil {
			return err
		}
		switch a.state(n) {
		case "expired":
			if a.status == "expired" {
				return ErrAttempt
			}
			result = "expired"
			_, err := tx.Exec(`UPDATE attempts SET status = 'expired', finished_at = deadline, plan = x'', ref = x'' WHERE id = ? AND status IN ('issued', 'loaded')`, a.hash)
			return err
		case "issued", "loaded":
		default:
			return ErrAttempt
		}
		p, err := f.openPlan(a)
		if err != nil {
			return err
		}
		// Only answers to this attempt's questions are graded.
		asked := map[string]string{}
		for _, q := range p.Questions() {
			if v, ok := answers[q.ID]; ok {
				asked[q.ID] = v
			}
		}
		status, kind := "failed", "final.fail"
		if gradePlan(p, asked) >= learnfinal.PassMark {
			status, kind = "passed", "final.pass"
		}
		res, err := tx.Exec(`UPDATE attempts SET status = ?, finished_at = ?, plan = x'', ref = x'' WHERE id = ? AND status IN ('issued', 'loaded')`, status, n, a.hash)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k != 1 {
			return ErrAttempt
		}
		if status == "passed" {
			// Kept apart from the attempts, which go when an address is
			// deleted: the digest compares badges with passes ever.
			if err := addState(tx, "final_passed_total", 1); err != nil {
				return err
			}
			result = "pass"
		} else {
			result = "fail"
		}
		return event(tx, now, kind, "An attempt of the final was submitted.")
	})
	return result, err
}

func addState(tx *sql.Tx, key string, d int64) error {
	var v []byte
	tx.QueryRow(`SELECT value FROM state WHERE key = ?`, key).Scan(&v)
	cur, _ := strconv.ParseInt(string(v), 10, 64)
	return setState(tx, key, []byte(strconv.FormatInt(cur+d, 10)))
}

// The issued list is complete when this database holds every badge any
// key of the course ever signed; only then may /v1/lists/check say
// "unknown" (not issued by us) for a hash it does not hold. Otherwise it
// says "unavailable", and the badge page says it could not check (FB-07).
//
// The rule, kept in the state key badge_list:
//   - It is set once, when the first badge key is announced on this
//     database: to "complete" if the database has never had a badge key
//     or a badge, was never restored, and the owner did not say, when
//     turning badges on, that an earlier server issued badges (a server
//     rebuilt without a restore); to "incomplete" otherwise.
//   - A restore sets it to "incomplete" for good (AfterRestore): badges
//     issued after the backup was made are not in it.
//   - A new key on the same database (the key file was deleted to
//     rotate it) does not change it: the list is still this database's.
//
// A server rebuilt without a restore cannot tell itself from a first
// server, which is why the owner page asks before badges are first
// turned on.
const (
	badgeListKey        = "badge_list"
	badgeListComplete   = "complete"
	badgeListIncomplete = "incomplete"
)

// EnsureBadgeKey makes the badge key if there is none, and mails the owner
// its kid and fingerprint the first time this server uses it. earlier is
// the owner's word, as badges are turned on, that an earlier server
// issued badges this database does not hold.
func (f *Final) EnsureBadgeKey(ctx context.Context, earlier bool) (BadgeKeyInfo, error) {
	now := f.now()
	info, _, err := f.Badge.Ensure(now)
	if err != nil {
		return info, err
	}
	return info, f.Store.Tx(ctx, func(tx *sql.Tx) error {
		var told, list []byte
		tx.QueryRow(`SELECT value FROM state WHERE key = 'badge_key_announced'`).Scan(&told)
		tx.QueryRow(`SELECT value FROM state WHERE key = ?`, badgeListKey).Scan(&list)
		if len(list) == 0 {
			var badges int
			if err := tx.QueryRow(`SELECT count(*) FROM badges`).Scan(&badges); err != nil {
				return err
			}
			v := badgeListIncomplete
			if len(told) == 0 && badges == 0 && !earlier {
				v = badgeListComplete
			}
			if err := setState(tx, badgeListKey, []byte(v)); err != nil {
				return err
			}
		} else if earlier && string(list) == badgeListComplete {
			// The owner says so: a list believed complete is not.
			if err := setState(tx, badgeListKey, []byte(badgeListIncomplete)); err != nil {
				return err
			}
		}
		if string(told) == info.Kid {
			return nil
		}
		if err := setState(tx, "badge_key_announced", []byte(info.Kid)); err != nil {
			return err
		}
		return alert(tx, f.Keys, now, "badge.key", fmt.Sprintf("A badge signing key is in use on the server: kid %s, SHA-256 fingerprint %s, public key (x) %s, not before %d. "+
			"Check that these match GET /v1/badge-key before you add the key to tools/learn/badge-keys.json. The key is never in a backup: if the server is lost, a new one is made.",
			info.Kid, info.Fingerprint, info.X, info.NotBefore))
	})
}

// IssueBadge signs a badge for a passed attempt, once, and mails it to the
// attempt's address. The name is checked, signed and mailed, and never
// stored; only the payload's hash is kept (design section 6, D3).
func (f *Final) IssueBadge(ctx context.Context, sess, id, rawName string, network []byte) error {
	if !switchOn(ctx, f.Store, badgeSwitch) {
		return ErrBadgeOff
	}
	if paused, _ := f.Gate.Paused(ctx); paused {
		return ErrPaused
	}
	name, err := CleanBadgeName(rawName)
	if err != nil {
		return err
	}
	if _, err := f.EnsureBadgeKey(ctx, false); err != nil {
		return err
	}
	now := f.now()
	n := now.Unix()
	netKey := mac(f.Keys.Token[:], "net", string(network))
	busy := false
	err = f.Store.Tx(ctx, func(tx *sql.Tx) error {
		addr, err := f.session(tx, sess, n)
		if err != nil {
			return err
		}
		a, err := f.attempt(tx, addr, id)
		if err != nil {
			return err
		}
		if a.status != "passed" {
			return ErrAttempt
		}
		if a.badgeDone != 0 {
			return ErrBadgeDone
		}
		if over, err := overLimit(tx, limitCheck{"badge", netKey, n - 86400, badgesPerNetDay}); err != nil {
			return err
		} else if over {
			busy = true
			return nil
		}
		if err := logLimit(tx, n, []string{"badge"}, netKey); err != nil {
			return err
		}
		// Signed only now, for a session's own unbadged pass.
		payload, badgeID, err := makeBadgePayload(name, now)
		if err != nil {
			return err
		}
		ref, err := sealBadgeRef(f.Keys, badgeID, n)
		if err != nil {
			return err
		}
		jws, err := f.Badge.sign(payload)
		if err != nil {
			return err
		}
		sum := BadgeHash(payload)
		hash, _ := hex.DecodeString(sum)
		// Only the issued list holds the hash; the attempt (which is tied
		// to the address) only notes that its badge was issued (FB-12).
		res, err := tx.Exec(`UPDATE attempts SET badge_issued = 1, badge_ref = ? WHERE id = ? AND status = 'passed' AND badge_issued = 0`, ref, a.hash)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k != 1 {
			return ErrBadgeDone
		}
		if _, err := tx.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, hash, n); err != nil {
			return err
		}
		if err := event(tx, now, "badge.issued", "A badge was issued: "+sum); err != nil {
			return err
		}
		if err := excessAlert(tx, f.Keys, now); err != nil {
			return err
		}
		return queueLearnerPayload(tx, f.Keys, "badge", addr, mailPayload{Badge: jws}, n)
	})
	if busy && err == nil {
		return ErrBusy
	}
	return err
}

// sealBadgeRef seals what a reissue needs, the badge id and its issue
// time, under the data key. It is kept on the attempt, so it goes when the
// address does. With the name it rebuilds the badge; without the name it
// says nothing (the name is not stored).
func sealBadgeRef(k *Keys, id []byte, iat int64) ([]byte, error) {
	b := make([]byte, 0, badgeIDSize+8)
	b = append(b, id...)
	b = binary.BigEndian.AppendUint64(b, uint64(iat))
	return k.SealSecret("badge-ref", b)
}

func openBadgeRef(k *Keys, sealed []byte) ([]byte, int64, error) {
	b, err := k.OpenSecret("badge-ref", sealed)
	if err != nil {
		return nil, 0, err
	}
	if len(b) != badgeIDSize+8 {
		return nil, 0, errors.New("learnsvc: a badge reference of the wrong size")
	}
	return b[:badgeIDSize], int64(binary.BigEndian.Uint64(b[badgeIDSize:])), nil
}

// ReissueBadge mails a pass's badge again, for a learner who lost the
// mail. The badge is rebuilt from the kept badge id and issue time and the
// name typed now, and sent only if it hashes to a badge on the issued list
// that is not revoked: the same name gets the same badge back, and no
// other name gets one (design section 6). Nothing is added to the lists.
// Wrong names count toward a small daily limit per pass.
func (f *Final) ReissueBadge(ctx context.Context, sess, id, rawName string, network []byte) error {
	if !switchOn(ctx, f.Store, badgeSwitch) {
		return ErrBadgeOff
	}
	if paused, _ := f.Gate.Paused(ctx); paused {
		return ErrPaused
	}
	name, err := cleanBadgeName(rawName, false)
	if err != nil {
		return err
	}
	info, err := f.Badge.Info()
	if errors.Is(err, errNoBadgeKey) {
		return ErrNoReissue
	}
	if err != nil {
		return err
	}
	now := f.now()
	n := now.Unix()
	netKey := mac(f.Keys.Token[:], "net", string(network))
	var refusal error
	err = f.Store.Tx(ctx, func(tx *sql.Tx) error {
		addr, err := f.session(tx, sess, n)
		if err != nil {
			return err
		}
		a, err := f.attempt(tx, addr, id)
		if err != nil {
			return err
		}
		if a.status != "passed" || a.badgeDone != 1 {
			return ErrAttempt
		}
		if len(a.badgeRef) == 0 {
			return ErrNoReissue
		}
		// The pass's own key for the limit: its sealed reference is unique
		// to it (a fresh nonce) and does not change.
		passKey := mac(f.Keys.Token[:], "reissue", string(a.badgeRef))
		for _, c := range []struct {
			check limitCheck
			err   error
		}{
			{limitCheck{"badge", netKey, n - 86400, badgesPerNetDay}, ErrBusy},
			{limitCheck{"reissue", passKey, n - 86400, reissuesPerDay}, ErrReissueBusy},
		} {
			if over, err := overLimit(tx, c.check); err != nil {
				return err
			} else if over {
				refusal = c.err
				return nil
			}
		}
		// Logged before the name is checked, and kept when it is wrong.
		if err := logLimit(tx, n, []string{"badge", "reissue"}, netKey, passKey); err != nil {
			return err
		}
		badgeID, iat, err := openBadgeRef(f.Keys, a.badgeRef)
		if err != nil {
			return err
		}
		payload, err := buildBadgePayload(badgeID, name, iat)
		if err != nil {
			return err
		}
		sum := BadgeHash(payload)
		hash, _ := hex.DecodeString(sum)
		var revoked int64
		switch err := tx.QueryRow(`SELECT revoked_at FROM badges WHERE hash = ?`, hash).Scan(&revoked); {
		case errors.Is(err, sql.ErrNoRows):
			refusal = ErrBadgeName
			return nil
		case err != nil:
			return err
		case revoked > 0:
			refusal = ErrNoReissue
			return nil
		}
		// The verify page takes a badge only inside its key's window: a
		// badge from before this key cannot be signed again with it.
		if iat < info.NotBefore {
			refusal = ErrNoReissue
			return nil
		}
		jws, err := f.Badge.sign(payload)
		if err != nil {
			return err
		}
		if err := event(tx, now, "badge.reissued", "A badge was mailed again: "+sum); err != nil {
			return err
		}
		return queueLearnerPayload(tx, f.Keys, "badge-again", addr, mailPayload{Badge: jws}, n)
	})
	if err == nil {
		err = refusal
	}
	return err
}

// badgeTotals are the badges and passes ever.
func badgeTotals(q interface {
	QueryRow(string, ...any) *sql.Row
}) (issued, revoked, passed int64) {
	var v []byte
	q.QueryRow(`SELECT count(*), count(CASE WHEN revoked_at > 0 THEN 1 END) FROM badges`).Scan(&issued, &revoked)
	q.QueryRow(`SELECT value FROM state WHERE key = 'final_passed_total'`).Scan(&v)
	passed, _ = strconv.ParseInt(string(v), 10, 64)
	return
}

// excessAlert mails the owner when more badges stand (issued and not
// revoked) than attempts ever passed, which only a forger with the
// database could cause. Revoked badges do not count: a dropped badge mail
// revokes its badge and lets the pass ask again.
func excessAlert(tx *sql.Tx, k *Keys, now time.Time) error {
	issued, revoked, passed := badgeTotals(tx)
	if issued-revoked <= passed {
		return nil
	}
	return alert(tx, k, now, "badge.excess", fmt.Sprintf("More badges were issued (%d) than attempts passed (%d). Pause the service and follow the compromise runbook.", issued-revoked, passed))
}

// CheckBadge answers the verify page: issued, revoked, unknown (not
// issued by us), or unavailable when the hash is not on a list that is
// not known to be complete (FB-07, see badgeListKey).
func (f *Final) CheckBadge(ctx context.Context, h string) (string, error) {
	if !validHashHex(h) {
		return "", learnerError("h must be 64 lowercase hex characters")
	}
	b, _ := hex.DecodeString(h)
	var revoked int64
	err := f.Store.db.QueryRowContext(ctx, `SELECT revoked_at FROM badges WHERE hash = ?`, b).Scan(&revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if v, ok, err := f.Store.GetState(ctx, badgeListKey); err != nil {
			return "", err
		} else if !ok || string(v) != badgeListComplete {
			return "unavailable", nil
		}
		return "unknown", nil
	case err != nil:
		return "", err
	case revoked > 0:
		return "revoked", nil
	}
	return "issued", nil
}

// listsMax caps the badges /v1/lists answers with, and so its size (about
// 67 bytes a hash). learn-lists.py and the badge page cap the files they
// read to match; past it the lists need a new format, not a bigger answer.
const listsMax = 50000

var errListsTooLong = errors.New("learnsvc: more badges than the lists may hold")

// BadgeLists are the issued and revoked lists, for the site's workflow to
// publish as /learn/issued.json and /learn/revoked.json (D5). Issued holds
// every badge, revoked ones too; Complete is the badge_list rule above.
type BadgeLists struct {
	Issued   []string `json:"issued"`
	Revoked  []string `json:"revoked"`
	Complete bool     `json:"complete"`
}

// Lists reads both lists: sorted, unique, lowercase hex.
func (f *Final) Lists(ctx context.Context) (*BadgeLists, error) {
	out := &BadgeLists{Issued: []string{}, Revoked: []string{}}
	if v, ok, err := f.Store.GetState(ctx, badgeListKey); err != nil {
		return nil, err
	} else if ok && string(v) == badgeListComplete {
		out.Complete = true
	}
	rows, err := f.Store.db.QueryContext(ctx, `SELECT hash, revoked_at FROM badges ORDER BY hash LIMIT ?`, listsMax+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		var revoked int64
		if err := rows.Scan(&b, &revoked); err != nil {
			return nil, err
		}
		if len(b) != sha256.Size {
			return nil, fmt.Errorf("learnsvc: a badge hash of %d bytes", len(b))
		}
		h := hex.EncodeToString(b)
		out.Issued = append(out.Issued, h)
		if revoked > 0 {
			out.Revoked = append(out.Revoked, h)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out.Issued) > listsMax {
		return nil, errListsTooLong
	}
	// SQLite orders blobs bytewise, which is hex order; sorted anyway, so
	// the answer never depends on that.
	sort.Strings(out.Issued)
	sort.Strings(out.Revoked)
	return out, nil
}

// Revoke moves an issued badge to the revoked list.
func (f *Final) Revoke(ctx context.Context, h string) error {
	if !validHashHex(h) {
		return ownerError("give the badge's hash: 64 lowercase hex characters")
	}
	b, _ := hex.DecodeString(h)
	now := f.now()
	return f.Store.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE badges SET revoked_at = ? WHERE hash = ? AND revoked_at = 0`, now.Unix(), b)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k != 1 {
			return ownerError("no issued badge has that hash, or it is revoked already")
		}
		return alert(tx, f.Keys, now, "badge.revoked", "The badge "+h+" was revoked from the owner page.")
	})
}

// SetSwitch turns the final or the badge on or off from the owner page.
// earlier is the owner's word, as badges are turned on, that an earlier
// server issued badges (see badgeListKey).
func (f *Final) SetSwitch(ctx context.Context, which string, on, earlier bool) error {
	key, what := finalSwitch, "The final exam"
	if which == "badge" {
		key, what = badgeSwitch, "Badge issuing"
	}
	if on && which == "badge" {
		if _, err := f.EnsureBadgeKey(ctx, earlier); err != nil {
			return err
		}
	}
	now := f.now()
	return f.Store.Tx(ctx, func(tx *sql.Tx) error {
		state, kind := "off", which+".off"
		if on {
			state, kind = "on", which+".on"
			if err := setState(tx, key, []byte("1")); err != nil {
				return err
			}
		} else if _, err := tx.Exec(`DELETE FROM state WHERE key = ?`, key); err != nil {
			return err
		}
		return alert(tx, f.Keys, now, kind, what+" was turned "+state+" from the owner page.")
	})
}

// FinalCounts are the final's numbers for the owner page and the digest.
type FinalCounts struct {
	FinalOn       bool  `json:"final_on"`
	BadgeOn       bool  `json:"badge_on"`
	Started       int   `json:"started"`
	Passed        int   `json:"passed"`
	Failed        int   `json:"failed"`
	Expired       int   `json:"expired"`
	Badges        int   `json:"badges"`
	PassedTotal   int64 `json:"passed_total"`
	BadgesTotal   int64 `json:"badges_total"`
	RevokedTotal  int64 `json:"revoked_total"`
	OpenAttempts  int   `json:"open_attempts"`
	ListComplete  bool  `json:"list_complete"`
	BadgeKeyKnown bool  `json:"-"`
}

// FinalCounts counts the final's attempts and badges since a time.
func (s *Store) FinalCounts(ctx context.Context, now, since time.Time) (FinalCounts, error) {
	c := FinalCounts{FinalOn: switchOn(ctx, s, finalSwitch), BadgeOn: switchOn(ctx, s, badgeSwitch)}
	if v, ok, _ := s.GetState(ctx, badgeListKey); ok && string(v) == badgeListComplete {
		c.ListComplete = true
	}
	n, from := now.Unix(), since.Unix()
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM attempts WHERE issued_at > ?),
		(SELECT count(*) FROM attempts WHERE status = 'passed' AND finished_at > ?),
		(SELECT count(*) FROM attempts WHERE status = 'failed' AND finished_at > ?),
		(SELECT count(*) FROM attempts WHERE (status = 'expired' OR (status IN ('issued', 'loaded') AND deadline < ?)) AND deadline > ?),
		(SELECT count(*) FROM badges WHERE issued_at > ?),
		(SELECT count(*) FROM attempts WHERE status IN ('issued', 'loaded') AND deadline >= ?)`,
		from, from, from, n, from, from, n).Scan(&c.Started, &c.Passed, &c.Failed, &c.Expired, &c.Badges, &c.OpenAttempts)
	if err != nil {
		return c, err
	}
	c.BadgesTotal, c.RevokedTotal, c.PassedTotal = badgeTotals(s.db)
	return c, nil
}

// badgeMailTries is how often a badge mail is tried before it is dropped:
// eight quick tries over about two hours, then daily, about two weeks in
// all (FB-02).
const badgeMailTries = 22

// badgeMailDropped undoes a badge whose mail was dropped (refused for
// good, the address deleted, or out of tries): the badge comes off the
// issued list, the pass may ask for a badge again, and the owner is told.
// Without it the learner would be left with a pass, no badge, and no way
// to ask again (FB-02).
func badgeMailDropped(tx *sql.Tx, k *Keys, now time.Time, addr int64, sealed []byte) error {
	hash := ""
	if raw, err := k.OpenSecret("mail", sealed); err == nil {
		var p mailPayload
		if json.Unmarshal(raw, &p) == nil {
			if parts := strings.Split(p.Badge, "."); len(parts) == 3 {
				if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
					hash = BadgeHash(payload)
				}
			}
		}
	}
	text := "A badge mail could not be delivered and was dropped."
	if hash != "" {
		// Revoked, not deleted: the published issued list only grows
		// (learn-lists.py refuses a hash that leaves it), and if the mail
		// did arrive after all, its badge must show as revoked, not valid.
		b, _ := hex.DecodeString(hash)
		if _, err := tx.Exec(`UPDATE badges SET revoked_at = ? WHERE hash = ? AND revoked_at = 0`, now.Unix(), b); err != nil {
			return err
		}
		text += " The badge " + hash + " was moved to the revoked list"
	} else {
		text += " Its badge could not be read, so it is still on the issued list"
	}
	res, err := tx.Exec(`UPDATE attempts SET badge_issued = 0 WHERE address_id = ? AND status = 'passed' AND badge_issued = 1`, addr)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows > 0 {
		text += ", and the learner can ask for a badge again from the final page."
	} else {
		text += "; the address was deleted, so no badge waits."
	}
	return alert(tx, k, now, "badge.mail-dropped", text)
}
