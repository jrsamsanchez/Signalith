// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

// Regression tests for the security review of the final and the badge
// (FB-ids), each from the finding's case with the expectation reversed.

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// FB-01: opening the final, starting badges and revoking a badge need the
// hardware key; closing and stopping take any passkey, as pause does.
func TestRegress_FB01_FinalSwitchesAndRevokeNeedTheHardwareKey(t *testing.T) {
	p := newPocRig(t)
	p.srv.Final.Badge.Path = filepath.Join(p.dir, "badge.key")
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)
	p.signIn(phone)
	h := strings.Repeat("cd", 32)
	b, _ := hex.DecodeString(h)
	p.st.db.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, b, time.Now().Unix())
	for _, a := range []string{"final-on", "badge-on", "revoke-badge"} {
		c, o := p.action(phone, a, map[string]any{"hash": h})
		if c != 400 || !strings.Contains(fmt.Sprint(o["error"]), "hardware key") {
			t.Fatalf("%s with the synced passkey: %d %v", a, c, o)
		}
	}
	var revoked int64
	p.st.db.QueryRow(`SELECT revoked_at FROM badges`).Scan(&revoked)
	if revoked != 0 || switchOn(context.Background(), p.st, finalSwitch) || switchOn(context.Background(), p.st, badgeSwitch) {
		t.Fatal("a synced passkey changed the final, the badges or the list")
	}
	for _, a := range []string{"final-on", "badge-on"} {
		if c, o := p.action(hw, a, nil); c != 200 {
			t.Fatalf("%s with the hardware key: %d %v", a, c, o)
		}
	}
	for _, a := range []string{"final-off", "badge-off"} {
		if c, o := p.action(phone, a, nil); c != 200 {
			t.Fatalf("%s with the synced passkey: %d %v", a, c, o)
		}
	}
}

// refusingSender refuses badge mails for good and sends the rest.
type refusingSender struct{ fakeSender }

func (s *refusingSender) Send(ctx context.Context, m Message) error {
	if m.AttachName == "badge.jws" {
		return PermanentError{errors.New("550 mailbox unavailable")}
	}
	return s.fakeSender.Send(ctx, m)
}

// FB-02: a dropped badge mail moves the badge to the revoked list (the
// published issued list only grows), lets the pass ask again, and tells
// the owner.
func TestRegress_FB02_DroppedBadgeMailReopensTheBadge(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final", "badge")
	f.verified("drop@example.org")
	sess, att := f.passed("drop@example.org")
	refusing := &refusingSender{}
	f.mailer.Sender = refusing
	if err := f.final.IssueBadge(ctx, sess, att, "Ada Lovelace", []byte("n")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the badge mail, then the owner's alert
		if _, err := f.mailer.Drain(ctx, 100); err != nil {
			t.Fatal(err)
		}
	}
	var badges, issued, queued int
	f.st.db.QueryRow(`SELECT count(*) FROM badges WHERE revoked_at = 0`).Scan(&badges)
	f.st.db.QueryRow(`SELECT badge_issued FROM attempts WHERE status = 'passed'`).Scan(&issued)
	f.st.db.QueryRow(`SELECT count(*) FROM mail_queue WHERE kind = 'badge'`).Scan(&queued)
	if badges != 0 || issued != 0 || queued != 0 {
		t.Fatalf("after the drop: %d badges listed, badge_issued %d, %d queued", badges, issued, queued)
	}
	if n := mailsWith(refusing.sent, "A badge mail could not be delivered and was dropped. The badge "); n != 1 {
		t.Fatalf("%d owner alerts about the dropped badge", n)
	}
	dropped, err := f.final.Lists(ctx)
	if err != nil || len(dropped.Issued) != 1 || len(dropped.Revoked) != 1 || dropped.Revoked[0] != dropped.Issued[0] {
		t.Fatalf("lists after the drop: %+v %v", dropped, err)
	}
	// The learner asks again with a new link, and gets the badge.
	f.mailer.Sender = f.sender
	f.now = f.now.Add(2 * time.Hour)
	sess = f.session("drop@example.org")
	a := f.start(sess)
	if a["status"] != "passed" {
		t.Fatalf("start after the drop: %v", a)
	}
	if err := f.final.IssueBadge(ctx, sess, a["attempt"].(string), "Ada Lovelace", []byte("n2")); err != nil {
		t.Fatalf("badge after the drop: %v", err)
	}
	if n := f.drain(t); n != 1 || f.sender.last(t).AttachName != "badge.jws" {
		t.Fatal("no badge mail after the drop")
	}
	// The second badge stands; the revoked first one raises no excess alert.
	if l, _ := f.final.Lists(ctx); len(l.Issued) != 2 || len(l.Revoked) != 1 {
		t.Fatalf("lists after the second badge: %+v", l)
	}
	if n := mailsWith(f.sender.sent, "More badges were issued"); n != 0 {
		t.Fatal("a dropped and re-issued badge raised the excess alert")
	}
	// Badge mails are tried badgeMailTries times, about two weeks.
	if badgeMailTries < 21 {
		t.Fatalf("badge mails are tried %d times; the schedule promises about two weeks", badgeMailTries)
	}
}

// FB-03, FB-08: the database never holds an attempt's seed. The row keeps
// a ref whose seed is an HMAC under the token key, and both the ref and
// the plan are wiped when the attempt ends; the file name stays fixed.
func TestRegress_FB03_SeedIsNotStoredAndIsWiped(t *testing.T) {
	f := newFinalRig(t)
	f.on("final")
	var cols []string
	rows, _ := f.st.db.Query(`SELECT name FROM pragma_table_info('attempts')`)
	for rows.Next() {
		var c string
		rows.Scan(&c)
		cols = append(cols, c)
	}
	rows.Close()
	if j := strings.Join(cols, ","); strings.Contains(j, "seed") || !strings.Contains(j, "ref") {
		t.Fatalf("attempts columns: %s", j)
	}
	f.verified("s@example.org")
	sess := f.session("s@example.org")
	a := f.start(sess)
	b := f.start(sess) // a new id, the same attempt
	if a["file"] == "" || a["file"] != b["file"] {
		t.Fatalf("file names %v and %v", a["file"], b["file"])
	}
	var ref []byte
	f.st.db.QueryRow(`SELECT ref FROM attempts`).Scan(&ref)
	other := &Final{Keys: &Keys{}}
	if f.final.attemptSeed(ref) == other.attemptSeed(ref) {
		t.Fatal("the seed does not depend on the token key")
	}
	f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": b["attempt"], "answers": answersFor(b, "wrong")})
	var plan []byte
	f.st.db.QueryRow(`SELECT ref, plan FROM attempts`).Scan(&ref, &plan)
	if len(ref) != 0 || len(plan) != 0 {
		t.Fatalf("a finished attempt keeps ref %x and a %d-byte plan", ref, len(plan))
	}
	// A restarted and an expired attempt are wiped too.
	f.verified("r@example.org")
	s2 := f.session("r@example.org")
	c := f.start(s2)
	f.must("/v1/final/restart", map[string]any{"session": s2, "attempt": c["attempt"]})
	f.now = f.now.Add(25 * time.Hour)
	if err := f.st.Sweep(context.Background(), f.now); err != nil {
		t.Fatal(err)
	}
	var left int
	f.st.db.QueryRow(`SELECT count(*) FROM attempts WHERE length(ref) > 0 OR length(plan) > 0`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d ended attempts keep a ref or a plan", left)
	}
}

// FB-04: closing the final or pausing stops new attempts only; an open
// attempt gets a link, can be resumed and finished.
func TestRegress_FB04_OpenAttemptSurvivesCloseAndPause(t *testing.T) {
	for _, how := range []string{"off", "paused"} {
		t.Run(how, func(t *testing.T) {
			f := newFinalRig(t)
			ctx := context.Background()
			f.on("final")
			f.verified("open@example.org")
			f.verified("idle@example.org")
			idle := f.session("idle@example.org")
			sess := f.session("open@example.org")
			att := f.start(sess)["attempt"].(string)
			if w := f.file(sess, att); w.Code != 200 {
				t.Fatalf("file: %d", w.Code)
			}
			f.now = f.now.Add(61 * time.Minute)
			if how == "off" {
				if err := f.final.SetSwitch(ctx, "final", false, false); err != nil {
					t.Fatal(err)
				}
			} else if err := (&Owner{Store: f.st, Keys: f.keys}).Pause(ctx, "test"); err != nil {
				t.Fatal(err)
			}
			f.drain(t)
			// Both addresses hear the same reply; only the open attempt
			// gets a link.
			links := map[string]string{}
			for _, addr := range []string{"open@example.org", "idle@example.org"} {
				ch := f.gate.Challenge()
				w, out := f.do(http.MethodPost, "/v1/final/request", map[string]any{"address": addr, "challenge": ch, "solution": solve(t, ch)}, "198.51.100.20")
				if w.Code != 400 || out["error"] != string(ErrFinalClosed) {
					t.Fatalf("%s: %d %v", addr, w.Code, out)
				}
				before := len(f.sender.sent)
				f.drain(t)
				for _, m := range f.sender.sent[before:] {
					if strings.Contains(m.Body, "/final/#t=") {
						links[m.To] = tokenIn(t, m.Body, "/final/#t=")
					}
				}
			}
			if len(links) != 1 || links["open@example.org"] == "" {
				t.Fatalf("links went to %v", links)
			}
			s2 := f.must("/v1/final/session", map[string]any{"token": links["open@example.org"]})["session"].(string)
			a := f.start(s2)
			if a["status"] != "issued" {
				t.Fatalf("resume while closed: %v", a)
			}
			f.must("/v1/final/loaded", map[string]any{"session": s2, "attempt": a["attempt"]})
			if out := f.must("/v1/final/submit", map[string]any{"session": s2, "attempt": a["attempt"], "answers": answersFor(a, "wrong")}); out["result"] != "fail" {
				t.Fatalf("submit while closed: %v", out)
			}
			// A new attempt is refused while closed.
			var want error = ErrFinalOff
			if how == "paused" {
				want = ErrPaused
			}
			if _, err := f.final.Start(ctx, idle, []byte("n")); !errors.Is(err, want) {
				t.Fatalf("a new attempt while closed: %v", err)
			}
		})
	}
}

// FB-05: the final link's mail says what the session really is: the tab.
func TestRegress_FB05_FinalLinkMailSaysTheTab(t *testing.T) {
	f := newFinalRig(t)
	f.on("final")
	f.verified("tab@example.org")
	if f.request("tab@example.org") != 1 {
		t.Fatal("no link")
	}
	body := f.sender.last(t).Body
	if strings.Contains(body, "on that device") || !strings.Contains(body, "closed or reloaded, ask for a new link") {
		t.Fatalf("final link mail:\n%s", body)
	}
}

// FB-07: a hash the list does not hold is "unknown" only while the list is
// known to be complete; otherwise "unavailable".
func TestRegress_FB07_IncompleteListAnswersUnavailable(t *testing.T) {
	ctx := context.Background()
	h := strings.Repeat("ab", 32)
	check := func(f *frig) string {
		t.Helper()
		s, err := f.final.CheckBadge(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// Before badges were ever turned on, nothing is known.
	f := newFinalRig(t)
	if s := check(f); s != "unavailable" {
		t.Fatalf("before any badge key: %s", s)
	}
	// The first key on a fresh database: complete.
	f.on("badge")
	if s := check(f); s != "unknown" {
		t.Fatalf("first server: %s", s)
	}
	// A new key on the same database (the file deleted to rotate it)
	// keeps it complete.
	os.Remove(f.final.Badge.Path)
	f.final.Badge = &BadgeKey{Path: f.final.Badge.Path}
	if _, err := f.final.EnsureBadgeKey(ctx, false); err != nil {
		t.Fatal(err)
	}
	if s := check(f); s != "unknown" {
		t.Fatalf("after a key rotation: %s", s)
	}
	// A restore makes it incomplete for good.
	if err := AfterRestore(ctx, f.st, f.keys, f.now); err != nil {
		t.Fatal(err)
	}
	if s := check(f); s != "unavailable" {
		t.Fatalf("after a restore: %s", s)
	}
	os.Remove(f.final.Badge.Path)
	f.final.Badge = &BadgeKey{Path: f.final.Badge.Path}
	f.on("badge")
	if s := check(f); s != "unavailable" {
		t.Fatalf("a new key after a restore: %s", s)
	}
	// The owner says an earlier server issued badges.
	g := newFinalRig(t)
	if err := g.final.SetSwitch(ctx, "badge", true, true); err != nil {
		t.Fatal(err)
	}
	if s := check(g); s != "unavailable" {
		t.Fatalf("rebuilt without a restore: %s", s)
	}
	// A database that already holds badges but had no key announced.
	k := newFinalRig(t)
	k.st.db.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, make([]byte, 32), k.now.Unix())
	k.on("badge")
	if s := check(k); s != "unavailable" {
		t.Fatalf("a key made for a list with badges: %s", s)
	}
	// Known hashes answer as before.
	b, _ := hex.DecodeString(h)
	k.st.db.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, b, k.now.Unix())
	if s := check(k); s != "issued" {
		t.Fatalf("a listed hash: %s", s)
	}
	if _, out := k.do("GET", "/v1/lists/check?h="+strings.Repeat("ef", 32), nil, "192.0.2.10"); out["state"] != "unavailable" {
		t.Fatalf("lists/check route: %v", out)
	}
}

// FB-09: at most three combining marks on one letter.
func TestRegress_FB09_StackedMarksAreRefused(t *testing.T) {
	if got, err := CleanBadgeName("Ada\u0346\u034A\u034B Lovelace"); err != nil {
		t.Fatalf("three marks refused: %v", err)
	} else if got != "Ada\u0346\u034A\u034B Lovelace" {
		t.Fatalf("three marks changed to %q", got)
	}
	for _, in := range []string{"Ada\u0346\u034A\u034B\u034C Lovelace", "Z" + strings.Repeat("\u0336", 40) + "alg"} {
		if _, err := CleanBadgeName(in); err == nil {
			t.Errorf("%q accepted", in)
		} else if !strings.Contains(err.Error(), "at most 3") {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// FB-11: "Delete my data" does not end a running cool-down; the kept row
// holds only its end and fail count, and goes when it ends.
func TestRegress_FB11_CooldownOutlivesDeletion(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final")
	f.verified("cool@example.org")
	sess := f.session("cool@example.org")
	a := f.start(sess)
	f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": a["attempt"], "answers": answersFor(a, "wrong")})
	var id int64
	var lookup []byte
	f.st.db.QueryRow(`SELECT id, lookup FROM addresses`).Scan(&id, &lookup)
	if err := f.st.Tx(ctx, func(tx *sql.Tx) error { return deleteAddress(tx, id, lookup, false, f.now.Unix()) }); err != nil {
		t.Fatal(err)
	}
	var until, fails int64
	var cols int
	f.st.db.QueryRow(`SELECT until, fails FROM cooldowns WHERE lookup = ?`, lookup).Scan(&until, &fails)
	f.st.db.QueryRow(`SELECT count(*) FROM pragma_table_info('cooldowns')`).Scan(&cols)
	if until != f.now.Add(24*time.Hour).Unix() || fails != 1 || cols != 3 {
		t.Fatalf("kept cool-down: until %d, fails %d, %d columns", until, fails, cols)
	}
	// Signing up again does not skip it. (The per-address mail limits,
	// not under test here, are cleared so the new links go out.)
	f.now = f.now.Add(2 * time.Hour)
	f.st.db.Exec(`DELETE FROM limit_log`)
	f.verified("cool@example.org")
	sess = f.session("cool@example.org")
	if w, out := f.do("POST", "/v1/final/start", map[string]any{"session": sess}, "192.0.2.10"); w.Code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "after") {
		t.Fatalf("start after delete and sign-up: %d %v", w.Code, out)
	}
	// It ends on time, and the sweep removes it.
	f.now = f.now.Add(46 * time.Hour)
	if err := f.st.Sweep(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	var left int
	f.st.db.QueryRow(`SELECT count(*) FROM cooldowns`).Scan(&left)
	if left != 0 {
		t.Fatal("an ended cool-down was kept")
	}
	sess = f.session("cool@example.org")
	if a := f.start(sess); a["status"] != "issued" {
		t.Fatalf("start after the cool-down: %v", a)
	}
	// An attempt still open when the address is deleted counts as a fail.
	f.st.db.QueryRow(`SELECT id, lookup FROM addresses`).Scan(&id, &lookup)
	if err := f.st.Tx(ctx, func(tx *sql.Tx) error { return deleteAddress(tx, id, lookup, false, f.now.Unix()) }); err != nil {
		t.Fatal(err)
	}
	f.st.db.QueryRow(`SELECT until, fails FROM cooldowns WHERE lookup = ?`, lookup).Scan(&until, &fails)
	if until <= f.now.Unix() || fails != 1 {
		t.Fatalf("abandoned attempt: until %d, fails %d", until, fails)
	}
}

// FB-12: the attempt (tied to the address) does not hold the badge hash.
func TestRegress_FB12_AttemptsHoldNoBadgeHash(t *testing.T) {
	f := newFinalRig(t)
	var n int
	f.st.db.QueryRow(`SELECT count(*) FROM pragma_table_info('attempts') WHERE name LIKE '%hash%'`).Scan(&n)
	if n != 0 {
		t.Fatal("attempts has a badge hash column")
	}
}

// D1: the final page says to use a practice install, never a shared or
// work one, and how to clear the exam's data afterwards.
func TestRegress_D1_FinalPageSaysPracticeInstallAndCleanup(t *testing.T) {
	f := newFinalRig(t)
	w, _ := f.do("GET", "/final/", nil, "192.0.2.10")
	body := w.Body.String()
	for _, s := range []string{"Use your practice install only", "never a shared or work Signalith", "realistic findings and alerts",
		"clearing the exam's data", "revoke the agent token", "Settings &gt; Data retention", "down -v</code> deletes <b>all</b>"} {
		if !strings.Contains(body, s) {
			t.Errorf("the final page does not say %q", s)
		}
	}
}
