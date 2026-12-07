// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

// Regression tests for the second code review (R-ids), from its
// proof-of-concept tests with the expectation reversed.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func domainProbe(t *testing.T, stored bool) error {
	r := newRig(t)
	ctx := context.Background()
	if stored {
		r.verifyAddr(t, "victim@smallco.example", "home")
		r.now = r.now.Add(2 * time.Hour)
	}
	for i := 0; i < perDomainHour-1; i++ {
		if err := r.enrol(t, fmt.Sprintf("filler%d@smallco.example", i), fmt.Sprintf("n%d", i/10)); err != nil {
			t.Fatalf("filler %d: %v", i, err)
		}
	}
	ch := r.gate.Challenge()
	if err := r.gate.RequestLeave(ctx, "victim@smallco.example", ch, solve(t, ch), []byte("probe")); err != nil {
		t.Fatalf("leave request: %v", err)
	}
	return r.enrol(t, "check@smallco.example", "probe2")
}

// R-04: the domain cap counts requests, so a stored and an unknown address
// look the same.
func TestRegress_R04_DomainCapSaysNothingAboutTheAddress(t *testing.T) {
	a, b := domainProbe(t, true), domainProbe(t, false)
	if !errors.Is(a, ErrBusy) || !errors.Is(b, ErrBusy) {
		t.Fatalf("stored: %v, unknown: %v; want both busy", a, b)
	}
}

// R-03: a stranger cannot occupy the self-test's address.
func TestRegress_R03_SelfTestAddressCannotBeTaken(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.enrol(t, "self-test@learn.invalid", "attacker"); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := r.st.SelfTest(ctx, r.keys, r.now); err != nil {
			t.Fatal(err)
		}
	}
}

// R-11: with the budget used up, an unknown address is not stored.
func TestRegress_R11_BudgetExhaustedStoresNothing(t *testing.T) {
	r := newRig(t)
	r.fillNewBudget(t)
	var before, after int
	r.st.db.QueryRow(`SELECT count(*) FROM addresses`).Scan(&before)
	for range 5 {
		if err := r.enrol(t, "late@elsewhere.example", "x"); err != nil {
			t.Fatal(err)
		}
	}
	r.st.db.QueryRow(`SELECT count(*) FROM addresses`).Scan(&after)
	if after != before {
		t.Fatalf("rows %d -> %d: an address was stored with nothing mailed", before, after)
	}
}

// R-09: too many setup tries is a plain "wait", not a server error.
func TestRegress_R09_SetupLimitIsNotAServerError(t *testing.T) {
	p := newPocRig(t)
	WriteCode(p.srv.Setup.CodeFile, "ABCDE-FGHJK", time.Now())
	var c int
	var o map[string]any
	for range 6 {
		c, o, _ = p.postFrom("203.0.113.9", "/v1/setup/begin", map[string]any{"code": "wrong"}, false)
	}
	if c != 400 || !strings.Contains(fmt.Sprint(o["error"]), "Wait a minute") {
		t.Fatalf("sixth try: %d %v", c, o["error"])
	}
}

// R-07: a note the helper leaves is mailed within a tick, not at the next
// service start.
func TestRegress_R07_HelperNotesAreMailedOnTheNextTick(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	setOwner(t, r)
	j := r.jobs(t)
	j.NoteFile = filepath.Join(r.dir, "helper-note")
	os.WriteFile(j.NoteFile, []byte("The server job learnsvc-check.service failed.\n"), 0o600)
	if err := j.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(j.NoteFile); err == nil {
		t.Fatal("the note was left")
	}
	r.drain(t)
	if mailsWith(r.sender.sent, "learnsvc-check.service failed") != 1 {
		t.Fatal("the note was not mailed")
	}
}

// R-06: package update stamps that are old or missing are warned about.
func TestRegress_R06_StuckPackageUpdatesAreWarned(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	j := r.jobs(t)
	j.UpdateStamp = filepath.Join(r.dir, "update-stamp")
	r.st.SetState(ctx, "setup_done", []byte(fmt.Sprint(r.now.Add(-time.Hour).Unix())))
	if w := j.packageWarning(ctx, r.now); w != "" {
		t.Fatalf("warned on a new server: %s", w)
	}
	r.st.SetState(ctx, "setup_done", []byte(fmt.Sprint(r.now.Add(-4*24*time.Hour).Unix())))
	if w := j.packageWarning(ctx, r.now); !strings.Contains(w, "no record") {
		t.Fatalf("missing stamp: %q", w)
	}
	for _, f := range []string{j.UpdateStamp, j.UpgradeStamp} {
		os.WriteFile(f, nil, 0o644)
	}
	if w := j.packageWarning(ctx, r.now); w != "" {
		t.Fatalf("fresh stamps warned: %s", w)
	}
	old := r.now.Add(-5 * 24 * time.Hour)
	os.Chtimes(j.UpdateStamp, old, old)
	if w := j.packageWarning(ctx, r.now); !strings.Contains(w, "package list update") {
		t.Fatalf("old update stamp: %q", w)
	}
}

// R-10: a backup mail whose file was pruned still goes out, without it.
func TestRegress_R10_PrunedBackupMailIsSentWithoutTheFile(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	setOwner(t, r)
	gone := filepath.Join(r.dir, "learn-gone.age")
	if err := r.st.Tx(ctx, func(tx *sql.Tx) error {
		return queuePayloadOwner(tx, r.keys, r.now, "Signalith learn: backup", "body\n", gone)
	}); err != nil {
		t.Fatal(err)
	}
	r.drain(t)
	m := r.sender.last(t)
	if len(m.Attach) != 0 || !strings.Contains(m.Body, "not attached") {
		t.Fatalf("mail = %+v", m)
	}
	if OwnerMailWaiting(ctx, r.st) != 0 {
		t.Fatal("the mail is still waiting")
	}
}
