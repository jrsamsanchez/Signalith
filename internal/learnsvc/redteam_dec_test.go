// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func mailCount(t *testing.T, r *rig, verified int) int {
	t.Helper()
	var n int
	if err := r.st.db.QueryRow(`SELECT count(*) FROM mail_log WHERE verified = ? AND at > ?`, verified, r.now.Unix()-86400).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// WEB-01: one network, within its hourly request limit, gets only a share
// of the day's mails to new addresses; a learner elsewhere still gets one.
func TestOneNetworkGetsAShareOfTheDaysMails(t *testing.T) {
	r := newRig(t)
	for h := 0; h < 16; h++ {
		for i := 0; i < 20; i++ {
			if err := r.enrol(t, fmt.Sprintf("x%d.%d@gmail.com", h, i), "203.0.113.0/24"); err != nil {
				t.Fatalf("hour %d request %d: %v", h, i, err)
			}
		}
		r.now = r.now.Add(time.Hour)
	}
	if n := mailCount(t, r, 0); n > perNetworkMailDay {
		t.Fatalf("one network was sent %d mails in a day", n)
	}
	before := mailCount(t, r, 0)
	if err := r.enrol(t, "real.learner@example.org", "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	if mailCount(t, r, 0) != before+1 {
		t.Error("a learner on another network got no mail")
	}
}

// WEB-01: one mail domain other than the big providers gets only a share
// of the day's mails, from however many networks.
func TestOneDomainGetsAShareOfTheDaysMails(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 60; i++ {
		if i > 0 && i%25 == 0 {
			r.now = r.now.Add(61 * time.Minute)
		}
		if err := r.enrol(t, fmt.Sprintf("a%d@attacker.example", i), fmt.Sprintf("10.%d.0.0/24", i)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if n := mailCount(t, r, 0); n > perDomainMailDay {
		t.Fatalf("one domain was sent %d mails in a day", n)
	}
}

// WEB-01: other mails to confirmed addresses cannot use the part of the
// day's budget kept for final links.
func TestFinalLinksKeepTheirReserve(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := &Final{Store: r.st, Keys: r.keys, Gate: r.gate, Badge: &BadgeKey{}, Now: r.gate.Now}
	if err := r.st.SetState(ctx, finalSwitch, []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := r.enrol(t, "real.learner@example.org", "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	r.drain(t)
	if _, err := r.gate.Verify(ctx, tokenIn(t, r.sender.last(t).Body, "/verify/#t=")); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(48 * time.Hour)
	// Others' mails to confirmed addresses fill all but the reserve.
	for i := 0; i < budgetVerified-finalReserve; i++ {
		if _, err := r.st.db.Exec(`INSERT INTO mail_log(address_id, at, verified) VALUES(0, ?, 1)`, r.now.Unix()-60); err != nil {
			t.Fatal(err)
		}
	}
	before := mailCount(t, r, 1)
	ch := r.gate.Challenge()
	if err := r.gate.RequestLeave(ctx, "real.learner@example.org", ch, solve(t, ch), []byte("198.51.100.0/24")); err != nil {
		t.Fatal(err)
	}
	if mailCount(t, r, 1) != before {
		t.Fatal("a leave link used the final links' reserve")
	}
	r.now = r.now.Add(2 * time.Hour)
	ch = r.gate.Challenge()
	if err := f.Request(ctx, "real.learner@example.org", ch, solve(t, ch), []byte("198.51.100.0/24")); err != nil {
		t.Fatal(err)
	}
	if mailCount(t, r, 1) != before+1 {
		t.Error("the final link was not sent from the reserve")
	}
}

// WEB-03: a new badge's name cannot carry a claim; a badge issued under
// the earlier rules can still be mailed again under its name.
func TestBadgeNamesCarryNoClaims(t *testing.T) {
	for _, n := range []string{
		"Jane Doe. Certified Security Expert", "Jane Doe - Lead Instructor", "Sam Sanchez. Course Owner",
		"Jane Doe. Endorsed by the course team", "Jane Doe. Top scorer of all learners", "Jane Doe Team",
		"Jane Doe.", "Jane -Doe", "Jane Doe Smith Jones Brown Green Black",
	} {
		if _, err := CleanBadgeName(n); err == nil {
			t.Errorf("CleanBadgeName(%q) was accepted", n)
		}
	}
	for _, n := range []string{"J. R. Smith", "J.R.R. Tolkien", "Martin Luther King Jr.", "Dr. Ada Lovelace", "Anne-Marie Dupont",
		"María José García de la Fuente", "St. John Smith"} {
		if _, err := CleanBadgeName(n); err != nil {
			t.Errorf("CleanBadgeName(%q): %v", n, err)
		}
	}
	if _, err := cleanBadgeName("Jane Doe Team", false); err != nil {
		t.Errorf("a name issued before could not be mailed again: %v", err)
	}
}

// WEB-05: an owner action's passkey check is bound to what it acts on.
func TestOwnerActionPurposeNamesItsTarget(t *testing.T) {
	if got := actionPurpose("pause", map[string]any{"action": "pause", "token": "t"}); got != "action:pause" {
		t.Errorf("no target: %q", got)
	}
	a := actionPurpose("revoke-badge", map[string]any{"hash": "aa"})
	b := actionPurpose("revoke-badge", map[string]any{"hash": "bb"})
	if a == b || a == "action:revoke-badge" {
		t.Errorf("two badges share a purpose: %q %q", a, b)
	}
	if actionPurpose("backup-key", map[string]any{"recipient": "age1x"}) == actionPurpose("backup-key", map[string]any{"recipient": "age1y"}) {
		t.Error("two recipients share a purpose")
	}
}
