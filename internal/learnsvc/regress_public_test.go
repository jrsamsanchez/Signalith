// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

// Regression tests for the public-side code review (P-01 to P-07), built
// from its proof-of-concept tests.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func (r *rig) verifyAddr(t *testing.T, addr, net string) {
	t.Helper()
	if err := r.enrol(t, addr, net); err != nil {
		t.Fatal(err)
	}
	r.drain(t)
	tok := tokenIn(t, r.sender.last(t).Body, "/verify/#t=")
	if _, err := r.gate.Verify(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
}

// fillNewBudget sends budgetNew sign-ups through the real Enrol path, from
// many networks and domains so no other limit, nor the share of the last
// sign-up mails kept for networks new that day, is touched.
func (r *rig) fillNewBudget(t *testing.T) {
	t.Helper()
	for i := 0; i < budgetNew; i++ {
		if err := r.enrol(t, fmt.Sprintf("u%d@d%d.example", i, i/20), fmt.Sprintf("net%d", i/2)); errors.Is(err, ErrBusy) {
			return // budget reached
		} else if err != nil {
			t.Fatalf("filler %d: %v", i, err)
		}
	}
}

// P-01: with the "new" budget used up, the reply is the same for verified,
// stored and unknown addresses, a challenge works once, and the owner hears.
func TestRegress_P01_BudgetSaysNothingAndCostsAChallenge(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.verifyAddr(t, "member@victim.example", "home")
	if err := r.enrol(t, "pending@victim.example", "home"); err != nil { // known, not verified
		t.Fatal(err)
	}
	r.now = r.now.Add(2 * time.Hour) // per-address hour limit over
	r.fillNewBudget(t)

	events := 0
	r.st.db.QueryRow(`SELECT count(*) FROM events WHERE kind LIKE 'budget%'`).Scan(&events)
	if events == 0 {
		t.Errorf("P-03: no owner alert after the new-address budget ran out")
	}

	// One solved challenge, replayed: it works once, and counts once.
	ch := r.gate.Challenge()
	sol := solve(t, ch)
	net := []byte("attacker")
	for i := 0; i < 50; i++ {
		if err := r.gate.Enrol(ctx, fmt.Sprintf("nobody%d@elsewhere.example", i), false, ch, sol, net); err != nil {
			t.Fatalf("probe %d of an unknown address: %v; want the constant reply", i, err)
		}
	}
	var spent, netRows int
	r.st.db.QueryRow(`SELECT count(*) FROM spent WHERE hash = ?`, mac(r.keys.Token[:], "spent", ch)).Scan(&spent)
	r.st.db.QueryRow(`SELECT count(*) FROM limit_log WHERE kind = 'net' AND key = ?`, mac(r.keys.Token[:], "net", "attacker")).Scan(&netRows)
	if spent != 1 || netRows != 1 {
		t.Errorf("after 50 replays of one challenge: spent=%d, network rows=%d; want 1 and 1", spent, netRows)
	}
	for _, a := range []string{"member@victim.example", "pending@victim.example", "stranger@elsewhere.example"} {
		ch := r.gate.Challenge()
		if err := r.gate.Enrol(ctx, a, false, ch, solve(t, ch), []byte(a)); err != nil {
			t.Errorf("enrol %s: %v; every address must get the same reply", a, err)
		}
		ch = r.gate.Challenge()
		if err := r.gate.RequestLeave(ctx, a, ch, solve(t, ch), []byte("x"+a)); err != nil {
			t.Errorf("leave request %s: %v; every address must get the same reply", a, err)
		}
	}
}

// P-02: thirty sign-ups an hour to one big provider do not close it.
func TestRegress_P02_BigProviderStaysOpen(t *testing.T) {
	r := newRig(t)
	for i := 0; i < perDomainHour; i++ { // one attacker, one network
		if err := r.enrol(t, fmt.Sprintf("random.person.%d@gmail.com", i), "attacker"); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	before := r.drain(t)
	err := r.enrol(t, "real.learner@googlemail.com", "learner-home")
	after := r.drain(t)
	// One network gets only its share of the day's mails (WEB-01).
	if err != nil || after != 1 || before != min(perDomainHour, sourceMailDay) {
		t.Errorf("attacker mails %d; real Gmail learner: reply=%v, mails=%d; want served", before, err, after)
	}
	// A small domain is capped, honestly.
	for i := 0; i < perDomainHour; i++ {
		r.enrol(t, fmt.Sprintf("p%d@small.example", i), fmt.Sprintf("n%d", i))
	}
	if err := r.enrol(t, "last@small.example", "elsewhere"); !errors.Is(err, ErrBusy) {
		t.Errorf("domain cap answered %v; want the honest ErrBusy", err)
	}
}

// P-04 (accepted risk, stated on the start page): three requests keep one
// address resting for a week.
func TestRegress_P04_ThreeUnansweredMailsRestAnAddress(t *testing.T) {
	r := newRig(t)
	for i := 0; i < unconfirmedSilence; i++ {
		if err := r.enrol(t, fmt.Sprintf("victim+%d@example.org", i), "attacker"); err != nil {
			t.Fatal(err)
		}
		r.now = r.now.Add(61 * time.Minute)
	}
	r.drain(t)
	r.now = r.now.Add(6 * 24 * time.Hour)
	err := r.enrol(t, "victim@example.org", "victim-home")
	n := r.drain(t)
	if err != nil || n != 0 {
		t.Errorf("resting address: reply=%v, mails=%d; want the constant reply and no mail", err, n)
	}
}

// P-05: a second sign-up shortly before the 24-hour sweep gets a link
// that lives its full 30 minutes.
func TestRegress_P05_FreshLinkSurvivesTheSweep(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.enrol(t, "late@example.org", "n"); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(23*time.Hour + 58*time.Minute)
	if err := r.enrol(t, "late@example.org", "n"); err != nil {
		t.Fatal(err)
	}
	r.drain(t)
	tok := tokenIn(t, r.sender.last(t).Body, "/verify/#t=")
	r.now = r.now.Add(3 * time.Minute)
	if err := r.st.Sweep(ctx, r.now); err != nil {
		t.Fatal(err)
	}
	_, err := r.gate.Verify(ctx, tok)
	if err != nil {
		t.Errorf("link used 3 minutes after it was mailed: %v", err)
	}
}

// P-06: odd forms are refused, and one mailbox is one form.
func TestRegress_P06_AddressForms(t *testing.T) {
	for _, a := range []string{
		"user@[192.0.2.1]", "user@[IPv6:2001:db8::1]", "user@localhost.", "user@example.com.",
		"us\u200ber@example.com", "user@ex\u200bample.com", "u\u202eser@example.com", "user@exa\u00admple.com",
		"\uff55ser@example.com", "jos\u00e9@example.com", "a@b.c", "user@-x.com", "user@x..com", "user@.com",
		"user@example.com:25", "user@exam_ple.com", strings.Repeat("a", 65) + "@example.com",
		"x@" + string(bytes.Repeat([]byte("a"), 240)) + ".com",
	} {
		if got, err := CleanAddress(a); err == nil {
			t.Errorf("accepted %+q as %+q", a, got)
		}
	}
	same := map[string]string{
		"user@b\u00fccher.example": "user@xn--bcher-kva.example",
		"user@EXAMPLE\uff0ecom":    "user@example.com",
		"user%x@example.com":       "user%x@example.com",
	}
	for in, want := range same {
		if got, err := CleanAddress(in); err != nil || got != want {
			t.Errorf("CleanAddress(%+q) = %+q, %v; want %+q", in, got, err, want)
		}
	}
}

// P-07: nuisance mail to a verified learner stops after three unanswered.
func TestRegress_P07_VerifiedAddressRestsToo(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.verifyAddr(t, "member@example.org", "home")
	base := len(r.sender.sent)
	for day := 0; day < 14; day++ {
		for k := 0; k < 3; k++ {
			r.now = r.now.Add(61 * time.Minute)
			ch := r.gate.Challenge()
			r.gate.RequestLeave(ctx, "member@example.org", ch, solve(t, ch), []byte("attacker"))
		}
		r.now = r.now.Add(21 * time.Hour)
		r.drain(t)
	}
	if n := len(r.sender.sent) - base; n > 3*unconfirmedSilence {
		t.Errorf("mails to the verified learner in 14 days: %d", n)
	}
}
