// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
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
	if n := mailCount(t, r, 0); n > sourceMailDay {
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
	for i := 0; i < domainMailDay+20; i++ {
		if i > 0 && i%25 == 0 {
			r.now = r.now.Add(61 * time.Minute)
		}
		if err := r.enrol(t, fmt.Sprintf("a%d@attacker.example", i), fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if n := mailCount(t, r, 0); n > domainMailDay {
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
	// An address already mailed today cannot ask again from the reserve.
	r.now = r.now.Add(2 * time.Hour)
	ch = r.gate.Challenge()
	if err := f.Request(ctx, "real.learner@example.org", ch, solve(t, ch), []byte("198.51.100.0/24")); err != nil {
		t.Fatal(err)
	}
	if mailCount(t, r, 1) != before+1 {
		t.Error("a second final link the same day used the reserve")
	}
}

// WEB-03: a new badge's name cannot carry a claim; a badge issued under
// the earlier rules can still be mailed again under its name.
func TestBadgeNamesCarryNoClaims(t *testing.T) {
	for _, n := range []string{
		"Jane Doe. Certified Security Expert", "Jane Doe - Lead Instructor", "Sam Sanchez. Course Owner",
		"Jane Doe. Endorsed by the course team", "Jane Doe. Top scorer of all learners", "Jane Doe CEO",
		"Jane Doe.", "Jane -Doe", "Jane Ann Doe Smith Jones Brown Green Black Gray",
	} {
		if _, err := CleanBadgeName(n); err == nil {
			t.Errorf("CleanBadgeName(%q) was accepted", n)
		}
	}
	for _, n := range []string{"J. R. Smith", "J.R.R. Tolkien", "Martin Luther King Jr.", "Dr. Ada Lovelace", "Anne-Marie Dupont",
		"María José García de la Fuente", "St. John Smith", "María José de la Cruz y García", "Mark Lead",
		"Jane Doe Team", "Sam Owner", "Ann Teacher", "Bob Trainer", "José Ma. Cruz", "Prof. Dr. Hans Müller", "Wm. Smith",
		"Jane Doe Ph.D.", "Jane Doe Esq.", "Ann Founder", "Ann Expert", "Approved Smith"} {
		if _, err := CleanBadgeName(n); err != nil {
			t.Errorf("CleanBadgeName(%q): %v", n, err)
		}
	}
	if _, err := cleanBadgeName("Jane Doe CEO", false); err != nil {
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

// WEB-01: an IPv6 /48 is one source, however many /56 networks it uses.
func TestOneIPv6SiteGetsAShareOfTheDaysMails(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 2*sourceMailDay; i++ {
		if i > 0 && i%25 == 0 {
			r.now = r.now.Add(61 * time.Minute)
		}
		if err := r.enrol(t, fmt.Sprintf("v6.%d@gmail.com", i), fmt.Sprintf("2001:db8:1:%x00::/56", i)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if n := mailCount(t, r, 0); n > sourceMailDay {
		t.Fatalf("one /48 was sent %d mails in a day", n)
	}
	if widerNetwork([]byte("203.0.113.0/24")) != "" || widerNetwork([]byte("2001:db8:1:200::/56")) != "2001:db8:1::/48" {
		t.Error("widerNetwork maps the wrong prefixes")
	}
}

// WEB-01: a class of 40 behind one address all get their sign-up mail,
// and the owner is told when a source uses its whole share.
func TestAClassBehindOneAddressIsServed(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 40; i++ {
		if i > 0 && i%25 == 0 {
			r.now = r.now.Add(61 * time.Minute)
		}
		if err := r.enrol(t, fmt.Sprintf("student%d@school.example", i), "192.0.2.0/24"); err != nil {
			t.Fatalf("student %d: %v", i, err)
		}
	}
	if n := mailCount(t, r, 0); n != 40 {
		t.Fatalf("a class of 40 got %d mails", n)
	}
	var alerts int
	alertCount := func() int {
		r.st.db.QueryRow(`SELECT count(*) FROM limit_log WHERE kind LIKE 'sharealert-%'`).Scan(&alerts)
		return alerts
	}
	if alertCount() != 0 {
		t.Fatal("the owner was alerted below the share")
	}
	for i := 40; i < sourceMailDay+5; i++ {
		if i%25 == 0 {
			r.now = r.now.Add(61 * time.Minute)
		}
		r.enrol(t, fmt.Sprintf("student%d@school.example", i), "192.0.2.0/24")
	}
	if alertCount() == 0 {
		t.Error("the owner was not told that a source used its share")
	}
}

// WEB-01: a few sources cannot spend the day's sign-up mails: the last
// newReserve go only to networks with few sign-up mails that day.
func TestFewSourcesCannotSpendTheSignUpBudget(t *testing.T) {
	r := newRig(t)
	for h := 0; h < 3; h++ {
		for i := 0; i < 30; i++ {
			for s := 0; s < 5; s++ {
				r.enrol(t, fmt.Sprintf("x%d.%d.%d@gmail.com", s, h, i), fmt.Sprintf("203.0.%d.0/24", 113+s))
			}
		}
		r.now = r.now.Add(61 * time.Minute)
	}
	if n := mailCount(t, r, 0); n > budgetNew-newReserve {
		t.Fatalf("five networks were sent %d sign-up mails", n)
	}
	before := mailCount(t, r, 0)
	if err := r.enrol(t, "real.learner@example.org", "198.51.100.0/24"); err != nil || mailCount(t, r, 0) != before+1 {
		t.Errorf("a learner on another network got no mail: %v", err)
	}
}

// WEB-01: one network cannot close a mail domain for everyone else; the
// owner's mail names the source.
func TestOneNetworkCannotCloseAMailDomain(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 2*sourceMailDay; i++ {
		if i > 0 && i%25 == 0 {
			r.now = r.now.Add(61 * time.Minute)
		}
		r.enrol(t, fmt.Sprintf("made.up%d@school.example", i), "203.0.113.0/24")
	}
	if n := mailCount(t, r, 0); n > sourceMailDay {
		t.Fatalf("one network was sent %d mails for one domain", n)
	}
	r.now = r.now.Add(time.Hour)
	before := mailCount(t, r, 0)
	if err := r.enrol(t, "student@school.example", "198.51.100.0/24"); err != nil || mailCount(t, r, 0) != before+1 {
		t.Errorf("a student of the domain on another network got no mail: %v", err)
	}
	var owner int
	r.st.db.QueryRow(`SELECT count(*) FROM limit_log WHERE kind = 'sharealert-domnetmail-new'`).Scan(&owner)
	if owner != 1 {
		t.Errorf("owner alerts for the domain from one network: %d", owner)
	}
	var plain, shared int
	if err := r.st.db.QueryRow(`SELECT count(CASE WHEN detail LIKE '%school.example%' OR detail LIKE '%203.0.113%' THEN 1 END), count(CASE WHEN kind = 'budget.share' THEN 1 END) FROM events`).Scan(&plain, &shared); err != nil {
		t.Fatal(err)
	}
	if shared == 0 || plain != 0 {
		t.Error("the event log names the source")
	}
}

// WEB-01: one network gets at most reserveFirst final links from the
// reserve a day.
func TestOneNetworkTakesFewFinalLinksFromTheReserve(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	f := &Final{Store: r.st, Keys: r.keys, Gate: r.gate, Badge: &BadgeKey{}, Now: r.gate.Now}
	if err := r.st.SetState(ctx, finalSwitch, []byte("1")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < reserveFirst+1; i++ {
		r.verifyAddr(t, fmt.Sprintf("learner%d@example.org", i), fmt.Sprintf("192.0.2.%d", i))
		r.now = r.now.Add(time.Hour)
	}
	r.now = r.now.Add(48 * time.Hour)
	for i := 0; i < budgetVerified-finalReserve; i++ {
		if _, err := r.st.db.Exec(`INSERT INTO mail_log(address_id, at, verified) VALUES(0, ?, 1)`, r.now.Unix()-60); err != nil {
			t.Fatal(err)
		}
	}
	before := mailCount(t, r, 1)
	for i := 0; i < reserveFirst+1; i++ {
		ch := r.gate.Challenge()
		if err := f.Request(ctx, fmt.Sprintf("learner%d@example.org", i), ch, solve(t, ch), []byte("203.0.113.0/24")); err != nil {
			t.Fatal(err)
		}
	}
	if got := mailCount(t, r, 1) - before; got != reserveFirst {
		t.Errorf("one network took %d final links from the reserve", got)
	}
}

// WEB-01: the proof of work grows as the day's sign-up mails fill, and
// the bits in a challenge cannot be lowered.
func TestChallengeGrowsWithUse(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, bits := r.gate.ChallengeFor(ctx, []byte("198.51.100.0/24")); bits != ChallengeBits {
		t.Fatalf("a quiet day asks %d bits", bits)
	}
	for i := 0; i < budgetNew/2+2*powStep; i++ {
		if _, err := r.st.db.Exec(`INSERT INTO mail_log(address_id, at, verified) VALUES(0, ?, 0)`, r.now.Unix()-60); err != nil {
			t.Fatal(err)
		}
	}
	ch, bits := r.gate.ChallengeFor(ctx, []byte("198.51.100.0/24"))
	if bits != ChallengeBits+2 {
		t.Fatalf("a busy day asks %d bits", bits)
	}
	parts := strings.Split(ch, ".")
	lowered := parts[0] + "." + parts[1] + "." + parts[3]
	err := r.st.Tx(ctx, func(tx *sql.Tx) error { return r.gate.checkChallenge(tx, lowered, solve(t, lowered)) })
	if err == nil {
		t.Error("a challenge with its bits taken out was accepted")
	}
	err = r.st.Tx(ctx, func(tx *sql.Tx) error { return r.gate.checkChallenge(tx, ch, solve(t, ch)) })
	if err != nil {
		t.Errorf("the harder challenge, solved: %v", err)
	}
}
