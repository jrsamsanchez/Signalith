// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package shared

import (
	"github.com/jrsamsanchez/signalith/internal/store"
	"strings"
	"testing"
)

// A document signed with a key no keyring ever named, on a member that is
// not removed, is still a change outside Signalith: it is held only for a
// few cycles (a key change could explain it), then logged as tamper, an
// audit record.
func TestForgedKeyStillTamperAfterHold(t *testing.T) {
	e := newEnv(t)
	a := e.server("siem-a", nil)
	a.holds.Store(true)
	a.step()
	a.wantMode(ModeMember)

	k3, err := NewClusterKey()
	if err != nil {
		t.Fatal(err)
	}
	env, _ := clusterBody(t, e)
	e.putSigned(k3, ClusterDocID, "cluster", 1, env.Rev+1, env.Body, nil)
	a.step()
	if strings.Contains(a.logs.String(), "config.tamper") {
		t.Fatal("tamper logged in the first cycle, before a key change was ruled out")
	}
	for range settleWaits + 1 {
		a.step()
	}
	logs := a.logs.String()
	if !strings.Contains(logs, "config.tamper") || !strings.Contains(logs, `"audit":true`) {
		t.Fatalf("a document signed with an unknown key was never logged as tamper:\n%s", logs)
	}
	if n := strings.Count(logs, "config.tamper"); n != 1 {
		t.Errorf("tamper logged %d times, want once", n)
	}
}

// A held problem that goes away by the next cycles (the key was found) is
// never logged.
func TestSettleForgetsWhatWentAway(t *testing.T) {
	e := newEnv(t)
	h, logs := e.hub("siem-a")
	h.HoldKeyProblems()
	p := &Problem{Kind: ProblemTamper, Reason: "signed with an unknown key", unknownKID: "k9"}
	h.report("settings", p, store.Version{SeqNo: 1, PrimaryTerm: 1})
	h.fine("settings", 1)
	for range settleWaits + 1 {
		h.Settle(false)
	}
	if strings.Contains(logs.String(), "config.tamper") {
		t.Fatalf("a problem that went away was logged:\n%s", logs)
	}
	// One left while this server is removed is logged without an audit
	// record.
	q := &Problem{Kind: ProblemTamper, Reason: "deleted", ownDeleted: true}
	h.report("nodecfg:n_1", q, store.Version{SeqNo: 1, PrimaryTerm: 1})
	h.Settle(true)
	if l := logs.String(); strings.Contains(l, "config.tamper") || !strings.Contains(l, "was removed from the cluster") {
		t.Fatalf("a removed server's own deleted settings:\n%s", l)
	}
}

// A forged document rewritten every cycle keeps its count: each new
// version does not start the wait again, so it is still logged.
func TestForgedKeyRewrittenEveryCycleIsLogged(t *testing.T) {
	e := newEnv(t)
	h, logs := e.hub("siem-a")
	h.HoldKeyProblems()
	for seq := int64(1); seq <= 2*settleWaits+2; seq++ {
		p := &Problem{Kind: ProblemTamper, Reason: "signed with an unknown key", unknownKID: "k9"}
		h.report("settings", p, store.Version{SeqNo: seq, PrimaryTerm: 1})
		h.Settle(false)
	}
	n := strings.Count(logs.String(), "config.tamper")
	if n == 0 {
		t.Fatalf("a forged document rewritten every cycle was never logged:\n%s", logs)
	}
	if n < settleWaits+1 {
		t.Errorf("logged %d times; each version after the first wait should be logged", n)
	}
}
