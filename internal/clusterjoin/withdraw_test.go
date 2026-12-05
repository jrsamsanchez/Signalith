// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterjoin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/shared"
)

// STO3-08: a server whose join could not be finished on it takes its
// keyring entry back, proving it holds the token's secret and opened the
// bundle; nobody else can, and the same name joins again afterwards.
func TestWithdraw(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, tk := e.member("siem-a")
	view := securedView(t)
	var revoked []string
	d := Deps{RT: a, Tokens: tk, Version: "1.5.0", View: func() View { return view }, Now: e.clock,
		Withdrawn: func(_ context.Context, nodeID string) error {
			revoked = append(revoked, nodeID)
			return nil
		}}
	tok := e.issue(tk, nil).Token
	nk, req := joiner(t, tok, "siem-c")
	sealed, err := Answer(ctx, d, req)
	if err != nil {
		t.Fatalf("answer: %v (%s)", err, Reason(err))
	}
	b, err := Open(nk, req.NodeID, tok.ID, tok.Secret, sealed)
	if err != nil {
		t.Fatal(err)
	}
	listed := func(nodeID string) bool {
		kr, _ := a.Keyring().Get()
		_, ok := kr.Members[nodeID]
		return ok
	}
	if !listed(req.NodeID) {
		t.Fatal("the join did not list the server")
	}
	refused := func(what string, w *WithdrawRequest) {
		t.Helper()
		var r *RefusedError
		if err := Withdraw(ctx, d, w); !errors.As(err, &r) || err.Error() != Refused {
			t.Errorf("%s: %v (%s)", what, err, Reason(err))
		}
		if !listed(req.NodeID) {
			t.Fatalf("%s took the server out", what)
		}
	}

	// The token alone is not enough: the proof needs the cluster key the
	// bundle carried.
	w, _ := NewWithdraw(tok, req.NodeID, nk.Public(), b.KID, []byte("not the cluster key"))
	refused("a proof without the cluster key", w)
	// Nor another node key, another server's node id, or a key id this
	// server does not have.
	other, _ := shared.NewNodeKey()
	w, _ = NewWithdraw(tok, req.NodeID, other.Public(), b.KID, b.ClusterKey)
	refused("another node key", w)
	w, _ = NewWithdraw(tok, "n_siem-a", nk.Public(), b.KID, b.ClusterKey)
	refused("another server", w)
	w, _ = NewWithdraw(tok, req.NodeID, nk.Public(), "k_unknown", b.ClusterKey)
	refused("an unknown key id", w)
	if len(revoked) != 0 {
		t.Fatalf("revoked %v", revoked)
	}

	// The server itself: out of the keyring, not recorded as removed, its
	// certificates revoked, the token still used.
	w, _ = NewWithdraw(tok, req.NodeID, nk.Public(), b.KID, b.ClusterKey)
	if err := Withdraw(ctx, d, w); err != nil {
		t.Fatalf("withdraw: %v (%s)", err, Reason(err))
	}
	if listed(req.NodeID) || !listed(a.Self().NodeID) {
		t.Error("the keyring after the withdrawal is wrong")
	}
	if len(a.Removed()) != 0 {
		t.Errorf("recorded as removed: %+v", a.Removed())
	}
	if len(revoked) != 1 || revoked[0] != req.NodeID {
		t.Errorf("revoked %v", revoked)
	}
	if l := tk.List(); len(l) != 1 || l[0].State != "used" {
		t.Errorf("token after the withdrawal: %+v", l)
	}
	// Again: nothing to take back, and no error.
	w, _ = NewWithdraw(tok, req.NodeID, nk.Public(), b.KID, b.ClusterKey)
	if err := Withdraw(ctx, d, w); err != nil || len(revoked) != 1 {
		t.Errorf("second withdrawal: %v, revoked %v", err, revoked)
	}

	// The same server, with the same identity and name, joins again with
	// a new token: no clash with an orphan entry.
	tok2 := e.issue(tk, nil).Token
	nk2 := nk
	req2, err := NewRequest(tok2, req.NodeID, nk.Public(), nk.PQPublic())
	if err != nil {
		t.Fatal(err)
	}
	req2.Name, req2.Version, req2.OS, req2.Arch, req2.LevelMax = req.Name, req.Version, req.OS, req.Arch, req.LevelMax
	sealed, err = Answer(ctx, d, req2)
	if err != nil {
		t.Fatalf("join again: %v (%s)", err, Reason(err))
	}
	b2, err := Open(nk2, req2.NodeID, tok2.ID, tok2.Secret, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if b2.Servers != 2 {
		t.Errorf("the bundle counts %d servers, want 2", b2.Servers)
	}

	// A copy of the first withdrawal, replayed within the window after
	// the rejoin (same node id and key, old token): refused, and the
	// rejoined server stays listed with its certificates.
	replay, _ := NewWithdraw(tok, req.NodeID, nk.Public(), b.KID, b.ClusterKey)
	refused("the old withdrawal replayed after a rejoin", replay)
	if len(revoked) != 1 {
		t.Errorf("the replay revoked %v", revoked)
	}

	// Too late: a join is taken back only within WithdrawWithin.
	e.advance(WithdrawWithin + time.Minute)
	w, _ = NewWithdraw(tok2, req2.NodeID, nk2.Public(), b2.KID, b2.ClusterKey)
	var r *RefusedError
	if err := Withdraw(ctx, d, w); !errors.As(err, &r) {
		t.Errorf("late withdrawal: %v", err)
	}
	if !listed(req2.NodeID) {
		t.Error("a late withdrawal took the server out")
	}

	// A token no join used cannot take anything back.
	tok3 := e.issue(tk, nil).Token
	w, _ = NewWithdraw(tok3, req2.NodeID, nk2.Public(), b2.KID, b2.ClusterKey)
	if err := Withdraw(ctx, d, w); !errors.As(err, &r) || !errors.Is(err, ErrTokenUsed) {
		t.Errorf("unused token: %v", err)
	}
}

// A server that came in another way than a join token is never taken out
// by a withdrawal.
func TestWithdrawOnlyJoined(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.member("siem-a")
	nk, _ := shared.NewNodeKey()
	if _, err := a.Keyring().Mutate(ctx, "test", func(b *shared.KeyringBody) error {
		b.Members["n_siem-d"] = shared.KeyringMember{Name: "siem-d", NodePub: nk.PublicText(), AddedBy: shared.AddedByApproval}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.WithdrawJoin(ctx, "n_siem-d", nk.PublicText(), "t_any"); !errors.Is(err, shared.ErrNotWithdrawn) {
		t.Errorf("approved server: %v", err)
	}
	// Nor a joined server whose entry predates AddedWith.
	if _, err := a.Keyring().Mutate(ctx, "test", func(b *shared.KeyringBody) error {
		b.Members["n_siem-e"] = shared.KeyringMember{Name: "siem-e", NodePub: nk.PublicText(), AddedBy: shared.AddedByJoin}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.WithdrawJoin(ctx, "n_siem-e", nk.PublicText(), ""); !errors.Is(err, shared.ErrNotWithdrawn) {
		t.Errorf("joined before AddedWith, no token: %v", err)
	}
	if _, err := a.WithdrawJoin(ctx, "n_siem-e", nk.PublicText(), "t_any"); !errors.Is(err, shared.ErrNotWithdrawn) {
		t.Errorf("joined before AddedWith: %v", err)
	}
	if found, err := a.WithdrawJoin(ctx, "n_none", nk.PublicText(), "t_any"); found || err != nil {
		t.Errorf("unlisted server: %v %v", found, err)
	}
}
