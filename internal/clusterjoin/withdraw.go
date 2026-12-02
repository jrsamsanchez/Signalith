// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterjoin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jrsamsanchez/signalith/internal/shared"
)

// A joining server that got its bundle but cannot finish the join
// (signalith join's checks from its machine failed, or writing its files
// did) takes back what the join added to the cluster: its entry in the
// keyring. POST /api/cluster/join/withdraw proves, like the join, that it
// holds the token's secret, and also that it opened the bundle: the proof
// is keyed with the secret and the cluster key the bundle carried, which
// only the server holding the node key the bundle was sealed to (or a
// member) has. Someone who only saw the token cannot take a server out.

// WithdrawWithin is how long after a join its server may take it back.
const WithdrawWithin = 30 * time.Minute

// WithdrawRequest is the body of POST /api/cluster/join/withdraw. Binary
// values are base64url without padding.
type WithdrawRequest struct {
	TokenID string `json:"token_id"`
	NodeID  string `json:"node_id"`
	NodePub string `json:"node_pub"`
	// KID is the id of the cluster key the bundle carried.
	KID   string `json:"kid"`
	Nonce string `json:"nonce"`
	Proof string `json:"proof"`
}

// withdrawKey is the key of a withdrawal's proof: the token's secret and
// the cluster key, hashed together. The secret has a fixed size, so the
// two read one way only.
func withdrawKey(secret, clusterKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte("signalith join withdraw|"))
	h.Write(secret)
	h.Write(clusterKey)
	return h.Sum(nil)
}

// WithdrawProof is HMAC-SHA256(withdrawKey, "withdraw|"|id|nonce|nodePub).
func WithdrawProof(secret, clusterKey []byte, id string, nonce, nodePub []byte) []byte {
	k := withdrawKey(secret, clusterKey)
	defer clear(k)
	m := hmac.New(sha256.New, k)
	m.Write([]byte("withdraw|"))
	m.Write([]byte(id))
	m.Write([]byte("|"))
	m.Write(nonce)
	m.Write([]byte("|"))
	m.Write(nodePub)
	return m.Sum(nil)
}

// CheckWithdrawProof reports, in constant time, whether proof is the
// withdrawal proof for these values. Values of the wrong size never pass.
func CheckWithdrawProof(secret, clusterKey []byte, id string, nonce, nodePub, proof []byte) bool {
	if len(secret) != SecretSize || len(clusterKey) == 0 || !ValidID(id) || len(nonce) != NonceSize || len(nodePub) != NodePubSize {
		return false
	}
	return hmac.Equal(WithdrawProof(secret, clusterKey, id, nonce, nodePub), proof)
}

// NewWithdraw returns the withdrawal of the join with token t by the
// server nodeID, with node public key nodePub, which got the cluster key
// clusterKey (id kid) in its bundle.
func NewWithdraw(t Token, nodeID string, nodePub []byte, kid string, clusterKey []byte) (*WithdrawRequest, error) {
	nonce, err := NewNonce()
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.EncodeToString
	return &WithdrawRequest{TokenID: t.ID, NodeID: nodeID, NodePub: enc(nodePub), KID: kid, Nonce: enc(nonce),
		Proof: enc(WithdrawProof(t.Secret, clusterKey, t.ID, nonce, nodePub))}, nil
}

// check checks a withdrawal's format and returns its binary values.
func (r *WithdrawRequest) check() (Parsed, error) {
	var p Parsed
	if !ValidID(r.TokenID) {
		return p, errors.New("the token id is not one")
	}
	if !validNodeID(r.NodeID) {
		return p, errors.New("the node id is not one")
	}
	if r.KID == "" || len(r.KID) > 128 {
		return p, errors.New("the key id is not one")
	}
	dec := base64.RawURLEncoding.DecodeString
	var err error
	if p.Nonce, err = dec(r.Nonce); err != nil || len(p.Nonce) != NonceSize {
		return p, errors.New("the nonce is not 32 bytes")
	}
	if p.Proof, err = dec(r.Proof); err != nil || len(p.Proof) != 32 {
		return p, errors.New("the proof is not 32 bytes")
	}
	if p.NodePub, err = dec(r.NodePub); err != nil || len(p.NodePub) != NodePubSize {
		return p, errors.New("the node key is not 32 bytes")
	}
	return p, nil
}

// Withdraw takes back the join req names: once the proof matches a token
// a join used within WithdrawWithin, by that server, it takes the server
// out of the keyring again (shared.Runtime.WithdrawJoin) and runs
// d.Withdrawn. The token stays used. Its errors are *RefusedError
// (answer Refused) or ErrUnavailable; Reason gives the log the real one.
// A server the keyring no longer lists is no error.
func Withdraw(ctx context.Context, d Deps, req *WithdrawRequest) error {
	if err := d.RT.Writable(); err != nil {
		return &unavailable{err}
	}
	p, err := req.check()
	if err != nil {
		return &RefusedError{Reason: err}
	}
	c, err := d.Tokens.Spent(ctx, req.TokenID)
	switch {
	case errors.Is(err, ErrTokenUnknown), errors.Is(err, ErrTokenUsed):
		return &RefusedError{Reason: err}
	case err != nil:
		return &unavailable{err}
	}
	defer c.Clear()
	used := c.Body.UsedBy
	if used.NodeID != req.NodeID {
		return &RefusedError{Reason: errors.New("another server used the join token")}
	}
	if d.now().Sub(used.At) > WithdrawWithin {
		return &RefusedError{Reason: fmt.Errorf("the join was more than %d minutes ago", int(WithdrawWithin/time.Minute))}
	}
	k := d.RT.Hub().Keys().Get(req.KID)
	if k == nil {
		return &RefusedError{Reason: errors.New("the cluster key it names is not one this server has")}
	}
	raw, err := base64.StdEncoding.DecodeString(k.Text())
	if err != nil {
		return &unavailable{err}
	}
	defer clear(raw)
	if !CheckWithdrawProof(c.Secret, raw, req.TokenID, p.Nonce, p.NodePub, p.Proof) {
		return &RefusedError{Reason: ErrProof}
	}
	found, err := d.RT.WithdrawJoin(ctx, req.NodeID, base64.StdEncoding.EncodeToString(p.NodePub), req.TokenID)
	switch {
	case errors.Is(err, shared.ErrNotWithdrawn), errors.Is(err, shared.ErrLastMember):
		return &RefusedError{Reason: err}
	case err != nil:
		return &unavailable{err}
	}
	if found && d.Withdrawn != nil {
		if err := d.Withdrawn(ctx, req.NodeID); err != nil {
			d.log().Warn("a join was taken back, but what it issued the server could not all be revoked", "node_id", req.NodeID, "err", err)
		}
	}
	d.log().Info("cluster.join withdrawn: a server that could not finish its join was taken back out of the cluster", "audit", true,
		"token", req.TokenID, "node_id", req.NodeID, "name", used.Name, "listed", found)
	return nil
}
