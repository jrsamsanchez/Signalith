// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package shared

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"
)

// Removing a server takes it out of the keyring, so no rotation hands it
// a new key, and records it in the cluster document's removed list, so a
// copy of it that still runs with the cluster key does not add itself
// back. Rotating the key afterwards (the default) is what makes its copy
// of the key useless.

// RemovedServer is a server removed from the cluster.
type RemovedServer struct {
	NodeID string    `json:"node_id"`
	Name   string    `json:"name"`
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	// Fingerprint is its node key's, as the keyring had it.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Rotated is true once a key rotation followed its removal: its copy
	// of the cluster key opens nothing new.
	Rotated bool `json:"rotated,omitempty"`
	// During is the id of the key a rotation in progress when it was
	// removed moved to, when that rotation had made it a copy: it may have
	// picked that key up, so only a later rotation rotates it away.
	During string `json:"during,omitempty"`
}

// removedKept bounds the removed list.
const removedKept = 50

// ErrLastMember is a removal of the only member of the keyring.
var ErrLastMember = errors.New("a cluster's last server cannot be removed")

// RemoveMember removes the server nodeID (named name, for a server the
// keyring does not list) from the keyring and records it as removed, for
// the user by.
func (rt *Runtime) RemoveMember(ctx context.Context, nodeID, name, by string) (RemovedServer, error) {
	if err := rt.Writable(); err != nil {
		return RemovedServer{}, err
	}
	rec := RemovedServer{NodeID: nodeID, Name: name, At: rt.clock.Now().UTC(), By: by}
	_, err := rt.Keyring().Mutate(ctx, "signalith", func(b *KeyringBody) error {
		rec.During = ""
		m, ok := b.Members[nodeID]
		if ok {
			if len(b.Members) == 1 {
				return ErrLastMember
			}
			rec.Name, rec.Fingerprint = cmp.Or(m.Name, rec.Name), m.Fingerprint
			delete(b.Members, nodeID)
		}
		during, err := b.dropCopies(nodeID)
		rec.During = during
		return err
	})
	if err != nil {
		return RemovedServer{}, err
	}
	rec.Name = cmp.Or(rec.Name, nodeID)
	if _, err := rt.Cluster().Mutate(ctx, "signalith", func(b *ClusterBody) error {
		out := make([]RemovedServer, 0, len(b.Removed)+1)
		for _, r := range b.Removed {
			if r.NodeID != nodeID {
				out = append(out, r)
			}
		}
		out = append(out, rec)
		if len(out) > removedKept {
			out = out[len(out)-removedKept:]
		}
		b.Removed = out
		return nil
	}); err != nil {
		return rec, fmt.Errorf("%s left the keyring, but the list of removed servers could not be written: %w", rec.Name, err)
	}
	rt.log.Info("removed a server from the cluster", "audit", true, "by", by, "server", rec.Name, "node_id", nodeID)
	return rec, nil
}

// dropCopies takes the copies of a key rotation, in progress or kept
// for catching up, away from the server nodeID. during is the id of the
// key the rotation in progress had made it a copy of, "" for none: it may
// have picked that up.
func (b *KeyringBody) dropCopies(nodeID string) (during string, err error) {
	if n, err := b.Rotation(); err == nil && n != nil {
		if _, had := n.Copies[nodeID]; had {
			during = n.KID
		}
		delete(n.Copies, nodeID)
		if err := b.setRotation(n); err != nil {
			return "", err
		}
	}
	if b.CatchUp != nil {
		delete(b.CatchUp.Copies, nodeID)
	}
	return during, nil
}

// ErrNotWithdrawn refuses to take a server back out of the keyring for
// a join that failed: the keyring lists it with another node key, or it
// did not come in with a join token.
var ErrNotWithdrawn = errors.New("the keyring lists this server with another node key, or not as joined with this token")

// WithdrawJoin takes the server nodeID, with the node key nodePub
// (base64, as the keyring keeps it), back out of the keyring when its
// join with a token was not finished on it (signalith join's checks
// failed before it wrote anything): only an entry a join added. It is
// not recorded as removed, since it never ran as a member: it may join
// again with a new token. found is false when the keyring does not list
// it (nothing to take back). tokenID is the join token the withdrawal
// names: only the entry that token's join added is taken back, so an
// old withdrawal replayed after the server joined again with a new token
// (same node id and key) is refused.
func (rt *Runtime) WithdrawJoin(ctx context.Context, nodeID, nodePub, tokenID string) (found bool, err error) {
	if err := rt.Writable(); err != nil {
		return false, err
	}
	errAbsent := errors.New("not listed")
	_, err = rt.Keyring().Mutate(ctx, "signalith", func(b *KeyringBody) error {
		m, ok := b.Members[nodeID]
		switch {
		case !ok:
			return errAbsent
		case m.AddedBy != AddedByJoin || m.AddedWith == "" || tokenID == "" ||
			subtle.ConstantTimeCompare([]byte(m.AddedWith), []byte(tokenID)) != 1 ||
			subtle.ConstantTimeCompare([]byte(m.NodePub), []byte(nodePub)) != 1:
			return ErrNotWithdrawn
		case len(b.Members) == 1:
			return ErrLastMember
		}
		delete(b.Members, nodeID)
		_, err := b.dropCopies(nodeID)
		return err
	})
	if errors.Is(err, errAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rt.log.Info("took a server back out of the keyring: its join with a token was not finished", "audit", true, "node_id", nodeID)
	return true, nil
}

// MarkRotated records that the key rotation to the key kid followed the
// removal of the servers nodeIDs. A server removed while that rotation
// was in progress, with a copy of kid, is not marked: it returns those,
// which need another rotation.
func (rt *Runtime) MarkRotated(ctx context.Context, kid string, nodeIDs ...string) ([]string, error) {
	var left []string
	_, err := rt.Cluster().Mutate(ctx, "signalith", func(b *ClusterBody) error {
		left = nil
		for i := range b.Removed {
			for _, id := range nodeIDs {
				switch {
				case b.Removed[i].NodeID != id:
				case b.Removed[i].During == kid:
					left = append(left, id)
				default:
					b.Removed[i].Rotated = true
				}
			}
		}
		return nil
	})
	return left, err
}

// MarkAllRotated records that the key rotation to the key kid followed
// every removal so far, but those made while it was in progress (see
// MarkRotated).
func (rt *Runtime) MarkAllRotated(ctx context.Context, kid string) error {
	b, ok := rt.Cluster().Get()
	if !ok {
		return nil
	}
	var ids []string
	for _, r := range b.Removed {
		if !r.Rotated {
			ids = append(ids, r.NodeID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := rt.MarkRotated(ctx, kid, ids...)
	return err
}

// Removed lists the servers removed from the cluster, newest last.
func (rt *Runtime) Removed() []RemovedServer {
	b, ok := rt.Cluster().Get()
	if !ok {
		return nil
	}
	return b.Removed
}

// RemovedSelf reports whether this server was removed from the cluster.
func (rt *Runtime) RemovedSelf() bool {
	_, ok := rt.removedSelf()
	return ok
}

func (rt *Runtime) removedSelf() (RemovedServer, bool) {
	for _, r := range rt.Removed() {
		if r.NodeID == rt.opts.Self.NodeID {
			return r, true
		}
	}
	return RemovedServer{}, false
}

// ForgetRemoved takes the server nodeID off the removed list, for a
// server given the cluster key again on purpose (signalith cluster
// import-key).
func (rt *Runtime) ForgetRemoved(ctx context.Context, nodeID string) error {
	b, ok := rt.Cluster().Get()
	if !ok {
		return nil
	}
	found := false
	for _, r := range b.Removed {
		found = found || r.NodeID == nodeID
	}
	if !found {
		return nil
	}
	_, err := rt.Cluster().Mutate(ctx, "signalith", func(b *ClusterBody) error {
		out := b.Removed[:0]
		for _, r := range b.Removed {
			if r.NodeID != nodeID {
				out = append(out, r)
			}
		}
		b.Removed = out
		return nil
	})
	return err
}
