// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package shared

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/securefile"
)

// Post-quantum node keys. Besides its X25519 pair, each server has an
// ML-KEM-768 pair (FIPS 203). Values sealed to a server whose keyring
// entry carries the ML-KEM public key use HPKE (RFC 9180) with the hybrid
// KEM MLKEM768-X25519, HKDF-SHA256 and AES-256-GCM: opening one takes
// both private keys, so a copy of OpenSearch's data kept today cannot be
// opened later by breaking X25519 with a quantum computer. The X25519
// half is the key whose fingerprint people approve, so a value sealed
// this way is never weaker than one sealed with X25519 alone, even if the
// ML-KEM public key it used was changed in OpenSearch. A server whose
// entry has no ML-KEM key (one on an older version) still gets X25519
// sealing.

// PQPubSize is the size of an ML-KEM-768 encapsulation key.
const PQPubSize = mlkem.EncapsulationKeySize768

// Key file and master-key field of the ML-KEM half of the node key: a
// file of its own, so an older version that reads node.key is unaffected.
const (
	nodePQKeyField = "cluster.node_pq_key"
	nodePQKeyName  = "node-pq.key"
)

// NodePQKeyPath is where the ML-KEM half of the node key is kept in the
// state folder.
func NodePQKeyPath(stateDir string) string { return filepath.Join(stateDir, keysDir, nodePQKeyName) }

// sealPrefixPQ starts a value sealed to a node key with the hybrid KEM.
const sealPrefixPQ = "n2:"

// HPKE suite of hybrid sealing.
var (
	pqKDF  = hpke.HKDFSHA256()
	pqAEAD = hpke.AES256GCM()
)

// PQPublic returns the ML-KEM-768 public key, nil when this node key has
// none.
func (n *NodeKey) PQPublic() []byte {
	if n.pq == nil {
		return nil
	}
	return n.pq.EncapsulationKey().Bytes()
}

// PQPublicText returns the ML-KEM-768 public key in base64, as the
// keyring holds it; empty when there is none.
func (n *NodeKey) PQPublicText() string {
	if n.pq == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(n.PQPublic())
}

// HybridPrivate returns the HPKE private key of the hybrid KEM, for
// opening a value sealed to this server with both halves; false when the
// node key has no ML-KEM half.
func (n *NodeKey) HybridPrivate() (hpke.PrivateKey, bool) {
	if n.pq == nil {
		return nil, false
	}
	k, err := hpke.NewHybridPrivateKey(n.pq, n.priv)
	if err != nil {
		return nil, false
	}
	return k, true
}

// HybridPublic returns the HPKE public key of the hybrid KEM made of the
// X25519 public key pub and the ML-KEM-768 public key pqPub.
func HybridPublic(pub, pqPub []byte) (hpke.PublicKey, error) {
	x, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("not a node key: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(pqPub)
	if err != nil {
		return nil, fmt.Errorf("not a post-quantum node key: %w", err)
	}
	return hpke.NewHybridPublicKey(ek, x)
}

// ParsePQPub decodes a keyring's or pending document's base64 ML-KEM
// public key: nil for an empty one (a server on an older version), an
// error for one that is not an ML-KEM-768 encapsulation key.
func ParsePQPub(text string) ([]byte, error) {
	if text == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(b) != PQPubSize {
		return nil, errors.New("the post-quantum node key is not one")
	}
	if _, err := mlkem.NewEncapsulationKey768(b); err != nil {
		return nil, errors.New("the post-quantum node key is not one")
	}
	return b, nil
}

// sealInfo is the HPKE info of a value sealed to node nodeID for key id
// kid: the scheme, node and key, each on its own, so it reads one way.
func sealInfo(nodeID, kid string) []byte {
	return []byte("signalith seal-to-node v2\x00" + nodeID + "\x00" + kid)
}

// sealToNodePQ seals plain with the hybrid KEM.
func sealToNodePQ(pub, pqPub []byte, nodeID, kid string, plain []byte) (string, error) {
	pk, err := HybridPublic(pub, pqPub)
	if err != nil {
		return "", err
	}
	out, err := hpke.Seal(pk, pqKDF, pqAEAD, sealInfo(nodeID, kid), plain)
	if err != nil {
		return "", err
	}
	return sealPrefixPQ + base64.RawURLEncoding.EncodeToString(out), nil
}

// openFromNodePQ opens a value sealToNodePQ sealed to this server.
func (n *NodeKey) openFromNodePQ(nodeID, kid, rest string) ([]byte, error) {
	k, ok := n.HybridPrivate()
	if !ok {
		return nil, ErrNotForNode
	}
	blob, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return nil, ErrNotForNode
	}
	plain, err := hpke.Open(k, pqKDF, pqAEAD, sealInfo(nodeID, kid), blob)
	if err != nil {
		return nil, ErrNotForNode
	}
	return plain, nil
}

// pqKeyFile reads or, when make is true and there is none, makes the
// ML-KEM half of the node key.
func (s KeyStore) pqKey(make bool) (*mlkem.DecapsulationKey768, error) {
	path := NodePQKeyPath(s.Dir)
	var f keyFile
	err := readJSON(path, &f)
	if errors.Is(err, fs.ErrNotExist) && make {
		return s.makePQKey()
	}
	if err != nil {
		return nil, err
	}
	plain, err := s.Master.Open(nodePQKeyField, f.Key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w (%s)", path, err, pqRemake)
	}
	seed, err := base64.StdEncoding.DecodeString(plain)
	if err != nil {
		return nil, fmt.Errorf("%s: the post-quantum node key is damaged (%s)", path, pqRemake)
	}
	defer clear(seed)
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, fmt.Errorf("%s: the post-quantum node key is damaged (%s)", path, pqRemake)
	}
	if f.Public != "" && f.Public != base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()) {
		return nil, fmt.Errorf("%s: the post-quantum node key does not match its public key (%s)", path, pqRemake)
	}
	return dk, nil
}

// makePQKey makes the ML-KEM half of the node key and keeps it, or reads
// the one another process made at the same moment.
func (s KeyStore) makePQKey() (*mlkem.DecapsulationKey768, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	seed := dk.Bytes()
	defer clear(seed)
	sealed, err := s.Master.Seal(nodePQKeyField, base64.StdEncoding.EncodeToString(seed))
	if err != nil {
		return nil, err
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	data, err := json.MarshalIndent(keyFile{Format: 1, Public: pub, Key: sealed, Created: time.Now().UTC()}, "", "  ")
	if err != nil {
		return nil, err
	}
	path := NodePQKeyPath(s.Dir)
	if err := securefile.MkdirPrivate(filepath.Dir(path)); err != nil {
		return nil, err
	}
	p, err := securefile.PreparePrivate(path, append(data, '\n'))
	if err != nil {
		return nil, err
	}
	if err := p.CommitNew(); errors.Is(err, fs.ErrExist) {
		return s.pqKey(false)
	} else if err != nil {
		return nil, err
	}
	// Made by a command run as root (re-key, join) on a server whose
	// state folder belongs to the service's account: the service must
	// read it, as it does node.key.
	ownLikeNodeKey(path, NodeKeyPath(s.Dir))
	return dk, nil
}

// pqRemake says what to do about a post-quantum node key that cannot be
// read.
const pqRemake = "delete it and start Signalith again: it makes a new one and lists it in the cluster's keyring by itself; " +
	"a copy of the cluster key sealed to the old one can no longer be opened, so give this server the key again if it asks"

// ResealNodePQKeyFile passes the ML-KEM half of the node key in the text
// of keys/node-pq.key through fn, for "signalith secrets".
func ResealNodePQKeyFile(data []byte, fn secrets.Reseal) ([]byte, int, error) {
	return resealKeyFile(data, fn, func(keyFile) string { return nodePQKeyField },
		func(keyFile) string { return "post-quantum node key" })
}

// samePQ reports whether a keyring or pending entry's ML-KEM public key
// text is this one, ignoring spaces around it.
func samePQ(a, b string) bool { return strings.TrimSpace(a) == strings.TrimSpace(b) }
