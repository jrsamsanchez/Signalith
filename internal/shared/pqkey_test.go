// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package shared

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/secrets"
)

// A node key sealed to with both halves opens only with both: the
// hybrid KEM is in use, and a node key without its ML-KEM half, another
// server's, or one whose ML-KEM public key was swapped cannot open it.
func TestSealToNodeHybrid(t *testing.T) {
	n, err := NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(n.PQPublic()) != PQPubSize {
		t.Fatalf("ML-KEM public key is %d bytes", len(n.PQPublic()))
	}
	k, _ := NewClusterKey()
	sealed, err := SealToNode(n.Public(), n.PQPublic(), "n_4f2a", k.ID(), []byte(k.Text()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, sealPrefixPQ) {
		t.Fatalf("sealed %.3s, want %s", sealed, sealPrefixPQ)
	}
	plain, err := n.OpenFromNode("n_4f2a", k.ID(), sealed)
	if err != nil || string(plain) != k.Text() {
		t.Fatalf("open: %v", err)
	}
	other, _ := NewNodeKey()
	xOnly := &NodeKey{priv: n.priv}
	// An attacker's ML-KEM key with this server's X25519 key: the seal is
	// made, but this server cannot open it (nor can the attacker, without
	// the X25519 private key).
	swapped, err := SealToNode(n.Public(), other.PQPublic(), "n_4f2a", k.ID(), []byte(k.Text()))
	if err != nil {
		t.Fatal(err)
	}
	attacker := &NodeKey{priv: other.priv, pq: other.pq}
	for name, open := range map[string]func() ([]byte, error){
		"other node key":    func() ([]byte, error) { return other.OpenFromNode("n_4f2a", k.ID(), sealed) },
		"no ML-KEM half":    func() ([]byte, error) { return xOnly.OpenFromNode("n_4f2a", k.ID(), sealed) },
		"other node id":     func() ([]byte, error) { return n.OpenFromNode("n_9a00", k.ID(), sealed) },
		"other kid":         func() ([]byte, error) { return n.OpenFromNode("n_4f2a", "00000000", sealed) },
		"swapped, by us":    func() ([]byte, error) { return n.OpenFromNode("n_4f2a", k.ID(), swapped) },
		"swapped, by them":  func() ([]byte, error) { return attacker.OpenFromNode("n_4f2a", k.ID(), swapped) },
		"truncated":         func() ([]byte, error) { return n.OpenFromNode("n_4f2a", k.ID(), sealed[:100]) },
		"not base64":        func() ([]byte, error) { return n.OpenFromNode("n_4f2a", k.ID(), sealPrefixPQ+"***") },
		"empty after label": func() ([]byte, error) { return n.OpenFromNode("n_4f2a", k.ID(), sealPrefixPQ) },
		"changed": func() ([]byte, error) {
			return n.OpenFromNode("n_4f2a", k.ID(), sealed[:len(sealed)-4]+"AAAA")
		},
	} {
		if _, err := open(); !errors.Is(err, ErrNotForNode) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without an ML-KEM key (a server on an older version), X25519 as
	// before, which a node key with both halves still opens.
	old, err := SealToNode(n.Public(), nil, "n_4f2a", k.ID(), []byte(k.Text()))
	if err != nil || !strings.HasPrefix(old, sealPrefix) {
		t.Fatalf("X25519 seal %.3s, %v", old, err)
	}
	if p, err := n.OpenFromNode("n_4f2a", k.ID(), old); err != nil || string(p) != k.Text() {
		t.Errorf("X25519 seal: %v", err)
	}
	if _, err := SealToNode(n.Public(), []byte("short"), "n", "k", nil); err == nil {
		t.Error("sealed to a bad ML-KEM key")
	}
	if _, err := SealToNode([]byte("short"), n.PQPublic(), "n", "k", nil); err == nil {
		t.Error("sealed to a bad X25519 key")
	}
}

func TestParsePQPub(t *testing.T) {
	n, _ := NewNodeKey()
	if b, err := ParsePQPub(""); b != nil || err != nil {
		t.Errorf("empty: %v, %v", b, err)
	}
	if b, err := ParsePQPub(n.PQPublicText()); err != nil || string(b) != string(n.PQPublic()) {
		t.Errorf("valid: %v", err)
	}
	for _, bad := range []string{"***", base64.StdEncoding.EncodeToString(make([]byte, 32)), n.PublicText(),
		base64.StdEncoding.EncodeToString(append(n.PQPublic(), 0))} {
		if _, err := ParsePQPub(bad); err == nil {
			t.Errorf("%.20q passed", bad)
		}
	}
	// An encapsulation key whose coefficients are out of range (all ones)
	// is refused, as FIPS 203 asks.
	if _, err := ParsePQPub(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\xff", PQPubSize)))); err == nil {
		t.Error("an out-of-range ML-KEM key passed")
	}
}

// A server upgraded from a version before post-quantum sealing has only
// node.key: the node key reads without an ML-KEM half until NodeKey makes
// one, in a file of its own, which then reads the same every time.
func TestKeyStorePQUpgrade(t *testing.T) {
	state := t.TempDir()
	ks := KeyStore{Dir: state, Master: secrets.NewKeyring(state)}
	x, err := ks.nodeKeyX() // what an older version made
	if err != nil {
		t.Fatal(err)
	}
	n, err := ks.LoadNodeKey()
	if err != nil || n.PQPublic() != nil || n.Fingerprint() != x.Fingerprint() {
		t.Fatalf("before: %v, pq %v", err, n.PQPublic() != nil)
	}
	n, err = ks.NodeKey()
	if err != nil || n.PQPublic() == nil || n.Fingerprint() != x.Fingerprint() {
		t.Fatalf("after NodeKey: %v", err)
	}
	if _, err := os.Stat(NodePQKeyPath(state)); err != nil {
		t.Fatal(err)
	}
	again, err := ks.LoadNodeKey()
	if err != nil || again.PQPublicText() != n.PQPublicText() {
		t.Fatalf("read again: %v", err)
	}
	if again2, err := ks.NodeKey(); err != nil || again2.PQPublicText() != n.PQPublicText() {
		t.Fatalf("NodeKey again: %v", err)
	}
	// The file holds the key sealed under the master key, never in clear.
	data, _ := os.ReadFile(NodePQKeyPath(state))
	var f keyFile
	if err := json.Unmarshal(data, &f); err != nil || !strings.HasPrefix(f.Key, "enc:") || f.Public != n.PQPublicText() {
		t.Fatalf("key file = %s", data)
	}
	// A public key that does not match the private one is refused.
	f.Public = other(t).PQPublicText()
	bad, _ := json.Marshal(f)
	if err := os.WriteFile(NodePQKeyPath(state), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.LoadNodeKey(); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("mismatched public key: %v", err)
	}
	// "signalith secrets" reseals it under a new master key.
	out, n2, err := ResealNodePQKeyFile(data, func(s secrets.Stored) (string, error) {
		if s.Field != nodePQKeyField {
			t.Errorf("field %q", s.Field)
		}
		return "enc:v1:resealed", nil
	})
	if err != nil || n2 != 1 || !strings.Contains(string(out), "enc:v1:resealed") {
		t.Errorf("reseal: %d, %v", n2, err)
	}
}

func other(t *testing.T) *NodeKey {
	t.Helper()
	n, err := NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestListed(t *testing.T) {
	n := other(t)
	m := KeyringMember{NodePub: n.PublicText(), NodePQPub: n.PQPublicText()}
	for name, c := range map[string]struct {
		old  KeyringMember
		want bool
	}{
		"same":                  {m, true},
		"older version's entry": {KeyringMember{NodePub: m.NodePub}, false},
		"swapped ML-KEM key":    {KeyringMember{NodePub: m.NodePub, NodePQPub: other(t).PQPublicText()}, false},
		"other X25519 key":      {KeyringMember{NodePub: other(t).PublicText(), NodePQPub: m.NodePQPub}, false},
	} {
		if got := Listed(c.old, m); got != c.want {
			t.Errorf("%s: Listed = %v", name, got)
		}
	}
	// A node key without an ML-KEM half is listed by its X25519 key alone.
	if !Listed(KeyringMember{NodePub: m.NodePub}, KeyringMember{NodePub: m.NodePub}) {
		t.Error("an X25519-only entry is not listed")
	}
}

// A member lists its ML-KEM key in the keyring, and puts it back when an
// older version dropped it or someone changed it in OpenSearch, keeping
// how it joined.
func TestMemberListsPQKey(t *testing.T) {
	e := newEnv(t)
	a := e.server("siem-a", nil)
	a.holds.Store(true)
	a.step()
	a.wantMode(ModeMember)
	nk, err := (KeyStore{Dir: a.dir, Master: a.master}).LoadNodeKey()
	if err != nil || nk.PQPublic() == nil {
		t.Fatalf("node key: %v", err)
	}
	entry := func() KeyringMember {
		kr, _ := a.rt.Keyring().Get()
		return kr.Members["n_siem-a"]
	}
	if m := entry(); m.NodePQPub != nk.PQPublicText() || m.AddedBy != AddedByFounder {
		t.Fatalf("entry = %+v", m)
	}
	for name, pq := range map[string]string{"dropped": "", "changed": other(t).PQPublicText()} {
		if _, err := a.rt.Keyring().Mutate(context.Background(), "test", func(b *KeyringBody) error {
			m := b.Members["n_siem-a"]
			m.NodePQPub = pq
			b.Members["n_siem-a"] = m
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		a.step()
		if m := entry(); m.NodePQPub != nk.PQPublicText() || m.AddedBy != AddedByFounder {
			t.Errorf("%s: entry = %+v", name, m)
		}
	}
	mustContain(t, "log", a.logs.String(), "listed its post-quantum node key")
}
