// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

// softKey is a software authenticator: a P-256 key with a credential ID,
// enough to sign assertions the way a browser hands them over.
type softKey struct {
	id  []byte
	key *ecdsa.PrivateKey
}

func newSoftKey(t *testing.T, id string) *softKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &softKey{id: []byte(id), key: k}
}

// store saves the key as an owner passkey with the given signature count.
func (s *softKey) store(t *testing.T, st *Store, name string, count uint32) {
	t.Helper()
	pub, err := s.key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	raw := pub.Bytes() // 0x04 || X || Y
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         1, XCoord: raw[1:33], YCoord: raw[33:65],
	})
	if err != nil {
		t.Fatal(err)
	}
	cred := webauthn.Credential{ID: s.id, PublicKey: cose, Authenticator: webauthn.Authenticator{SignCount: count}}
	b, _ := json.Marshal(cred)
	if _, err := st.db.Exec(`INSERT INTO passkeys(id, name, cred, created) VALUES(?, ?, ?, 0)`, s.id, name, b); err != nil {
		t.Fatal(err)
	}
}

// assert signs an assertion for the challenge in opts. A forged one
// carries a signature over different data.
func (s *softKey) assert(t *testing.T, opts any, origin, rpID string, uv bool, count uint32, forge bool) []byte {
	t.Helper()
	o := opts.(protocol.PublicKeyCredentialRequestOptions)
	cdj, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": o.Challenge.String(), "origin": origin, "crossOrigin": false})
	rp := sha256.Sum256([]byte(rpID))
	flags := byte(0x01) // user present
	if uv {
		flags |= 0x04
	}
	ad := append(append(rp[:], flags), binary.BigEndian.AppendUint32(nil, count)...)
	ch := sha256.Sum256(cdj)
	signed := append(append([]byte{}, ad...), ch[:]...)
	if forge {
		signed = append(signed, 'x')
	}
	h := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	e := base64.RawURLEncoding.EncodeToString
	b, _ := json.Marshal(map[string]any{
		"id": e(s.id), "rawId": e(s.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": e(cdj), "authenticatorData": e(ad), "signature": e(sig), "userHandle": e([]byte("signalith-learn-owner"))},
	})
	return b
}

func countFails(t *testing.T, st *Store) int {
	t.Helper()
	var n int
	st.db.QueryRow(`SELECT count(*) FROM owner_fails`).Scan(&n)
	return n
}

// The owner lockout counts only validly signed failures, each challenge
// once; a counter going backwards is refused and alerts; only the pinned
// credential is the hardware key (L1, L2, G-09).
func TestOwnerAssertionsWithASoftwareAuthenticator(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	const origin, rpID = "https://learn.example", "learn.example"
	o := &Owner{Store: r.st, Keys: r.keys, RPID: rpID, Origin: origin}
	hw := newSoftKey(t, "hardware-key-1")
	phone := newSoftKey(t, "phone-passkey-1")
	hw.store(t, r.st, "YubiKey", 5)
	phone.store(t, r.st, "Phone", 0)
	if err := r.st.SetState(ctx, "hardware_cred", hw.id); err != nil {
		t.Fatal(err)
	}
	begin := func() (any, string) {
		t.Helper()
		opts, tok, err := o.BeginAssert(ctx, "signin")
		if err != nil {
			t.Fatal(err)
		}
		return opts, tok
	}

	// A good assertion from the hardware key passes and is the hardware key.
	opts, tok := begin()
	ok, err := o.FinishAssert(ctx, "signin", tok, hw.assert(t, opts, origin, rpID, true, 6, false))
	if err != nil || !ok {
		t.Fatalf("hardware key: hardware=%v err=%v", ok, err)
	}
	// The phone's passkey passes but is not the hardware key.
	opts, tok = begin()
	ok, err = o.FinishAssert(ctx, "signin", tok, phone.assert(t, opts, origin, rpID, true, 0, false))
	if err != nil || ok {
		t.Fatalf("phone passkey: hardware=%v err=%v", ok, err)
	}

	// A forged signature is refused and does not count: anyone can try it.
	opts, tok = begin()
	if _, err := o.FinishAssert(ctx, "signin", tok, hw.assert(t, opts, origin, rpID, true, 7, true)); err == nil {
		t.Fatal("forged assertion accepted")
	}
	if n := countFails(t, r.st); n != 0 {
		t.Fatalf("a forged assertion counted towards the lockout (%d)", n)
	}

	// A validly signed assertion without user verification counts, once.
	opts, tok = begin()
	noUV := phone.assert(t, opts, origin, rpID, false, 0, false)
	if _, err := o.FinishAssert(ctx, "signin", tok, noUV); err == nil {
		t.Fatal("assertion without user verification accepted")
	}
	if n := countFails(t, r.st); n != 1 {
		t.Fatalf("signed assertion without UV counted %d times; want 1", n)
	}
	o.FinishAssert(ctx, "signin", tok, noUV) // replayed
	if n := countFails(t, r.st); n != 1 {
		t.Fatalf("a replayed assertion ran up the lockout to %d", n)
	}

	// A counter that goes backwards is refused, alerts, and saves nothing.
	opts, tok = begin()
	if _, err := o.FinishAssert(ctx, "signin", tok, hw.assert(t, opts, origin, rpID, true, 3, false)); err == nil {
		t.Fatal("cloned key accepted")
	}
	var alerts int
	r.st.db.QueryRow(`SELECT count(*) FROM events WHERE kind = 'passkey.clone'`).Scan(&alerts)
	if alerts != 1 {
		t.Fatalf("clone warning made %d alerts; want 1", alerts)
	}
	creds, names, _ := o.Passkeys(ctx)
	for i, c := range creds {
		if names[i] == "YubiKey" && c.Authenticator.SignCount != 6 {
			t.Fatalf("stored counter is %d after a clone warning; want 6", c.Authenticator.SignCount)
		}
	}

	// A key nobody registered is refused.
	stranger := newSoftKey(t, "stranger")
	opts, tok = begin()
	if _, err := o.FinishAssert(ctx, "signin", tok, stranger.assert(t, opts, origin, rpID, true, 1, false)); err == nil {
		t.Fatal("unknown credential accepted")
	}
	// The hardware key cannot be removed from the owner page.
	phone2 := newSoftKey(t, "phone-passkey-2")
	phone2.store(t, r.st, "Tablet", 0)
	if err := o.RemovePasskey(ctx, hw.id); err == nil || !strings.Contains(err.Error(), "hardware key") {
		t.Fatalf("removing the hardware key: %v", err)
	}
	if err := o.RemovePasskey(ctx, phone2.id); err != nil {
		t.Fatalf("removing a third passkey: %v", err)
	}
	if err := o.RemovePasskey(ctx, phone.id); err == nil {
		t.Fatal("went below two passkeys")
	}
}
