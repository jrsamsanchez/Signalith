// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Keys are the service's secrets. They are made once, by `learnsvc
// init-keys` as root on first boot, and handed to the service as systemd
// encrypted credentials; none is ever in the database or a log.
type Keys struct {
	Lookup [32]byte // HMAC key: an address's lookup value
	Email  [32]byte // AES-256-GCM key: the stored address
	Token  [32]byte // HMAC key: one-time links, sessions, challenges
	Pass   ed25519.PrivateKey
}

// KeyFiles are the credential names, one file each.
var KeyFiles = []string{"lookup.key", "email.key", "token.key", "pass.key"}

// GenerateKeys writes fresh keys into dir, refusing to overwrite any.
func GenerateKeys(dir string) error {
	for _, f := range KeyFiles {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return fmt.Errorf("learnsvc: %s already exists; keys are never replaced in place", f)
		}
	}
	for _, f := range KeyFiles {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		p := filepath.Join(dir, f)
		fh, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = fh.WriteString(hex.EncodeToString(b) + "\n")
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// LoadKeys reads the keys from dir (the service's $CREDENTIALS_DIRECTORY).
func LoadKeys(dir string) (*Keys, error) {
	read := func(name string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		v, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(v) != 32 {
			return nil, fmt.Errorf("learnsvc: %s is not 32 bytes of hex", name)
		}
		return v, nil
	}
	k := &Keys{}
	for i, dst := range [][]byte{k.Lookup[:], k.Email[:], k.Token[:]} {
		v, err := read(KeyFiles[i])
		if err != nil {
			return nil, err
		}
		copy(dst, v)
	}
	seed, err := read("pass.key")
	if err != nil {
		return nil, err
	}
	k.Pass = ed25519.NewKeyFromSeed(seed)
	return k, nil
}

func mac(key []byte, parts ...string) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s|", len(p), p)
	}
	return h.Sum(nil)
}

// LookupOf is an address's lookup value: equal addresses, equal values,
// and nothing that turns back into the address without the key.
// The lookup ignores case: one row per mailbox, whatever case is typed.
func (k *Keys) LookupOf(addr string) []byte {
	return mac(k.Lookup[:], "address", strings.ToLower(addr))
}

// TokenHash is what is stored for a one-time token of a kind.
func (k *Keys) TokenHash(kind, token string) []byte { return mac(k.Token[:], "token", kind, token) }

// SealEmail encrypts an address, bound to its lookup value.
func (k *Keys) SealEmail(addr string, lookup []byte) ([]byte, error) {
	g, err := k.gcm()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, []byte(addr), lookup), nil
}

// OpenEmail decrypts an address sealed with SealEmail.
func (k *Keys) OpenEmail(enc, lookup []byte) (string, error) {
	g, err := k.gcm()
	if err != nil {
		return "", err
	}
	if len(enc) < g.NonceSize() {
		return "", errors.New("learnsvc: sealed address too short")
	}
	b, err := g.Open(nil, enc[:g.NonceSize()], enc[g.NonceSize():], lookup)
	return string(b), err
}

// SealSecret encrypts a value kept in the database, such as a queued
// link or the mail password, under the address key with a label.
func (k *Keys) SealSecret(label string, v []byte) ([]byte, error) {
	return k.SealEmail(string(v), []byte("secret:"+label))
}

// OpenSecret decrypts a value sealed with SealSecret.
func (k *Keys) OpenSecret(label string, enc []byte) ([]byte, error) {
	s, err := k.OpenEmail(enc, []byte("secret:"+label))
	return []byte(s), err
}

func (k *Keys) gcm() (cipher.AEAD, error) {
	b, err := aes.NewCipher(k.Email[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// NewToken returns 256 random bits, URL-safe.
func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// PassKeyID is the course pass key's id: the first 16 hex characters of
// SHA-256 over the public key.
func (k *Keys) PassKeyID() string {
	sum := sha256.Sum256(k.Pass.Public().(ed25519.PublicKey))
	return hex.EncodeToString(sum[:8])
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) {
	if len(s) > 64<<10 {
		return nil, errors.New("learnsvc: value too long")
	}
	return base64.RawURLEncoding.DecodeString(s)
}
