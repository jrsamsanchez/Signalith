// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterjoin

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jrsamsanchez/signalith/internal/shared"
)

// Bundle is what a joining server receives: everything it needs to start
// as a member. It travels only sealed (Seal).
type Bundle struct {
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	IndexPrefix string `json:"index_prefix"`
	// OpenSearch is how the new server reaches OpenSearch.
	OpenSearch OpenSearch `json:"opensearch"`
	// KID and ClusterKey are the cluster key that signs now (32 bytes).
	KID        string `json:"kid"`
	ClusterKey []byte `json:"cluster_key"`
	// ClusterCAPEM is the cluster's certificate authority and LeafPEM the
	// new server's certificate from it, for the key of the CSR it sent.
	// Both are empty when the cluster has none (files mode, or below the
	// level of one certificate authority): the server then makes its own.
	ClusterCAPEM string `json:"cluster_ca_pem,omitempty"`
	LeafPEM      string `json:"leaf_pem,omitempty"`
	// PublicURL is the cluster's server.public_url, NodeName the new
	// server's name, and Listen the web address copied from the issuer
	// (the new server's --listen wins).
	PublicURL string `json:"public_url,omitempty"`
	NodeName  string `json:"node_name"`
	// NodeURL is the address the other servers reach the new server at,
	// as the token was made with (signalith cluster token -node-url);
	// the new server's --node-url wins.
	NodeURL string `json:"node_url,omitempty"`
	Listen  string `json:"listen,omitempty"`
	// AgentListen is the issuer's server.agent_listen as it was set, ""
	// when it was not (the new server's --agent-listen wins).
	AgentListen string `json:"agent_listen,omitempty"`
	// Role is the role the token gives the new server: "" a cluster
	// server, or RoleScanner (cluster.role).
	Role string `json:"role,omitempty"`
	// Syslog is the issuer's syslog listeners, sent only for
	// --copy-syslog; nil leaves syslog off.
	Syslog *SyslogDefaults `json:"syslog,omitempty"`
	// IssuerVersion is the answering server's version, and Level the
	// cluster's level.
	IssuerVersion string `json:"issuer_version"`
	Level         int    `json:"level"`
	// Servers is how many servers the keyring lists with the new one; 0
	// when the answering server did not say.
	Servers int `json:"servers,omitempty"`
}

// OpenSearch is the OpenSearch part of a bundle.
type OpenSearch struct {
	URL  string   `json:"url"`
	URLs []string `json:"urls,omitempty"`
	// CAPEM is the certificate authority of OpenSearch's certificate.
	CAPEM    string `json:"ca_pem,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// ClientCertPEM is a client certificate for OpenSearch. With Managed,
	// it was issued for the key of the new server's own CSR, so no key
	// is sent; otherwise ClientKeyPEM is the issuer's key.
	ClientCertPEM string `json:"client_cert_pem,omitempty"`
	ClientKeyPEM  string `json:"client_key_pem,omitempty"`
	// Managed is true when Signalith keeps OpenSearch's certificates and
	// issued the new server its own; Shared when the new server uses the
	// issuer's credential, which removing a server then needs changed.
	Managed bool `json:"managed,omitempty"`
	Shared  bool `json:"shared,omitempty"`
	// AuditUsername and AuditPassword are the issuer's audit login by
	// password (opensearch.audit_username), and AuditCertPEM and
	// AuditKeyPEM its shared audit certificate (CN=signalith-audit), when
	// it has one: with a Shared credential the new server writes its
	// audit records with the same login. A Managed server gets its own.
	AuditUsername string `json:"audit_username,omitempty"`
	AuditPassword string `json:"audit_password,omitempty"`
	AuditCertPEM  string `json:"audit_cert_pem,omitempty"`
	AuditKeyPEM   string `json:"audit_key_pem,omitempty"`
}

// SyslogDefaults are the issuer's syslog listeners.
type SyslogDefaults struct {
	UDP string `json:"udp,omitempty"`
	TCP string `json:"tcp,omitempty"`
	TLS string `json:"tls,omitempty"`
}

// Clear overwrites the cluster key and the private key text the bundle
// can clear. Strings (the password, a key in PEM) cannot be overwritten in
// Go; they are dropped.
func (b *Bundle) Clear() {
	clear(b.ClusterKey)
	b.ClusterKey = nil
	b.OpenSearch.Password, b.OpenSearch.ClientKeyPEM = "", ""
	b.OpenSearch.AuditPassword, b.OpenSearch.AuditKeyPEM = "", ""
}

// bundleInfo is the HKDF info of a bundle's key.
const bundleInfo = "signalith join bundle v1"

// bundlePrefix starts a sealed bundle.
const bundlePrefix = "j1:"

// maxSealed bounds a sealed bundle Open reads.
const maxSealed = 1 << 20

// ErrBundle is a sealed bundle that cannot be opened: it was not sealed
// to this node key with this token's secret, or it was changed.
var ErrBundle = errors.New("the answer cannot be opened with this server's key and this token: it was meant for another server or token, or it was changed")

// bundleInfoPQ is the HKDF info of a hybrid sealed bundle's key, and the
// HPKE exporter context it is made from.
const bundleInfoPQ = "signalith join bundle v2"

// bundlePrefixPQ starts a bundle sealed with the hybrid KEM.
const bundlePrefixPQ = "j2:"

// hybridEncSize is the size of an MLKEM768-X25519 encapsulation: an
// ML-KEM-768 ciphertext, then an X25519 public key.
const hybridEncSize = mlkem.CiphertextSize768 + 32

// bundleHPKEInfo binds the HPKE context of a hybrid bundle to the token
// and the node.
func bundleHPKEInfo(tokenID, nodeID string) []byte {
	return []byte(bundleInfoPQ + "\x00" + tokenID + "\x00" + nodeID)
}

// bundleAEAD derives a bundle's AES-256-GCM key from the key agreement's
// shared secret (X25519, or the hybrid KEM's HPKE exported secret) and
// the token's secret, salted with the node id.
func bundleAEAD(shared, secret []byte, nodeID string) (cipher.AEAD, error) {
	return bundleAEADInfo(shared, secret, nodeID, bundleInfo)
}

func bundleAEADInfo(shared, secret []byte, nodeID, info string) (cipher.AEAD, error) {
	ikm := make([]byte, 0, len(shared)+len(secret))
	ikm = append(append(ikm, shared...), secret...)
	defer clear(ikm)
	k, err := hkdf.Key(sha256.New, ikm, []byte(nodeID), info, 32)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// bundleAD binds a sealed bundle to the token and the node.
func bundleAD(tokenID, nodeID string) []byte { return []byte(tokenID + "|" + nodeID) }

// Seal seals b for the server nodeID whose node public keys are nodePub
// (X25519) and pqPub (ML-KEM-768, nil from an older version), with the
// secret of token tokenID. With pqPub: HPKE with the hybrid KEM
// MLKEM768-X25519 (RFC 9180, bound to the token and node ids) exports a
// secret; without it, an ephemeral X25519 agreement with nodePub gives
// one. Then HKDF-SHA256 over that secret and the token secret (salt the
// node id), and AES-256-GCM bound to the token and node ids. Someone who
// learned the token secret but has no node key cannot open it, nor can
// someone with the node key but not the secret.
func Seal(b *Bundle, nodePub, pqPub []byte, nodeID, tokenID string, secret []byte) (string, error) {
	if len(secret) != SecretSize {
		return "", errors.New("a join token secret is 32 bytes")
	}
	if nodeID == "" || !ValidID(tokenID) {
		return "", errors.New("a bundle needs the node id and the token id")
	}
	if len(pqPub) > 0 {
		return sealPQ(b, nodePub, pqPub, nodeID, tokenID, secret)
	}
	peer, err := ecdh.X25519().NewPublicKey(nodePub)
	if err != nil {
		return "", fmt.Errorf("not a node key: %w", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := eph.ECDH(peer)
	if err != nil {
		return "", err
	}
	defer clear(shared)
	aead, err := bundleAEAD(shared, secret, nodeID)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	out := eph.PublicKey().Bytes()
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plain, bundleAD(tokenID, nodeID))
	return bundlePrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

// sealPQ seals b with the hybrid KEM (see Seal).
func sealPQ(b *Bundle, nodePub, pqPub []byte, nodeID, tokenID string, secret []byte) (string, error) {
	pk, err := shared.HybridPublic(nodePub, pqPub)
	if err != nil {
		return "", err
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ExportOnly(), bundleHPKEInfo(tokenID, nodeID))
	if err != nil {
		return "", err
	}
	exported, err := sender.Export(bundleInfoPQ, 32)
	if err != nil {
		return "", err
	}
	defer clear(exported)
	aead, err := bundleAEADInfo(exported, secret, nodeID, bundleInfoPQ)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	out := enc
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plain, bundleAD(tokenID, nodeID))
	return bundlePrefixPQ + base64.RawURLEncoding.EncodeToString(out), nil
}

// Agreer runs an X25519 agreement with a node's private key, and gives
// the hybrid KEM's private key when the node key has an ML-KEM half;
// *shared.NodeKey is one.
type Agreer interface {
	Agree(peer []byte) ([]byte, error)
	HybridPrivate() (hpke.PrivateKey, bool)
}

// Open opens a bundle Seal sealed to this server, nodeID with node key
// nk, with the secret of token tokenID.
func Open(nk Agreer, nodeID, tokenID string, secret []byte, sealed string) (*Bundle, error) {
	if rest, ok := strings.CutPrefix(sealed, bundlePrefixPQ); ok {
		return openPQ(nk, nodeID, tokenID, secret, rest)
	}
	rest, ok := strings.CutPrefix(sealed, bundlePrefix)
	if !ok || len(rest) > maxSealed {
		return nil, ErrBundle
	}
	blob, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(blob) < 32 {
		return nil, ErrBundle
	}
	shared, err := nk.Agree(blob[:32])
	if err != nil {
		return nil, ErrBundle
	}
	defer clear(shared)
	aead, err := bundleAEAD(shared, secret, nodeID)
	if err != nil {
		return nil, err
	}
	body := blob[32:]
	if len(body) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrBundle
	}
	plain, err := aead.Open(nil, body[:aead.NonceSize()], body[aead.NonceSize():], bundleAD(tokenID, nodeID))
	if err != nil {
		return nil, ErrBundle
	}
	defer clear(plain)
	var b Bundle
	if err := json.Unmarshal(plain, &b); err != nil {
		return nil, ErrBundle
	}
	return &b, nil
}

// openPQ opens a bundle sealPQ sealed (rest is after its prefix).
func openPQ(nk Agreer, nodeID, tokenID string, secret []byte, rest string) (*Bundle, error) {
	if len(rest) > maxSealed {
		return nil, ErrBundle
	}
	priv, ok := nk.HybridPrivate()
	if !ok {
		return nil, ErrBundle
	}
	blob, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(blob) < hybridEncSize {
		return nil, ErrBundle
	}
	r, err := hpke.NewRecipient(blob[:hybridEncSize], priv, hpke.HKDFSHA256(), hpke.ExportOnly(), bundleHPKEInfo(tokenID, nodeID))
	if err != nil {
		return nil, ErrBundle
	}
	exported, err := r.Export(bundleInfoPQ, 32)
	if err != nil {
		return nil, ErrBundle
	}
	defer clear(exported)
	aead, err := bundleAEADInfo(exported, secret, nodeID, bundleInfoPQ)
	if err != nil {
		return nil, err
	}
	body := blob[hybridEncSize:]
	if len(body) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrBundle
	}
	plain, err := aead.Open(nil, body[:aead.NonceSize()], body[aead.NonceSize():], bundleAD(tokenID, nodeID))
	if err != nil {
		return nil, ErrBundle
	}
	defer clear(plain)
	var b Bundle
	if err := json.Unmarshal(plain, &b); err != nil {
		return nil, ErrBundle
	}
	return &b, nil
}
