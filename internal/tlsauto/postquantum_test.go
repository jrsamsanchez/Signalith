// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package tlsauto

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// handshakeWith runs one handshake between a server with srv and a
// client with cli over an in-memory pipe and returns the client's view.
func handshakeWith(t *testing.T, srv, cli *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(10 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	go func() {
		s := tls.Server(a, srv)
		s.Handshake()
		s.Close()
	}()
	c := tls.Client(b, cli)
	err := c.Handshake()
	return c.ConnectionState(), err
}

// TestServerConfigPostQuantum guards the hybrid post-quantum key exchange
// of Signalith's listeners: over TLS 1.3 a client that offers
// X25519MLKEM768 (the Signalith agent, current browsers, OpenSSL 3.5 and
// newer) gets it. A Go upgrade, a godebug line in go.mod or a
// CurvePreferences list that dropped it would fail here.
func TestServerConfigPostQuantum(t *testing.T) {
	fakeMachine(t)
	m := newAuto(t, t.TempDir(), &clock{time.Now()}, "siem.example.com")
	cli := &tls.Config{RootCAs: caPool(t, m), ServerName: "siem.example.com", MinVersion: tls.VersionTLS12}
	st, err := handshakeWith(t, m.TLSConfig(), cli)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("negotiated %s with %s, want TLS 1.3 with X25519MLKEM768", tls.VersionName(st.Version), st.CurveID)
	}
	// A client without ML-KEM still connects, with classical X25519.
	cli.CurvePreferences = []tls.CurveID{tls.X25519}
	st, err = handshakeWith(t, m.TLSConfig(), cli)
	if err != nil || st.CurveID != tls.X25519 {
		t.Errorf("classical client: %v, %s", err, st.CurveID)
	}
}

// TestMinVersionTLS13 checks server.tls.min_version 1.3: TLS 1.2
// clients are refused and TLS 1.3 ones still get the hybrid exchange.
func TestMinVersionTLS13(t *testing.T) {
	fakeMachine(t)
	t.Cleanup(func() { SetMinVersion(false) })
	m := newAuto(t, t.TempDir(), &clock{time.Now()}, "siem.example.com")
	tls12 := func() *tls.Config {
		return &tls.Config{RootCAs: caPool(t, m), ServerName: "siem.example.com", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	}
	if MinVersion() != tls.VersionTLS12 {
		t.Fatalf("default minimum %s, want TLS 1.2", tls.VersionName(MinVersion()))
	}
	if _, err := handshakeWith(t, m.TLSConfig(), tls12()); err != nil {
		t.Errorf("TLS 1.2 refused by default: %v", err)
	}
	SetMinVersion(true)
	if c := ServerConfig(); c.MinVersion != tls.VersionTLS13 {
		t.Errorf("ServerConfig minimum %s after SetMinVersion(true)", tls.VersionName(c.MinVersion))
	}
	if _, err := handshakeWith(t, m.TLSConfig(), tls12()); err == nil {
		t.Error("TLS 1.2 accepted with TLS 1.3 only")
	}
	st, err := handshakeWith(t, m.TLSConfig(), &tls.Config{RootCAs: caPool(t, m), ServerName: "siem.example.com", MinVersion: tls.VersionTLS12})
	if err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("TLS 1.3 client with TLS 1.3 only: %v, %s", err, st.CurveID)
	}
	SetMinVersion(false)
	if MinVersion() != tls.VersionTLS12 {
		t.Error("SetMinVersion(false) did not go back to TLS 1.2")
	}
}
