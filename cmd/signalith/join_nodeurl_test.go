// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster"
	"github.com/jrsamsanchez/signalith/internal/clusterjoin"
)

func leafFor(t *testing.T, dns []string, ips []net.IP) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "siem-b"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dns, IPAddresses: ips}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The address the other servers reach a new server at is one its
// certificate covers: --node-url, else the token's, else this computer's
// name when covered, else its first address that is.
func TestPickNodeURL(t *testing.T) {
	if cluster.InContainer() {
		t.Skip("a container picks no address")
	}
	local := localAddresses(1)
	if len(local) == 0 {
		t.Skip("this computer has no address but loopback")
	}
	ip := net.ParseIP(local[0])
	var out bytes.Buffer
	j := &joiner{env: &joinEnv{out: &out}, o: &joinOptions{}, listen: "0.0.0.0:9443"}

	j.bundle = &clusterjoin.Bundle{NodeURL: "https://token.example:9000", LeafPEM: leafFor(t, nil, []net.IP{ip})}
	if got := j.pickNodeURL(); got != "https://token.example:9000" {
		t.Errorf("token's address: %q", got)
	}
	j.o.nodeURL = "https://flag.example:9000"
	if got := j.pickNodeURL(); got != "https://flag.example:9000" {
		t.Errorf("--node-url: %q", got)
	}
	j.o.nodeURL = ""

	// The certificate leaves out this computer's short name: its address.
	j.bundle = &clusterjoin.Bundle{LeafPEM: leafFor(t, []string{"not-this-host.invalid"}, []net.IP{ip})}
	if got, want := j.pickNodeURL(), "https://"+net.JoinHostPort(ip.String(), "9443"); got != want {
		t.Errorf("uncovered name: %q, want %q", got, want)
	}
	if !strings.Contains(out.String(), "does not cover this computer's name") {
		t.Errorf("not said: %q", out.String())
	}
	// No certificate from the cluster: the default.
	j.bundle = &clusterjoin.Bundle{}
	if got := j.pickNodeURL(); got != "" {
		t.Errorf("no certificate: %q", got)
	}
}
