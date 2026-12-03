// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/ospki"
	"github.com/jrsamsanchez/signalith/internal/store"
)

func writeAuditPair(t *testing.T, cert, key string, p *ospki.Pair) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(cert), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, p.KeyPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, p.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The audit records are written with the audit login while there is
// one: opensearch.audit_cert_file, else the cluster's audit certificate
// while it is valid; else with Signalith's own client, as before.
func TestAuditWriter(t *testing.T) {
	old := ospki.KeyBits
	ospki.KeyBits = 2048
	defer func() { ospki.KeyBits = old }()
	t.Setenv("SIGNALITH_STATE_DIR", t.TempDir())
	c := config.Default()
	c.OpenSearch.URL = "https://127.0.0.1:9200"
	ca, err := ospki.NewCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w := newAuditWriter(c)
	if w.client() != nil || w.bulker() != nil {
		t.Fatal("an audit client without an audit certificate")
	}
	main := store.New(c.OpenSearchConnection())
	imp := w.importClient("signalith", main)
	if imp("signalith_audit-2026.10") != main {
		t.Fatal("an audit month restored without the audit login, other than with the main client")
	}

	// The cluster's audit certificate.
	cert, key := c.ManagedOpenSearchAuditFiles()
	p, err := ospki.IssueClient(ca, "signalith-audit-siem-a", time.Now(), 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	writeAuditPair(t, cert, key, p)
	cl := w.client()
	if cl == nil || w.bulker() == nil {
		t.Fatal("no audit client with an audit certificate")
	}
	if w.client() != cl {
		t.Error("a new client for the same certificate")
	}
	if got, _ := auditLogin(c, time.Now()); got.cert != cert || got.how != "managed" {
		t.Fatalf("audit login %+v", got)
	}
	if imp("signalith_audit-2026.10") != cl || imp("signalith-events-2026.10.01") != main {
		t.Error("restores go through the wrong client")
	}
	// Expired: written with the main client again.
	if _, ok := auditLogin(c, time.Now().Add(91*24*time.Hour)); ok {
		t.Error("an expired audit certificate is used")
	}
	// A key that is not the certificate's.
	other, err := ospki.IssueClient(ca, "x", time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, other.KeyPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if w.client() != nil {
		t.Error("an audit certificate without its key is used")
	}

	// opensearch.audit_cert_file comes first.
	own := filepath.Join(t.TempDir(), "own.pem")
	ownKey := filepath.Join(filepath.Dir(own), "own-key.pem")
	writeAuditPair(t, own, ownKey, p)
	c.OpenSearch.AuditCertFile, c.OpenSearch.AuditKeyFile = own, ownKey
	if got, ok := auditLogin(c, time.Now()); !ok || got.cert != own || got.how != "own" {
		t.Fatalf("audit login %+v", got)
	}
	if w.client() == nil {
		t.Fatal("no client for opensearch.audit_cert_file")
	}
}

// Signalith's own installs keep CN=signalith-audit next to the client
// certificate; a password install names an audit user. Each signs in
// alone: the audit certificate without the server's password or
// certificate, the audit user without any certificate.
func TestAuditWriterInstallAndPassword(t *testing.T) {
	old := ospki.KeyBits
	ospki.KeyBits = 2048
	defer func() { ospki.KeyBits = old }()
	t.Setenv("SIGNALITH_STATE_DIR", t.TempDir())
	set, err := ospki.New(ospki.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, b := range set.SignalithFiles() {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := config.Default()
	c.OpenSearch.URL = "https://127.0.0.1:9200"
	c.OpenSearch.CertFile, c.OpenSearch.KeyFile = filepath.Join(dir, ospki.ClientCertFile), filepath.Join(dir, ospki.ClientKeyFile)
	a, ok := auditLogin(c, time.Now())
	if !ok || a.cert != filepath.Join(dir, ospki.AuditCertFile) || a.how != "install" {
		t.Fatalf("audit login %+v", a)
	}
	conn := auditConnection(c, a)
	if conn.CertFile != a.cert || conn.ManagedCertFile != "" || conn.Username != "" || conn.Password.Reveal() != "" {
		t.Errorf("audit connection %+v", conn)
	}
	// Removed (an install from before), or not the key's: none, and the
	// records wait in the spool.
	if err := os.Remove(filepath.Join(dir, ospki.AuditKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, ok := auditLogin(c, time.Now()); ok {
		t.Error("an audit certificate without its key is used")
	}

	// By password: the audit user, and no client certificate at all.
	c.OpenSearch.CertFile, c.OpenSearch.KeyFile = "", ""
	c.OpenSearch.Username, c.OpenSearch.Password = "signalith", "main-password"
	c.OpenSearch.AuditUsername, c.OpenSearch.AuditPassword = "signalith-audit", "audit-password"
	a, ok = auditLogin(c, time.Now())
	if !ok || a.user != "signalith-audit" || a.how != "own" {
		t.Fatalf("audit login %+v", a)
	}
	conn = auditConnection(c, a)
	if conn.Username != "signalith-audit" || conn.Password.Reveal() != "audit-password" || conn.CertFile != "" || conn.ManagedCertFile != "" {
		t.Errorf("audit connection %+v", conn)
	}
	w := newAuditWriter(c)
	cl := w.client()
	if cl == nil {
		t.Fatal("no audit client for the audit user")
	}
	c.OpenSearch.AuditUsername = "another-audit"
	if w.client() == cl {
		t.Error("the same client after the audit user changed")
	}
}
