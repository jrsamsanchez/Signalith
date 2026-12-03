// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterpki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ospki"
	"github.com/jrsamsanchez/signalith/internal/store"
)

func TestAuditName(t *testing.T) {
	cn, err := AuditName("Siem_A")
	if err != nil || cn != "signalith-audit-siem-a" {
		t.Fatalf("AuditName = %q, %v", cn, err)
	}
	// roles_mapping.yml gives signalith_server to signalith and
	// signalith-server-*: never to an audit certificate, whatever the
	// server is called.
	for _, name := range []string{"server-x", "signalith", "x", strings.Repeat("a", 80)} {
		cn, err := AuditName(name)
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if cn == ospki.ClientName || strings.HasPrefix(cn, ospki.ServerClientPrefix) || !strings.HasPrefix(cn, ospki.AuditClientPrefix) {
			t.Errorf("%q: %s", name, cn)
		}
	}
	if _, err := AuditName("..."); err == nil {
		t.Error("an empty normed name was accepted")
	}
	if n, ok := IsAuditKey(auditKeyPrefix + "siem-a"); !ok || n != "siem-a" {
		t.Error("IsAuditKey")
	}
	if _, ok := IsAuditKey("siem-a"); ok {
		t.Error("a server certificate's key is an audit one")
	}
}

// auditEnv answers authinfo with the roles roles_mapping.yml gives each
// common name.
type auditEnv struct {
	*identityEnv
	// auditRoles are the roles of signalith-audit-*.
	auditRoles []string
}

func (ae *auditEnv) authInfo(_ context.Context, conn store.Config) (string, []string, error) {
	b, err := os.ReadFile(conn.CertFile)
	if err != nil {
		return "", nil, err
	}
	block, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", nil, err
	}
	ae.mu.Lock()
	defer ae.mu.Unlock()
	cn := c.Subject.CommonName
	ae.asked = append(ae.asked, cn)
	if strings.HasPrefix(cn, ospki.AuditClientPrefix) {
		return cn, ae.auditRoles, nil
	}
	return cn, ae.roles, nil
}

func (ae *auditEnv) files() (cert, key string) {
	d := filepath.Dir(ae.managedCert)
	return filepath.Join(d, "audit.pem"), filepath.Join(d, "audit-key.pem")
}

func TestIdentityAuditCertificate(t *testing.T) {
	e := newEnv(t)
	ae := &auditEnv{identityEnv: newIdentityEnv(t)}
	o := e.server("siem-a", true)
	ctx := context.Background()
	if err := o.Import(ctx, "admin", "a", ae.ca.CertPEM(), ae.ca.KeyPEM()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	auditCert, auditKey := ae.files()
	id := NewIdentity(Options{OSCA: o, Name: "siem-a", NodeID: "n1", Conn: ae.conn, AuthInfo: ae.authInfo,
		AuditCertFile: auditCert, AuditKeyFile: auditKey, Now: func() time.Time { return now }})

	// OpenSearch's security settings predate signalith_audit_writer: the
	// server gets its own certificate, and writes its audit records with
	// it for now.
	id.Sync(ctx)
	st := id.Status()
	if !st.Managed || st.CN != "signalith-server-siem-a" || st.Problem != "" {
		t.Fatalf("status %+v", st)
	}
	if st.AuditCN != "" || !strings.Contains(st.AuditProblem, AuditRole) {
		t.Fatalf("audit status %+v", st)
	}
	if _, err := os.Stat(auditCert); !os.IsNotExist(err) {
		t.Fatal("installed an audit certificate OpenSearch gives no role")
	}
	b, _ := o.Get()
	issued, ok := b.Issued[auditKeyPrefix+"siem-a"]
	if !ok || issued.NodeID != "n1" {
		t.Fatalf("issued %+v", b.Issued)
	}
	// Tried again after RetryAfter with the certificate already issued,
	// not a new one each time.
	for range 3 {
		now = now.Add(RetryAfter + time.Second)
		id.Sync(ctx)
	}
	if b, _ := o.Get(); b.Issued[auditKeyPrefix+"siem-a"].Serial != issued.Serial || len(b.Issued[auditKeyPrefix+"siem-a"].Previous) != 0 {
		t.Fatalf("issued again while waiting for the role: %+v", b.Issued)
	}

	// An audit login that also has signalith_server could delete audit
	// indices: refused.
	ae.auditRoles = []string{AuditRole, Role}
	now = now.Add(RetryAfter + time.Second)
	id.Sync(ctx)
	if st := id.Status(); st.AuditCN != "" || !strings.Contains(st.AuditProblem, "too") {
		t.Fatalf("audit status %+v", st)
	}

	// Once the role mapping is loaded, it switches.
	ae.auditRoles = []string{AuditRole}
	now = now.Add(RetryAfter + time.Second)
	id.Sync(ctx)
	st = id.Status()
	if st.AuditCN != "signalith-audit-siem-a" || !st.AuditManaged || st.AuditProblem != "" || st.AuditNotAfter == nil {
		t.Fatalf("audit status %+v", st)
	}
	first := readCert(auditCert)
	if first.SerialNumber.Text(16) != issued.Serial || !chains(first, ae.ca.Cert) {
		t.Fatal("not the certificate issued first")
	}
	if slices.Contains(first.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Error("the audit certificate serves TLS")
	}
	for _, f := range []string{auditPendingCert, auditPendingKey} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(auditCert), f)); !os.IsNotExist(err) {
			t.Errorf("%s left behind", f)
		}
	}
	// The server certificate stays as it was.
	if c := readCert(ae.managedCert); c.Subject.CommonName != "signalith-server-siem-a" {
		t.Fatalf("server certificate %s", c.Subject.CommonName)
	}

	// Renewed RenewBefore its expiry, with the server certificate.
	now = first.NotAfter.Add(-RenewBefore + time.Hour)
	id.Sync(ctx)
	second := readCert(auditCert)
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("not renewed")
	}

	// A revocation takes both.
	server := readCert(ae.managedCert)
	revoked, err := o.RevokeNode(ctx, "admin", "n1")
	if err != nil {
		t.Fatal(err)
	}
	var serials []string
	for _, r := range revoked {
		serials = append(serials, r.Serial)
	}
	for _, c := range []*x509.Certificate{first, second, server} {
		if !slices.Contains(serials, c.SerialNumber.Text(16)) {
			t.Errorf("%s %s not revoked: %v", c.Subject.CommonName, c.SerialNumber.Text(16), serials)
		}
	}
}

func TestIdentityOwnAuditCertificate(t *testing.T) {
	e := newEnv(t)
	ae := &auditEnv{identityEnv: newIdentityEnv(t), auditRoles: []string{AuditRole}}
	o := e.server("siem-a", true)
	ctx := context.Background()
	if err := o.Import(ctx, "admin", "a", ae.ca.CertPEM(), ae.ca.KeyPEM()); err != nil {
		t.Fatal(err)
	}
	own, err := ospki.IssueClient(ae.ca, "siem-a-audit", time.Now(), ospki.Validity)
	if err != nil {
		t.Fatal(err)
	}
	ownFile := filepath.Join(ae.dir, "audit-own.pem")
	if err := os.WriteFile(ownFile, own.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	auditCert, auditKey := ae.files()
	id := NewIdentity(Options{OSCA: o, Name: "siem-a", NodeID: "n1", Conn: ae.conn, AuthInfo: ae.authInfo,
		AuditCertFile: auditCert, AuditKeyFile: auditKey, OwnAuditCert: ownFile})
	id.Sync(ctx)
	st := id.Status()
	if st.AuditCN != "siem-a-audit" || st.AuditManaged || st.AuditProblem != "" {
		t.Fatalf("audit status %+v", st)
	}
	if b, _ := o.Get(); len(b.Issued) != 1 {
		t.Fatalf("issued an audit certificate next to opensearch.audit_cert_file: %+v", b.Issued)
	}
}

func TestIdentityNoAuditCertificateWithoutItsOwn(t *testing.T) {
	e := newEnv(t)
	ae := &auditEnv{identityEnv: newIdentityEnv(t), auditRoles: []string{AuditRole}}
	o := e.server("siem-a", true)
	ctx := context.Background()
	if err := o.Import(ctx, "admin", "a", ae.ca.CertPEM(), ae.ca.KeyPEM()); err != nil {
		t.Fatal(err)
	}
	// A password: no certificate of its own, so no audit certificate
	// either; its records are written as before.
	pw := func() store.Config {
		return store.Config{URL: "https://os:9200", Username: "signalith", ManagedCertFile: ae.managedCert, ManagedKeyFile: ae.managedKey}
	}
	auditCert, auditKey := ae.files()
	id := NewIdentity(Options{OSCA: o, Name: "siem-a", NodeID: "n1", Conn: pw, AuthInfo: ae.authInfo,
		AuditCertFile: auditCert, AuditKeyFile: auditKey})
	id.Sync(ctx)
	if st := id.Status(); st.AuditCN != "" || st.AuditProblem != "" || len(ae.asked) != 0 {
		t.Fatalf("status %+v, asked %v", st, ae.asked)
	}
}

// An audit login by password, or the install's own audit certificate
// (CN=signalith-audit next to the client certificate): the heartbeat says
// which, and the cluster issues none next to the password.
func TestIdentityAuditUserAndInstallCertificate(t *testing.T) {
	e := newEnv(t)
	ae := &auditEnv{identityEnv: newIdentityEnv(t), auditRoles: []string{AuditRole}}
	o := e.server("siem-a", true)
	ctx := context.Background()
	pw := func() store.Config {
		return store.Config{URL: "https://os:9200", Username: "signalith", ManagedCertFile: ae.managedCert, ManagedKeyFile: ae.managedKey}
	}
	auditCert, auditKey := ae.files()
	id := NewIdentity(Options{OSCA: o, Name: "siem-a", NodeID: "n1", Conn: pw, AuthInfo: ae.authInfo,
		AuditCertFile: auditCert, AuditKeyFile: auditKey, AuditUser: "signalith-audit"})
	id.Sync(ctx)
	if st := id.Status(); st.AuditCN != "signalith-audit" || !st.AuditUser || st.AuditManaged || st.AuditInstall || len(ae.asked) != 0 {
		t.Fatalf("status %+v, asked %v", st, ae.asked)
	}

	inst, err := ospki.IssueClient(ae.ca, ospki.AuditName, time.Now(), ospki.Validity)
	if err != nil {
		t.Fatal(err)
	}
	instFile := filepath.Join(ae.dir, ospki.AuditCertFile)
	if err := os.WriteFile(instFile, inst.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	id = NewIdentity(Options{OSCA: o, Name: "siem-a", NodeID: "n1", Conn: pw, AuthInfo: ae.authInfo,
		AuditCertFile: auditCert, AuditKeyFile: auditKey, InstallAuditCert: instFile})
	id.Sync(ctx)
	if st := id.Status(); st.AuditCN != ospki.AuditName || !st.AuditInstall || st.AuditUser || st.AuditManaged {
		t.Fatalf("status %+v", st)
	}
}
