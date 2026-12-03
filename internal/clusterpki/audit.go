// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterpki

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ospki"
	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/securefile"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// Each server's audit certificate (ASVS V7.3.3, NIST 800-53 AU-9): next
// to CN=signalith-server-<name>, a server that signs in with a certificate
// of its own keeps a second one, CN=signalith-audit-<name>, which
// roles_mapping.yml gives only AuditRole. Its audit records are written
// with it (cmd/signalith), so signalith_server, the role of everything
// else the server does, needs no right to write, change or delete one.
// It is issued, renewed and revoked with the server certificate.

// Pending files: an audit certificate issued but not yet let in with
// AuditRole (OpenSearch's security settings not loaded again since the
// update) is kept and tried again, rather than issued anew each time.
const (
	auditPendingCert = ".audit-new.pem"
	auditPendingKey  = ".audit-new-key.pem"
)

// ensureAudit issues this server its audit certificate, or renews it,
// when the cluster keeps OpenSearch's certificate authority and this
// server signs in with a certificate of its own from it. A server with
// opensearch.audit_cert_file set, or that signs in some other way, is
// left as it is: its records are written as before.
func (i *Identity) ensureAudit(ctx context.Context) error {
	if i.o.AuditCertFile == "" || i.o.AuditKeyFile == "" || i.o.OwnAuditCert != "" || i.o.AuditUser != "" {
		return nil
	}
	b, ok := i.o.OSCA.Get()
	if !ok {
		return nil
	}
	ca, err := b.Cert()
	if err != nil {
		return err
	}
	conn := i.o.Conn()
	if managed := readCert(conn.ManagedCertFile); managed == nil || !chains(managed, ca) {
		// Its own server certificate comes first.
		return nil
	}
	want, err := AuditName(i.o.Name)
	if err != nil {
		return err
	}
	now := i.now()
	cur := readCert(i.o.AuditCertFile)
	if cur != nil && chains(cur, ca) && cur.Subject.CommonName == want && now.Before(cur.NotAfter.Add(-RenewBefore)) {
		return nil
	}
	if now.Before(i.nextAudit) {
		return errors.New(i.auditProblem)
	}
	if err := i.issueAudit(ctx, conn, want, now); err != nil {
		i.nextAudit = now.Add(RetryAfter)
		if cur != nil && chains(cur, ca) && now.Before(cur.NotAfter) {
			return fmt.Errorf("its audit certificate expires on %s and could not be renewed: %w", cur.NotAfter.Format(time.DateOnly), err)
		}
		return err
	}
	i.nextAudit = time.Time{}
	return nil
}

// issueAudit gets an audit certificate for cn, a pending one or a new one,
// checks that OpenSearch lets it in as cn with AuditRole and without
// Role, and only then puts it in place.
func (i *Identity) issueAudit(ctx context.Context, conn store.Config, cn string, now time.Time) error {
	dir := filepath.Dir(i.o.AuditCertFile)
	pendCert, pendKey := filepath.Join(dir, auditPendingCert), filepath.Join(dir, auditPendingKey)
	keyPEM, certPEM, err := i.pendingAudit(pendCert, pendKey, cn, now)
	if err != nil {
		return err
	}
	if certPEM == nil {
		if keyPEM, certPEM, err = i.newAudit(ctx, dir, pendCert, pendKey, cn, now); err != nil {
			return err
		}
	}
	defer clear(keyPEM)
	test := conn
	test.CertFile, test.KeyFile, test.ManagedCertFile, test.ManagedKeyFile = pendCert, pendKey, "", ""
	test.Username, test.Password = "", secrets.New("opensearch.password", "")
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	user, roles, err := i.o.AuthInfo(tctx, test)
	cancel()
	if err != nil {
		return fmt.Errorf("OpenSearch did not let %s in: %w", cn, err)
	}
	if user != cn || !slices.Contains(roles, AuditRole) {
		return fmt.Errorf("OpenSearch does not give %s the %s role yet: load roles.yml and roles_mapping.yml again (bootstrap-docker -apply-security in Docker, securityadmin.sh otherwise)", cn, AuditRole)
	}
	if slices.Contains(roles, Role) {
		return fmt.Errorf("OpenSearch gives %s the %s role too, which reads and deletes audit indices: map %s only to signalith and signalith-server-* in roles_mapping.yml, then load it again", cn, Role, Role)
	}
	// The key first: until the certificate follows, the pair does not
	// match, and the old one stays in use.
	if err := securefile.Replace(i.o.AuditKeyFile, keyPEM); err != nil {
		return err
	}
	if err := securefile.Replace(i.o.AuditCertFile, certPEM); err != nil {
		return err
	}
	os.Remove(pendCert)
	os.Remove(pendKey)
	c := readCert(i.o.AuditCertFile)
	expires := ""
	if c != nil {
		expires = c.NotAfter.Format(time.DateOnly)
	}
	i.o.Log.Info("this server writes its audit records with its audit certificate now", "audit", true, "cn", cn, "expires", expires)
	return nil
}

// pendingAudit returns the pending audit certificate and its key when
// they are still worth trying: for cn, from the CA the cluster keeps, and
// far from expiring. nil, nil when there is none.
func (i *Identity) pendingAudit(certFile, keyFile, cn string, now time.Time) (keyPEM, certPEM []byte, err error) {
	b, ok := i.o.OSCA.Get()
	if !ok {
		return nil, nil, ErrNoCA
	}
	ca, err := b.Cert()
	if err != nil {
		return nil, nil, err
	}
	c := readCert(certFile)
	if c == nil || !chains(c, ca) || c.Subject.CommonName != cn || !now.Before(c.NotAfter.Add(-RenewBefore)) {
		return nil, nil, nil
	}
	certPEM, err = os.ReadFile(certFile)
	if err != nil {
		return nil, nil, nil
	}
	keyPEM, err = os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, nil
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		clear(keyPEM)
		return nil, nil, nil
	}
	return keyPEM, certPEM, nil
}

// newAudit issues a new audit certificate for cn and keeps it, with its
// key, in the pending files.
func (i *Identity) newAudit(ctx context.Context, dir, certFile, keyFile, cn string, now time.Time) (keyPEM, certPEM []byte, err error) {
	if i.o.Writable != nil {
		if err := i.o.Writable(); err != nil {
			return nil, nil, err
		}
	}
	if err := i.o.OSCA.Opens(); err != nil {
		return nil, nil, err
	}
	keyPEM, csrPEM, err := ospki.NewClientRequest(cn)
	if err != nil {
		return nil, nil, err
	}
	certPEM, _, err = i.o.OSCA.IssueAudit(ctx, i.o.Name, i.o.NodeID, csrPEM, now)
	if err != nil {
		clear(keyPEM)
		return nil, nil, err
	}
	if err := securefile.MkdirPrivate(dir); err != nil {
		clear(keyPEM)
		return nil, nil, err
	}
	if err := securefile.Replace(keyFile, keyPEM); err != nil {
		clear(keyPEM)
		return nil, nil, err
	}
	if err := securefile.Replace(certFile, certPEM); err != nil {
		clear(keyPEM)
		return nil, nil, err
	}
	return keyPEM, certPEM, nil
}
