// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/clusterarchive"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/retention"
	"github.com/jrsamsanchez/signalith/internal/secrets"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// The audit records' own OpenSearch login (ASVS V7.3.3, NIST 800-53
// AU-9; SH-03 follow-up). roles.yml lets signalith_server read the audit
// indices, but not write, change or delete a record, change their
// settings or delete one: records are added by a login with
// signalith_audit_writer alone. That is, first found:
//   - opensearch.audit_cert_file and audit_key_file;
//   - opensearch.audit_username and audit_password, for an OpenSearch
//     that signs in with passwords;
//   - the audit certificate the cluster issued this server
//     (CN=signalith-audit-<name>, internal/clusterpki), while it is valid;
//   - the audit certificate Signalith's own installs keep next to the
//     client certificate (CN=signalith-audit, ospki.AuditCertFile), while
//     it is valid.
// Without one, records are written with Signalith's own login, which
// roles_mapping.yml no longer lets add them: they wait in the spool, and
// the Security page says what to do.

// auditCreds is the audit login: a certificate and key, or a user name
// and password.
type auditCreds struct {
	cert, key string
	user      string
	password  secrets.Secret
	// how says where it comes from, for the heartbeat: "own" (a setting),
	// "managed" (the cluster's), or "install" (next to the client
	// certificate).
	how string
}

// id tells one login from another, to make a new client when it changes.
func (a auditCreds) id() string {
	if a.user != "" {
		return "user:" + a.user
	}
	return "cert:" + a.cert
}

// auditLogin returns the login the audit records are written with now,
// and false when there is none.
func auditLogin(c *config.Config, now time.Time) (auditCreds, bool) {
	if cert, key := c.OpenSearchAuditFiles(); cert != "" && key != "" {
		return auditCreds{cert: cert, key: key, how: "own"}, true
	}
	if user, pw := c.OpenSearchAuditLogin(); user != "" && pw.Reveal() != "" {
		return auditCreds{user: user, password: pw, how: "own"}, true
	}
	if cert, key := c.ManagedOpenSearchAuditFiles(); validPair(cert, key, now) {
		return auditCreds{cert: cert, key: key, how: "managed"}, true
	}
	if cert, key := c.SiblingOpenSearchAuditFiles(); cert != "" && validPair(cert, key, now) {
		return auditCreds{cert: cert, key: key, how: "install"}, true
	}
	return auditCreds{}, false
}

// validPair reports whether cert and key are a matching pair whose
// certificate is valid at now.
func validPair(cert, key string, now time.Time) bool {
	b, err := os.ReadFile(cert)
	if err != nil {
		return false
	}
	kb, err := os.ReadFile(key)
	if err != nil {
		return false
	}
	defer clear(kb)
	pair, err := tls.X509KeyPair(b, kb)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	return err == nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

// auditWriter gives the client the audit records are written with: one
// that signs in with the audit login, made again when that changes
// files, or nil while there is none.
type auditWriter struct {
	c  *config.Config
	mu sync.Mutex
	cl *store.Client
	id string
}

func newAuditWriter(c *config.Config) *auditWriter { return &auditWriter{c: c} }

// client returns the audit login's client, nil while there is none.
func (w *auditWriter) client() *store.Client {
	if w == nil {
		return nil
	}
	a, ok := auditLogin(w.c, time.Now())
	w.mu.Lock()
	defer w.mu.Unlock()
	if !ok {
		if w.cl != nil {
			w.cl.CloseIdleConnections()
			w.cl, w.id = nil, ""
		}
		return nil
	}
	if w.cl == nil || w.id != a.id() {
		if w.cl != nil {
			w.cl.CloseIdleConnections()
		}
		w.cl, w.id = store.New(auditConnection(w.c, a)), a.id()
	}
	return w.cl
}

// auditConnection is the OpenSearch connection of the audit login: its
// certificate alone, without the server's own certificate or password,
// or its user and password alone, without any client certificate. Its
// files are read again when they change, so a renewal needs no new
// client.
func auditConnection(c *config.Config, a auditCreds) store.Config {
	conn := c.OpenSearchConnection()
	conn.CertFile, conn.KeyFile, conn.ManagedCertFile, conn.ManagedKeyFile = a.cert, a.key, "", ""
	conn.Username, conn.Password = a.user, a.password
	if a.user == "" {
		conn.Password = secrets.New("opensearch.password", "")
	}
	return conn
}

// bulker is the audit sink's writer (audit.Sink.SetWriter).
func (w *auditWriter) bulker() audit.Bulker {
	if cl := w.client(); cl != nil {
		return cl
	}
	return nil
}

// importClient is the retention restore's client for index: the audit
// login for an audit index while there is one, else cl.
func (w *auditWriter) importClient(prefix string, cl *store.Client) func(index string) retention.Doer {
	return func(index string) retention.Doer {
		if strings.HasPrefix(index, prefix+"_audit-") {
			if a := w.client(); a != nil {
				return a
			}
		}
		return cl
	}
}

// auditBulk is a clusterarchive.Client whose bulk writes, the audit
// records an import adds, go through the audit login.
type auditBulk struct {
	*store.Client
	w *auditWriter
}

func (a auditBulk) Bulk(ctx context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	if cl := a.w.client(); cl != nil {
		return cl.Bulk(ctx, docs)
	}
	return a.Client.Bulk(ctx, docs)
}

var _ clusterarchive.Client = auditBulk{}
