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
// indices, change their settings and delete whole months, but not write,
// change or delete a record: records are added by a login with
// signalith_audit_writer alone. That is opensearch.audit_cert_file when
// set, else the audit certificate the cluster issued this server
// (CN=signalith-audit-<name>, internal/clusterpki), while it is valid.
// Without either, records are written with Signalith's own login, as
// before; the Security page says they are then not append-only.

// auditLogin returns the certificate and key the audit records are
// written with now, and false when there is none.
func auditLogin(c *config.Config, now time.Time) (cert, key string, ok bool) {
	if cert, key := c.OpenSearchAuditFiles(); cert != "" && key != "" {
		return cert, key, true
	}
	cert, key = c.ManagedOpenSearchAuditFiles()
	b, err := os.ReadFile(cert)
	if err != nil {
		return "", "", false
	}
	kb, err := os.ReadFile(key)
	if err != nil {
		return "", "", false
	}
	defer clear(kb)
	pair, err := tls.X509KeyPair(b, kb)
	if err != nil || len(pair.Certificate) == 0 {
		return "", "", false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return "", "", false
	}
	return cert, key, true
}

// auditWriter gives the client the audit records are written with: one
// that signs in with the audit login, made again when that changes
// files, or nil while there is none.
type auditWriter struct {
	c    *config.Config
	mu   sync.Mutex
	cl   *store.Client
	cert string
}

func newAuditWriter(c *config.Config) *auditWriter { return &auditWriter{c: c} }

// client returns the audit login's client, nil while there is none.
func (w *auditWriter) client() *store.Client {
	if w == nil {
		return nil
	}
	cert, key, ok := auditLogin(w.c, time.Now())
	w.mu.Lock()
	defer w.mu.Unlock()
	if !ok {
		if w.cl != nil {
			w.cl.CloseIdleConnections()
			w.cl, w.cert = nil, ""
		}
		return nil
	}
	if w.cl == nil || w.cert != cert {
		if w.cl != nil {
			w.cl.CloseIdleConnections()
		}
		conn := w.c.OpenSearchConnection()
		// The audit certificate alone: no password, and not the server's
		// own certificate. Its files are read again when they change, so
		// a renewal needs no new client.
		conn.CertFile, conn.KeyFile, conn.ManagedCertFile, conn.ManagedKeyFile = cert, key, "", ""
		conn.Username, conn.Password = "", secrets.New("opensearch.password", "")
		w.cl, w.cert = store.New(conn), cert
	}
	return w.cl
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
