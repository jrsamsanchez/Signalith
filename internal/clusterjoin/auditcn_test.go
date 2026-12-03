// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterjoin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/ospki"
)

func selfSigned(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The audit certificate found next to the client certificate is sent to
// a new server only when it is Signalith's audit certificate (its common
// name), never another file put there.
func TestSiblingAuditCertNeedsItsName(t *testing.T) {
	for _, tc := range []struct {
		cn   string
		sent bool
	}{{ospki.AuditName, true}, {ospki.ClientName, false}, {"signalith-audit-x", false}} {
		dir := t.TempDir()
		write := func(name string, b []byte) {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(ospki.ClientCertFile, selfSigned(t, ospki.ClientName))
		write(ospki.ClientKeyFile, []byte("client key"))
		write(ospki.AuditCertFile, selfSigned(t, tc.cn))
		write(ospki.AuditKeyFile, []byte("audit key"))
		o := config.OpenSearch{CertFile: filepath.Join(dir, ospki.ClientCertFile), KeyFile: filepath.Join(dir, ospki.ClientKeyFile)}
		cr, err := DefaultCredential(func() View { return View{OpenSearch: o} })(context.Background(), "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if (cr.AuditCertPEM != "") != tc.sent || (cr.AuditKeyPEM != "") != tc.sent {
			t.Errorf("CN=%s: audit certificate sent %v, want %v", tc.cn, cr.AuditCertPEM != "", tc.sent)
		}
	}
}
