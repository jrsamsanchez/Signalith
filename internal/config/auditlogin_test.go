// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The audit records' own login by password (opensearch.audit_username
// and audit_password), for an OpenSearch that signs in with passwords.
func TestAuditLoginByPassword(t *testing.T) {
	for _, tc := range []struct {
		yaml, problem string
	}{
		{"opensearch:\n  url: https://os.example:9200\n  username: signalith\n  password: p\n  audit_username: signalith-audit\n  audit_password: q\n", ""},
		{"opensearch:\n  url: https://os.example:9200\n  audit_username: signalith-audit\n", "must be set together"},
		{"opensearch:\n  url: https://os.example:9200\n  audit_password: q\n", "must be set together"},
		{"opensearch:\n  url: https://os.example:9200\n  username: same\n  password: p\n  audit_username: same\n  audit_password: q\n", "another user"},
	} {
		c, err := Load(writeConfig(t, tc.yaml))
		got := ""
		if err != nil {
			got = err.Error()
		}
		if tc.problem == "" && got != "" || tc.problem != "" && !strings.Contains(got, tc.problem) {
			t.Errorf("%s: problems %q, want %q", tc.yaml, got, tc.problem)
		}
		if tc.problem == "" && err == nil {
			if u, p := c.OpenSearchAuditLogin(); u != "signalith-audit" || p.Reveal() != "q" {
				t.Errorf("login %q", u)
			}
		}
	}

	// From the environment, the password from a file, as Docker and
	// Kubernetes pass secrets: locked on the Settings page.
	dir := t.TempDir()
	pw := filepath.Join(dir, "audit-password")
	if err := os.WriteFile(pw, []byte("from file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNALITH_OPENSEARCH_AUDIT_USERNAME", "signalith-audit")
	t.Setenv("SIGNALITH_OPENSEARCH_AUDIT_PASSWORD_FILE", pw)
	c, err := Load(writeConfig(t, "opensearch:\n  url: https://os.example:9200\n"))
	if err != nil {
		t.Fatal(err)
	}
	if u, p := c.OpenSearchAuditLogin(); u != "signalith-audit" || p.Reveal() != "from file" {
		t.Errorf("login from the environment: %q", u)
	}
	if got := c.Source("opensearch.audit_password"); got.Kind != FromEnv || got.Env != "SIGNALITH_OPENSEARCH_AUDIT_PASSWORD_FILE" {
		t.Errorf("source %+v", got)
	}
	// Never shown: a printed or logged secret is redacted.
	if _, p := c.OpenSearchAuditLogin(); strings.Contains(p.String(), "from file") {
		t.Error("the audit password shows when printed")
	}
	// It is one of the secrets signalith secrets encrypts and sets.
	if err := CheckSecret("opensearch.audit_password", "x"); err != nil {
		t.Error(err)
	}
	out, err := SetSecretText([]byte("opensearch:\n  url: https://os.example:9200\n"), "opensearch.audit_password", "enc:v1:abc")
	if err != nil || !strings.Contains(string(out), "audit_password: enc:v1:abc") {
		t.Errorf("set: %s, %v", out, err)
	}
}

// Signalith's own installs keep the audit certificate next to the
// client certificate, where it is found without a setting.
func TestSiblingAuditFiles(t *testing.T) {
	c, err := Load(writeConfig(t, "opensearch:\n  url: https://os.example:9200\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cert, key := c.SiblingOpenSearchAuditFiles(); cert != "" || key != "" {
		t.Errorf("without a client certificate: %q %q", cert, key)
	}
	// An absolute folder, so the check holds on Windows too.
	dir := filepath.Join(t.TempDir(), "secrets")
	c.OpenSearch.CertFile, c.OpenSearch.KeyFile = filepath.Join(dir, "opensearch-client.pem"), filepath.Join(dir, "opensearch-client-key.pem")
	cert, key := c.SiblingOpenSearchAuditFiles()
	if cert != filepath.Join(dir, "opensearch-audit.pem") || key != filepath.Join(dir, "opensearch-audit-key.pem") {
		t.Errorf("%q %q", cert, key)
	}
}
