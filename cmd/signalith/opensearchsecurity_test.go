// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// adminDoer is OpenSearch as the installer's admin certificate sees it.
type adminDoer struct {
	sent   []string
	bodies map[string]any
	policy string // the audit retention policy, "" for none
}

func (d *adminDoer) Do(_ context.Context, method, path string, body, out any) error {
	d.sent = append(d.sent, method+" "+path)
	if d.bodies == nil {
		d.bodies = map[string]any{}
	}
	d.bodies[method+" "+path] = body
	if method == http.MethodGet && strings.HasPrefix(path, "/_plugins/_ism/policies/") {
		if d.policy == "" {
			return &store.Error{Status: http.StatusNotFound, Body: `{"error":{"type":"x","reason":"x"}}`}
		}
		return json.Unmarshal([]byte(d.policy), out)
	}
	return nil
}

// An install or upgrade stores every role and mapping of this version
// and makes the audit retention policy once, keeping one made before.
func TestApplySecurity(t *testing.T) {
	d := &adminDoer{}
	var out strings.Builder
	if err := applySecurity(context.Background(), &out, d, "signalith"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"PUT /_plugins/_security/api/roles/signalith_server", "PUT /_plugins/_security/api/roles/signalith_audit_writer",
		"PUT /_plugins/_security/api/rolesmapping/signalith_server", "PUT /_plugins/_security/api/rolesmapping/signalith_audit_writer",
		"PUT /_plugins/_ism/policies/signalith_audit-retention", "POST /_plugins/_ism/add/signalith_audit-%2A",
	} {
		if !slices.Contains(d.sent, want) {
			t.Errorf("did not send %s: %q", want, d.sent)
		}
	}
	for _, s := range d.sent {
		if strings.Contains(s, "_meta") || strings.Contains(s, "rolesmapping/signalith_snapshots") {
			t.Errorf("sent %s", s)
		}
	}
	m, _ := json.Marshal(d.bodies["PUT /_plugins/_security/api/rolesmapping/signalith_audit_writer"])
	if string(m) != `{"users":["signalith-audit","signalith-audit-*"]}` {
		t.Errorf("audit writer mapping %s", m)
	}
	if !strings.Contains(out.String(), "445 days") {
		t.Errorf("output %q", out.String())
	}

	// Kept on the next upgrade, with its days.
	b, _ := json.Marshal(audit.ISMPolicy("signalith", 90))
	d = &adminDoer{policy: `{"_seq_no":4,"_primary_term":1,` + string(b)[1:]}
	out.Reset()
	if err := applySecurity(context.Background(), &out, d, "signalith"); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(d.sent, "PUT /_plugins/_ism/policies/signalith_audit-retention") || out.Len() != 0 {
		t.Errorf("changed the policy made before: %q %q", d.sent, out.String())
	}

	// audit-retention changes it.
	out.Reset()
	if err := setAuditRetention(context.Background(), &out, d, "signalith", 30); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(d.sent, "PUT /_plugins/_ism/policies/signalith_audit-retention?if_seq_no=4&if_primary_term=1") ||
		!strings.Contains(out.String(), "75 days after it began") {
		t.Errorf("%q %q", d.sent, out.String())
	}
}
