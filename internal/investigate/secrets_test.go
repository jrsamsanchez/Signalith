// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package investigate

import (
	"context"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/findings"
)

// Text that looks like a credential is masked before it is sent, in any
// field, the finding's title and the analysts' notes, whatever the masked
// fields are; a field merely named like a credential word keeps its
// value (SH-29).
func TestSecretTextNotSent(t *testing.T) {
	f := testFinding()
	f.Title = "Login with password=Tr0ub4dor&3 seen"
	f.Result = map[string]any{"user": "alice", "src": "10.1.2.3",
		"cmd":       "curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl' https://api.example/",
		"_raw":      "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE; mysql -u root --password=hunter2hunter2",
		"signature": "An account was successfully logged on",
		"args":      []any{"--token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
	}
	f.Comments = []findings.Comment{{Text: "the service account's api_key: sk-live-0123456789abcdefghijklmnop"}}
	m := &fakeModel{replies: []string{`{"verdict":"unsure","confidence":"low","summary":"x"}`}}
	inv := &Investigator{Model: m, Search: &fakeSearch{}}
	if _, err := inv.Run(context.Background(), f, nil); err != nil {
		t.Fatal(err)
	}
	var sent strings.Builder
	for _, msg := range m.got[0] {
		sent.WriteString(msg.Content)
	}
	for _, secret := range []string{"Tr0ub4dor", "eyJhbGciOiJIUzI1NiJ9", "AKIAIOSFODNN7EXAMPLE", "hunter2hunter2", "ghp_abcdefghij", "sk-live-0123456789"} {
		if strings.Contains(sent.String(), secret) {
			t.Errorf("%q was sent", secret)
		}
	}
	for _, kept := range []string{"An account was successfully logged on", "https://api.example/", "[masked]"} {
		if !strings.Contains(sent.String(), kept) {
			t.Errorf("%q was not sent", kept)
		}
	}
}
