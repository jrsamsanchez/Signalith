// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
)

// asStored is a policy as GET _plugins/_ism/policies/<id> returns it.
func storedPolicy(t *testing.T, p map[string]any, seq, term int) string {
	t.Helper()
	pol := p["policy"].(map[string]any)
	pol["policy_id"] = "signalith_audit-retention"
	pol["schema_version"] = 21
	b, _ := json.Marshal(map[string]any{"_id": "signalith_audit-retention", "_seq_no": seq, "_primary_term": term, "policy": pol})
	return string(b)
}

func TestISMPolicyRoundTrip(t *testing.T) {
	for _, days := range []int{0, 1, 30, 400} {
		raw := storedPolicy(t, ISMPolicy("signalith", days), 1, 1)
		got, ok := ISMKeepDays([]byte(raw), "signalith")
		if !ok || got != days {
			t.Errorf("keep %d: read back %d, %v", days, got, ok)
		}
		if _, ok := ISMKeepDays([]byte(raw), "other"); ok {
			t.Errorf("keep %d: a policy for signalith read as other's", days)
		}
	}
	if ISMDeleteAfter(400) != 445 || ISMDeleteAfter(0) != 0 {
		t.Error("ISMDeleteAfter")
	}
	// The current month is never old enough, however short keep_days.
	if ISMDeleteAfter(1) <= 31 || ISMArchiveDays < 14 {
		t.Error("the policy could delete a month too early")
	}
	for _, bad := range []string{
		`{}`, `not json`,
		`{"policy":{"default_state":"keep","states":[{"name":"keep","actions":[{"delete":{}}],"transitions":[]}],"ism_template":[{"index_patterns":["signalith_audit-*"]}]}}`,
		`{"policy":{"default_state":"keep","states":[{"name":"keep","actions":[],"transitions":[{"state_name":"delete","conditions":{"min_index_age":"1d"}}]}],"ism_template":[{"index_patterns":["signalith_audit-*"]}]}}`,
		`{"policy":{"default_state":"keep","states":[{"name":"keep","actions":[],"transitions":[{"state_name":"delete","conditions":{"min_index_age":"445d"}}]}],"ism_template":[{"index_patterns":["signalith*"]}]}}`,
	} {
		if _, ok := ISMKeepDays([]byte(bad), "signalith"); ok {
			t.Errorf("%s read as Signalith's policy", bad)
		}
	}
}

func TestEnsureISMPolicy(t *testing.T) {
	get := "GET /_plugins/_ism/policies/signalith_audit-retention"
	put := "PUT /_plugins/_ism/policies/signalith_audit-retention"
	add := "POST /_plugins/_ism/add/signalith_audit-%2A"
	change := "POST /_plugins/_ism/change_policy/signalith_audit-%2A"
	ctx := context.Background()

	// None yet: made, and the audit indices put under it.
	d := &osDoer{status: map[string]int{get: http.StatusNotFound}}
	wrote, err := EnsureISMPolicy(ctx, d, "signalith", 400, true)
	if err != nil || !wrote {
		t.Fatal(wrote, err)
	}
	if want := []string{get, put, add}; !slices.Equal(d.sent, want) {
		t.Fatalf("sent %q, want %q", d.sent, want)
	}

	// The same one: kept, and indices made before are put under it.
	d = &osDoer{answers: map[string]string{get: storedPolicy(t, ISMPolicy("signalith", 400), 3, 1)}}
	if wrote, err := EnsureISMPolicy(ctx, d, "signalith", 400, false); err != nil || wrote {
		t.Fatal(wrote, err)
	}
	if want := []string{get, add}; !slices.Equal(d.sent, want) {
		t.Fatalf("sent %q, want %q", d.sent, want)
	}

	// An install keeps the days chosen before.
	d = &osDoer{answers: map[string]string{get: storedPolicy(t, ISMPolicy("signalith", 90), 3, 1)}}
	if wrote, err := EnsureISMPolicy(ctx, d, "signalith", 400, true); err != nil || wrote {
		t.Fatal(wrote, err)
	}

	// New days: updated only if unchanged since read, and the indices
	// moved to the new version.
	d = &osDoer{answers: map[string]string{get: storedPolicy(t, ISMPolicy("signalith", 400), 3, 2)}}
	if wrote, err := EnsureISMPolicy(ctx, d, "signalith", 30, false); err != nil || !wrote {
		t.Fatal(wrote, err)
	}
	if want := []string{get, put + "?if_seq_no=3&if_primary_term=2", change, add}; !slices.Equal(d.sent, want) {
		t.Fatalf("sent %q, want %q", d.sent, want)
	}
	if days, ok := ISMKeepDays(mustJSON(t, d.bodies[1]), "signalith"); !ok || days != 30 {
		t.Errorf("wrote keep_days %d, %v", days, ok)
	}

	// Refused: said.
	d = &osDoer{status: map[string]int{get: http.StatusNotFound, put: http.StatusForbidden}}
	if _, err := EnsureISMPolicy(ctx, d, "signalith", 30, false); err == nil {
		t.Fatal("no error when the policy was refused")
	}
	if _, err := EnsureISMPolicy(ctx, d, "signalith", -1, false); err == nil {
		t.Fatal("negative days taken")
	}
	// Reading it: none.
	d = &osDoer{status: map[string]int{get: http.StatusNotFound}}
	if _, err := ReadISMPolicy(ctx, d, "signalith"); !errors.Is(err, ErrNoISMPolicy) {
		t.Fatal(err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
