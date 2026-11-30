// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/assets"
)

// TestRiskFiledUnderOneName files risk to any of a person's names under
// the identity list's first one, so thresholds add it up (UI-AN-09).
func TestRiskFiledUnderOneName(t *testing.T) {
	a, _ := assets.NewStore("")
	if _, err := a.SetIdentities([]byte("identity,priority\ndan.sato|CORP\\dan.sato,medium\n")); err != nil {
		t.Fatal(err)
	}
	d := &Detection{ID: "x", Title: "t", Risk: &Risk{Score: 40, Objects: []RiskObject{{Field: "user", Type: "user"}, {Field: "src_user", Type: "user"}}}}
	evs := RiskEvents(d, map[string]any{"user": "CORP\\dan.sato", "src_user": "dan.sato"}, "k", a, time.Now())
	if len(evs) != 1 || evs[0].Object != "dan.sato" || evs[0].Fields["user"] != "CORP\\dan.sato" {
		t.Fatalf("events = %+v", evs)
	}
	evs = RiskEvents(d, map[string]any{"user": "eve"}, "k", a, time.Now())
	if len(evs) != 1 || evs[0].Object != "eve" {
		t.Errorf("unlisted = %+v", evs)
	}
}
