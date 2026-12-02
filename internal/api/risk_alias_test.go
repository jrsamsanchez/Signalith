// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"testing"

	"github.com/jrsamsanchez/signalith/internal/assets"
	"github.com/jrsamsanchez/signalith/internal/search"
)

// TestRiskRowsMergeAliases folds the rows of one person's or host's names
// into one, with the names in aliases (UI-AN-09).
func TestRiskRowsMergeAliases(t *testing.T) {
	a, _ := assets.NewStore("")
	if _, err := a.SetAssets([]byte("host,ip\nws-fin-07,192.0.2.26\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetIdentities([]byte("identity\ndan.sato|CORP\\dan.sato\n")); err != nil {
		t.Fatal(err)
	}
	s := &Server{Assets: a}
	rows := s.mergeRiskAliases([]search.Row{
		{"risk_object": "192.0.2.26", "risk_object_type": "system", "risk_score": 935.0, "events": 10.0, "detections": 3.0, "last_seen": "2026-11-27T10:00:00Z"},
		{"risk_object": "ws-fin-07", "risk_object_type": "system", "risk_score": 665.0, "events": 5.0, "detections": 4.0, "last_seen": "2026-11-28T10:00:00Z"},
		{"risk_object": "CORP\\dan.sato", "risk_object_type": "user", "risk_score": 400.0, "events": 4.0, "detections": 2.0},
		{"risk_object": "eve", "risk_object_type": "user", "risk_score": 300.0, "events": 3.0, "detections": 1.0},
		{"risk_object": "dan.sato", "risk_object_type": "user", "risk_score": 180.0, "events": 2.0, "detections": 1.0},
	})
	if len(rows) != 3 {
		t.Fatalf("rows = %v", rows)
	}
	h := rows[0]
	if h["risk_object"] != "ws-fin-07" || h["risk_score"] != 1600.0 || h["events"] != 15.0 || h["detections"] != 4.0 ||
		h["last_seen"] != "2026-11-28T10:00:00Z" || len(h["aliases"].([]string)) != 1 {
		t.Errorf("host = %v", h)
	}
	if u := rows[1]; u["risk_object"] != "dan.sato" || u["risk_score"] != 580.0 || u["aliases"].([]string)[0] != "CORP\\dan.sato" {
		t.Errorf("user = %v", u)
	}
	if rows[2]["risk_object"] != "eve" {
		t.Errorf("unlisted = %v", rows[2])
	}
}
