// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"encoding/json"
	"os"
	"testing"
)

// TestBadgeNamesMatchThePage keeps the server's name rules and the badge
// check page in step: every name in tools/learn/badge-names.json must be
// accepted unchanged here, and badgecheck.mjs checks the page accepts it.
func TestBadgeNamesMatchThePage(t *testing.T) {
	b, err := os.ReadFile("../../tools/learn/badge-names.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Names []string }
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Names) < 10 {
		t.Fatalf("only %d names", len(f.Names))
	}
	for _, n := range f.Names {
		got, err := CleanBadgeName(n)
		if err != nil || got != n {
			t.Errorf("CleanBadgeName(%q) = %q, %v; want it unchanged", n, got, err)
		}
	}
}
