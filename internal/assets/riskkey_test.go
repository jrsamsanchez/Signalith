// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package assets

import (
	"slices"
	"testing"
)

// TestRiskKey files a person's or host's names under one (UI-AN-09).
func TestRiskKey(t *testing.T) {
	s, _ := NewStore("")
	if _, err := s.SetAssets([]byte("host,ip,cidr,priority\nws-fin-07,192.0.2.26,,high\n,,10.9.0.0/16,low\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetIdentities([]byte("identity,name\ndan.sato|CORP\\dan.sato|dan.sato@corp.example,Dan Sato\n")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ typ, v, want string }{
		{"user", "CORP\\dan.sato", "dan.sato"},
		{"user", "dan.sato@corp.example", "dan.sato"},
		{"system", "192.0.2.26", "ws-fin-07"},
		{"system", "WS-FIN-07.corp.example", "ws-fin-07"},
	} {
		k, aliases, ok := s.RiskKey(c.typ, c.v)
		if !ok || k != c.want || !slices.Contains(aliases, k) {
			t.Errorf("RiskKey(%s, %s) = %q %v %v", c.typ, c.v, k, aliases, ok)
		}
	}
	// An address inside a range is one of many hosts; other is never merged.
	for _, c := range []struct{ typ, v string }{{"system", "10.9.1.1"}, {"user", "eve"}, {"other", "dan.sato"}, {"system", ""}} {
		if k, _, ok := s.RiskKey(c.typ, c.v); ok {
			t.Errorf("RiskKey(%s, %s) = %q", c.typ, c.v, k)
		}
	}
}
