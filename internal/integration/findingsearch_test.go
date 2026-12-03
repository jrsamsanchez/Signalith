// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/findings"
)

// The findings search box finds findings holding every word typed, and a
// pasted host name as it is (UI-AN-04).
func TestFindingsTextSearch(t *testing.T) {
	cl, _, prefix := setup(t)
	ctx := context.Background()
	fs := findings.NewOpenSearch(cl, prefix)
	if err := fs.EnsureIndex(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, f := range []struct{ title, desc string }{
		{"Telnet open on jump-01", "Port 23 answers on jump-01."},
		{"CVE-2026-0001 on web-01", "A vulnerable package on web-01."},
		{"Port 01 open on db", "Jump server rules changed."},
		{"Brute force against jump-02", "Many failed logins."},
	} {
		if err := fs.Create(ctx, &findings.Finding{ID: "f" + string(rune('a'+i)), DetectionID: "d", Title: f.title, Description: f.desc,
			Severity: "medium", Status: findings.StatusNew, Created: now, Updated: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"_findings/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{
		"jump-01": 1, "Telnet open on jump": 1, `"open on jump"`: 1, "telnet": 1, "jump": 3, "web-01 vulnerable": 1, "01": 3,
	} {
		_, n, err := fs.Search(ctx, findings.Filter{Text: q})
		if err != nil || n != want {
			t.Errorf("%q: %d %v, want %d", q, n, err, want)
		}
	}
}
