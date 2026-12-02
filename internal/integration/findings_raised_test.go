// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/findings"
)

// A finding a catch-up run raised for an old slot is found by when it was
// raised, so the dispatcher and playbooks read it (DET3-02).
func TestFindingsRaisedSince(t *testing.T) {
	cl, _, prefix := setup(t)
	ctx := context.Background()
	fs := findings.NewOpenSearch(cl, prefix)
	if err := fs.EnsureIndex(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	slot := now.Add(-3 * time.Hour)
	mk := func(id string, created, raised time.Time) {
		t.Helper()
		f := &findings.Finding{ID: id, DetectionID: "d", Title: id, Severity: "high", Urgency: "high",
			Status: findings.StatusNew, Created: created, Updated: created, RaisedAt: raised}
		if !raised.IsZero() {
			s := created
			f.Slot = &s
		}
		if err := fs.Create(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	mk("late", slot, now)
	mk("old", slot, time.Time{})
	mk("new", now, time.Time{})
	list, _, err := fs.Search(ctx, findings.Filter{RaisedSince: now.Add(-30 * time.Minute), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range list {
		got[f.ID] = true
	}
	if len(got) != 2 || !got["late"] || !got["new"] {
		t.Errorf("raised since found %v, want late and new", got)
	}
}
