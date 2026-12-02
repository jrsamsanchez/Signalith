// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cases"
	"github.com/jrsamsanchez/signalith/internal/findings"
)

// TestRacingLinksLeaveFindingsListed links the same findings to two cases
// many times at once: each finding must end up listed by exactly the case
// it names (WF3-03).
func TestRacingLinksLeaveFindingsListed(t *testing.T) {
	ctx := context.Background()
	fs := findings.NewMemory()
	s := &Server{Cases: cases.NewMemory(), Findings: fs}
	now := time.Now().UTC()
	var ids []string
	for i := range 6 {
		id := fmt.Sprintf("f%d", i)
		ids = append(ids, id)
		if err := fs.Create(ctx, &findings.Finding{ID: id, Title: id, Severity: "low", Status: findings.StatusNew, Created: now, Updated: now}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"A", "B"} {
		if err := s.Cases.Create(ctx, &cases.Case{ID: id, Title: id, Severity: "low", Status: findings.StatusNew, Created: now, Updated: now}); err != nil {
			t.Fatal(err)
		}
	}
	for round := range 20 {
		var wg sync.WaitGroup
		for i := range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				target := []string{"A", "B"}[i%2]
				if _, failed, err := s.addCaseFindings(ctx, target, ids, "u"); err != nil || len(failed) > 0 {
					t.Errorf("link to %s: %v %v", target, err, failed)
				}
			}()
		}
		wg.Wait()
		a, _ := s.Cases.Get(ctx, "A")
		b, _ := s.Cases.Get(ctx, "B")
		for _, id := range ids {
			f, _ := fs.Get(ctx, id)
			inA, inB := slices.Contains(a.Findings, id), slices.Contains(b.Findings, id)
			if (f.CaseID == "A") != inA || (f.CaseID == "B") != inB {
				t.Fatalf("round %d: %s names case %q, A lists it %v, B lists it %v", round, id, f.CaseID, inA, inB)
			}
		}
	}
}
