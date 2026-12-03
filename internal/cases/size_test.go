// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package cases

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestGuardSizeLetsAFullCaseClose: past the size limit, a change that adds
// a timeline entry is refused, but closing the case is not (WF3-06).
func TestGuardSizeLetsAFullCaseClose(t *testing.T) {
	now := time.Now().UTC()
	c := &Case{ID: "x", Title: "x", Status: "in_progress", Severity: "low"}
	for c.Size() <= MaxBytes {
		c.Entries = append(c.Entries, Entry{Kind: KindNote, Text: strings.Repeat("x", MaxTextLen)})
	}
	note := GuardSize(func(c *Case) (bool, error) {
		_, err := c.AddEntry(Entry{Kind: KindNote, Text: "more"}, "u", now)
		return err == nil, err
	})
	if _, err := note(c); !errors.Is(err, ErrTooBig) {
		t.Errorf("note past the limit: %v", err)
	}
	st, res := "resolved", strings.Repeat("r", MaxTextLen)
	closeIt := GuardSize(func(c *Case) (bool, error) {
		return c.Apply(Update{Status: &st, Resolution: &res}, "u", now), nil
	})
	if ok, err := closeIt(c); !ok || err != nil {
		t.Errorf("close past the limit: %v %v", ok, err)
	}
}

// TestGuardSizePastTheHeadroom: a case past its headroom, such as one
// stored too large before the limit existed, can still be closed,
// reopened and reassigned, but not grown by a large change or a new
// entity, and repeated small changes keep its history bounded.
func TestGuardSizePastTheHeadroom(t *testing.T) {
	now := time.Now().UTC()
	c := &Case{ID: "x", Title: "x", Status: "in_progress", Severity: "low"}
	for c.Size() <= MaxBytes+Headroom+(1<<20) {
		c.Entries = append(c.Entries, Entry{Kind: KindNote, Text: strings.Repeat("x", MaxTextLen)})
	}
	apply := func(u Update) (bool, error) {
		return GuardSize(func(c *Case) (bool, error) { return c.Apply(u, "u", now), nil })(c)
	}
	closed, open, short := "closed", "in_progress", "Contained."
	if ok, err := apply(Update{Status: &closed, Resolution: &short}); !ok || err != nil {
		t.Fatalf("close an oversized case: %v %v", ok, err)
	}
	// Repeated small changes past the headroom keep the last MaxHistory
	// changes, so the case stops growing.
	for len(c.History) < MaxHistory {
		c.Apply(Update{Status: &open}, "u", now)
		c.Apply(Update{Status: &closed}, "u", now)
	}
	start := c.Size()
	for i := range 10 {
		st := closed
		if i%2 == 0 {
			st = open
		}
		if ok, err := apply(Update{Status: &st}); !ok || err != nil {
			t.Fatalf("status change %d: %v %v", i, ok, err)
		}
		if len(c.History) != MaxHistory {
			t.Fatalf("history holds %d changes", len(c.History))
		}
	}
	if c.Status != closed || c.History[len(c.History)-1].To != closed {
		t.Errorf("last change not kept: %s %v", c.Status, c.History[len(c.History)-1])
	}
	if c.Size() > start+SmallChange {
		t.Errorf("small changes grew the case from %d to %d bytes", start, c.Size())
	}
	// Large changes and new entities are still refused (Modify then
	// drops the changed copy, which is why these come last).
	long := strings.Repeat("r", MaxTextLen)
	if _, err := apply(Update{Resolution: &long}); !errors.Is(err, ErrTooBig) {
		t.Errorf("long resolution past the headroom: %v", err)
	}
	entity := GuardSize(func(c *Case) (bool, error) { return c.AddEntity(Entity{Field: "user", Value: "eve"}), nil })
	if _, err := entity(c); !errors.Is(err, ErrTooBig) {
		t.Errorf("entity past the headroom: %v", err)
	}
}
