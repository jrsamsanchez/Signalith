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
	// The headroom is bounded too.
	for c.Size() <= MaxBytes+Headroom {
		c.History = append(c.History, c.History...)
	}
	owner := "bob"
	assign := GuardSize(func(c *Case) (bool, error) { return c.Apply(Update{Owner: &owner}, "u", now), nil })
	if _, err := assign(c); !errors.Is(err, ErrTooBig) {
		t.Errorf("change past the headroom: %v", err)
	}
}
