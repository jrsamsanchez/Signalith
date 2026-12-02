// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"testing"
	"time"
)

// TestCapEventAge: an event's own time is held below the days after
// which a category compacts or moves days to cold storage, whose indices
// take no more writes (ING3-02); categories without either leave it be.
func TestCapEventAge(t *testing.T) {
	day := 24 * time.Hour
	for _, c := range []struct {
		name     string
		s        Settings
		writable int
		in, want time.Duration
	}{
		{"nothing compacts", Settings{Default: Policy{KeepDays: 90}}, 0, 60 * day, 60 * day},
		{"compacts after 5 days", Settings{Default: Policy{KeepDays: 90, CompactAfterDays: 5}}, 5, 60 * day, 5 * day},
		{"cold after 3 days in one category", Settings{Default: Policy{KeepDays: 90, CompactAfterDays: 30},
			Policies: map[string]Policy{"network_traffic": {KeepDays: 90, ColdAfterDays: 3}}}, 3, 7 * day, 3 * day},
		{"already shorter", Settings{Default: Policy{KeepDays: 90, CompactAfterDays: 14}}, 14, 7 * day, 7 * day},
		{"findings do not count", Settings{Default: Policy{KeepDays: 90},
			Policies: map[string]Policy{Findings: {KeepDays: 30}}}, 0, 7 * day, 7 * day},
	} {
		if got := c.s.ShortestWritableDays(); got != c.writable {
			t.Errorf("%s: ShortestWritableDays = %d, want %d", c.name, got, c.writable)
		}
		if got := c.s.CapEventAge(c.in); got != c.want {
			t.Errorf("%s: CapEventAge(%v) = %v, want %v", c.name, c.in, got, c.want)
		}
	}
}
