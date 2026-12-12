// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"testing"

	"github.com/jrsamsanchez/signalith/internal/query"
)

// Every shipped rule fits the query limits with room to spare, written
// as typed and as printed back, so a rule added near a limit is caught
// here rather than refused on a server.
func TestShippedRulesFitTheQueryLimits(t *testing.T) {
	builtin, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	_, packs, err := Packs()
	if err != nil {
		t.Fatal(err)
	}
	room := query.MaxQueryBytes * 3 / 4
	for _, d := range append(builtin, packs...) {
		q, err := query.Parse(d.Query)
		if err != nil {
			continue // rules that do not parse are other tests' business
		}
		printed := q.String()
		if len(d.Query) > room || len(printed) > room {
			t.Errorf("%s: %d bytes as written, %d printed; keep rules under %d", d.ID, len(d.Query), len(printed), room)
		}
		if _, err := query.Parse(printed); err != nil {
			t.Errorf("%s: printed form does not parse: %v", d.ID, err)
		}
	}
}
