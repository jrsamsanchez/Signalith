// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterauth

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/users"
)

// A short password seen at sign-in travels with the shared user, tied to
// the hash it was seen with: a server of an older version that gives the
// user a new password keeps the field as it was, and it then no longer
// counts (re-check C, 2).
func TestShortPasswordSeenShared(t *testing.T) {
	seen := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	r := users.Record{User: users.User{Username: "jlee", Role: users.Viewer, Source: users.SourceLocal, ShortPasswordSeen: seen,
		Created: seen, Updated: seen}, Hash: "$2a$12$abcdefghijklmnopqrstuvfirst", Epoch: 1}
	b, err := bodyOf(r, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := record(b, "", nil); !got.ShortPasswordSeen.Equal(seen) {
		t.Errorf("read back: %v", got.ShortPasswordSeen)
	}
	raw, _ := json.Marshal(b)
	var older map[string]any
	_ = json.Unmarshal(raw, &older)
	older["password_hash"] = "$2a$12$zyxwvutsrqponmlkjihgfesecond"
	raw, _ = json.Marshal(older)
	var nb UserBody
	if err := json.Unmarshal(raw, &nb); err != nil {
		t.Fatal(err)
	}
	if got := record(&nb, "", nil); !got.ShortPasswordSeen.IsZero() {
		t.Errorf("a mark for another hash counted: %v", got.ShortPasswordSeen)
	}
	// Nothing about the password but the hash's salt, which the body
	// holds anyway, names it.
	if b.ShortPasswordFor != "abcdefghijklmnopqrstuv" {
		t.Errorf("short_password_for = %q", b.ShortPasswordFor)
	}
}
