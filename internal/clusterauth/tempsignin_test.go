// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package clusterauth

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/users"
)

// When a temporary password was set travels with the shared user, tied
// to the hash it was set with. A server of an older version keeps the
// field as it is when it sets another password, so a field that names
// another hash is left out and the expiry counts from Updated (SH-12). A
// body without the field, as older versions write it, reads as before.
func TestTempSignInSetShared(t *testing.T) {
	set := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	r := users.Record{User: users.User{Username: "jlee", Role: users.Viewer, Source: users.SourceLocal, MustChangePassword: true,
		TempSignInSet: set, Created: set, Updated: set.Add(time.Hour)}, Hash: "$2a$04$first", Epoch: 1}
	b, err := bodyOf(r, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := record(b, "", nil); !got.TempSignInSet.Equal(set) {
		t.Errorf("read back: %v", got.TempSignInSet)
	}
	// An older server gives the user another temporary password: the hash
	// and Updated change, and its Extra keeps the fields as they were.
	raw, _ := json.Marshal(b)
	var older map[string]any
	json.Unmarshal(raw, &older)
	older["password_hash"] = "$2a$04$second"
	raw, _ = json.Marshal(older)
	var nb UserBody
	if err := json.Unmarshal(raw, &nb); err != nil {
		t.Fatal(err)
	}
	if got := record(&nb, "", nil); !got.TempSignInSet.IsZero() || !got.TempSignInSince().Equal(set.Add(time.Hour)) {
		t.Errorf("a field for another hash counted: %v", got.TempSignInSet)
	}
	// A body as an older version writes it.
	var plain UserBody
	if err := json.Unmarshal([]byte(`{"username":"jlee","role":"viewer","source":"local","must_change_password":true,"password_hash":"x","updated":"2026-01-02T03:04:05Z"}`), &plain); err != nil {
		t.Fatal(err)
	}
	if got := record(&plain, "", nil); !got.TempSignInSet.IsZero() || !got.TempSignInSince().Equal(set) {
		t.Errorf("an older body: %+v", got.User)
	}
}
