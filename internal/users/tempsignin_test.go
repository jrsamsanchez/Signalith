// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A temporary password's expiry counts from when it was set
// (TempSignInSet), not from the user's last change: an admin's edit
// leaves it, a new temporary password moves it, and a password the user
// chooses clears it. It is kept in the users file. A user written by an
// older version, without it, counts from Updated (SH-12).
func TestTempSignInSet(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.Now = func() time.Time { return at }
	u, err := s.Create(ctx, newUser("jlee", Viewer))
	if err != nil {
		t.Fatal(err)
	}
	set := at
	if !u.TempSignInSet.Equal(set) || !u.TempSignInSince().Equal(set) {
		t.Fatalf("after create: %v", u.TempSignInSet)
	}
	at = at.Add(3 * time.Hour)
	name := "J. Lee"
	if u, err = s.Update(ctx, "jlee", Change{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if !u.Updated.Equal(at) || !u.TempSignInSince().Equal(set) {
		t.Errorf("an edit moved the temporary password's clock: updated %v, since %v", u.Updated, u.TempSignInSince())
	}
	re, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := re.Get("jlee"); !u.TempSignInSince().Equal(set) {
		t.Errorf("from the file: %v", u.TempSignInSince())
	}
	at = at.Add(time.Hour)
	if u, err = s.SetPassword(ctx, "jlee", "another-temp-pass", true); err != nil || !u.TempSignInSet.Equal(at) {
		t.Errorf("a new temporary password: %v %v", u.TempSignInSet, err)
	}
	if u, err = s.SetPassword(ctx, "jlee", "my-own-new-pass", false); err != nil || !u.TempSignInSet.IsZero() {
		t.Errorf("the user's own password: %v %v", u.TempSignInSet, err)
	}
	old := User{Updated: at}
	if !old.TempSignInSince().Equal(at) {
		t.Error("a user without TempSignInSet does not count from Updated")
	}
}
