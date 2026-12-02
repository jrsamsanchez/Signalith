// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// Wrong codes in a row are counted with the user, and past
// MaxCodeFailures codes from the app are refused until a recovery code is
// used (SH-06).
func TestMFACodesLockAfterWrongCodes(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	clock := &mfaClock{time.Now().UTC().Truncate(time.Second)}
	s.Now = clock.now
	if _, err := s.Create(ctx, newUser("jdoe", Analyst)); err != nil {
		t.Fatal(err)
	}
	secret, err := s.BeginMFA(ctx, "jdoe")
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := s.ConfirmMFA(ctx, "jdoe", code(t, secret, clock.t))
	if err != nil {
		t.Fatal(err)
	}
	wrong := func() string {
		// A six-digit code that is none of the three accepted now.
		c := code(t, secret, clock.t.Add(time.Hour))
		for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
			if c == code(t, secret, clock.t.Add(d)) {
				return "000000"
			}
		}
		return c
	}

	// A right code starts the count again.
	for range MaxCodeFailures - 1 {
		if _, err := s.UseMFACode(ctx, "jdoe", wrong()); !errors.Is(err, ErrWrongCode) || errors.Is(err, ErrCodesLocked) {
			t.Fatalf("wrong code: %v", err)
		}
	}
	if m, _ := s.MFA("jdoe"); m.Failures != MaxCodeFailures-1 || m.CodesLocked() {
		t.Fatalf("failures %d", m.Failures)
	}
	clock.t = clock.t.Add(30 * time.Second)
	if _, err := s.UseMFACode(ctx, "jdoe", code(t, secret, clock.t)); err != nil {
		t.Fatalf("right code: %v", err)
	}
	if m, _ := s.MFA("jdoe"); m.Failures != 0 {
		t.Fatalf("failures %d after a right code", m.Failures)
	}

	for i := range MaxCodeFailures {
		res, err := s.UseMFACode(ctx, "jdoe", wrong())
		if !errors.Is(err, ErrWrongCode) || res.Failures != i+1 {
			t.Fatalf("wrong code %d: %+v %v", i, res, err)
		}
	}
	// The count is kept in the users file, so it survives a restart and
	// is the same on every server.
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Now = clock.now
	if m, _ := s.MFA("jdoe"); !m.CodesLocked() {
		t.Fatalf("not locked after %d wrong codes", m.Failures)
	}
	clock.t = clock.t.Add(30 * time.Second)
	if _, err := s.UseMFACode(ctx, "jdoe", code(t, secret, clock.t)); !errors.Is(err, ErrCodesLocked) || !errors.Is(err, ErrWrongCode) {
		t.Fatalf("right app code while locked: %v", err)
	}
	if _, err := s.UseMFACode(ctx, "jdoe", "AAAAA-BBBBB"); !errors.Is(err, ErrWrongCode) || errors.Is(err, ErrCodesLocked) {
		t.Fatalf("wrong recovery code while locked: %v", err)
	}
	// A recovery code still works, and lifts it.
	if res, err := s.UseMFACode(ctx, "jdoe", recovery[0]); err != nil || res.Kind != CodeRecovery {
		t.Fatalf("recovery code while locked: %+v %v", res, err)
	}
	clock.t = clock.t.Add(30 * time.Second)
	if _, err := s.UseMFACode(ctx, "jdoe", code(t, secret, clock.t)); err != nil {
		t.Fatalf("app code after a recovery code: %v", err)
	}
}

// The count goes through the stored form, and a stored form without it
// (written by an older server) reads as none.
func TestMFAFailuresStored(t *testing.T) {
	keys := fileKeys()
	m := &MFA{Secret: NewMFASecret(), Since: time.Now().UTC(), Failures: 7}
	st, err := SealMFA(keys, MFAField("jdoe"), m)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Open(keys, MFAField("jdoe")); got.Failures != 7 {
		t.Errorf("failures %d after a round trip", got.Failures)
	}
	st.Failures = 0
	if got := st.Open(keys, MFAField("jdoe")); got.CodesLocked() {
		t.Error("locked without a count")
	}
}
