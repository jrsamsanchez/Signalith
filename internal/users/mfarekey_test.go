// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A user with a passkey who turns the authenticator app off and on again
// gets a new key, so a copy of the old one stops working; their recovery
// codes keep working until the new key is confirmed, which gives new ones
// (re-check C, 1).
func TestAppAgainGetsANewKey(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	clock := &mfaClock{time.Now().UTC()}
	s.Now = clock.now
	if _, err := s.Create(ctx, newUser("jdoe", Analyst)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPasskey(ctx, "jdoe", s.PasskeyHandle("jdoe"), Passkey{ID: []byte("key-1"), PublicKey: []byte("pub")}); err != nil {
		t.Fatal(err)
	}
	first, err := s.BeginMFA(ctx, "jdoe")
	if err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(time.Minute)
	old, err := s.ConfirmMFA(ctx, "jdoe", code(t, first, clock.t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RemoveApp(ctx, "jdoe"); err != nil {
		t.Fatal(err)
	}

	again, err := s.BeginMFA(ctx, "jdoe")
	if err != nil {
		t.Fatal(err)
	}
	if again == first {
		t.Fatal("the app got its old key back")
	}
	// While the new key waits, the old recovery codes work, and the
	// pending key is kept encrypted.
	if res, err := s.UseMFACode(ctx, "jdoe", old[0]); err != nil || res.Kind != CodeRecovery {
		t.Fatalf("old recovery code while pending: %+v %v", res, err)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), again) || !strings.Contains(string(data), `"setup_secret": "enc:`) {
		t.Errorf("users file:\n%s", data)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Now = clock.now
	if m, _ := reopened.MFA("jdoe"); m.SetupSecret != again || m.Secret != first || !m.Pending {
		t.Fatalf("reopened: pending %v, setup key kept %v, old key kept %v", m.Pending, m.SetupSecret == again, m.Secret == first)
	}
	// A code from the old key does not confirm it.
	clock.t = clock.t.Add(time.Minute)
	if _, err := reopened.ConfirmMFA(ctx, "jdoe", code(t, first, clock.t)); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("confirmed with the old key: %v", err)
	}
	codes, err := reopened.ConfirmMFA(ctx, "jdoe", code(t, again, clock.t))
	if err != nil || len(codes) != RecoveryCodes {
		t.Fatalf("confirm: %d codes, %v", len(codes), err)
	}
	m, _ := reopened.MFA("jdoe")
	if m.Secret != again || m.SetupSecret != "" || !m.AppOn() || len(m.Passkeys) != 1 {
		t.Fatalf("after confirming: new key %v, setup key left %v, app %v", m.Secret == again, m.SetupSecret != "", m.AppOn())
	}
	// The old codes and the old key are gone; the new ones work.
	if _, err := reopened.UseMFACode(ctx, "jdoe", old[1]); !errors.Is(err, ErrWrongCode) {
		t.Errorf("old recovery code after confirming: %v", err)
	}
	clock.t = clock.t.Add(time.Minute)
	if _, err := reopened.UseMFACode(ctx, "jdoe", code(t, first, clock.t)); !errors.Is(err, ErrWrongCode) {
		t.Errorf("old key's code: %v", err)
	}
	if res, err := reopened.UseMFACode(ctx, "jdoe", codes[0]); err != nil || res.Kind != CodeRecovery {
		t.Errorf("new recovery code: %+v %v", res, err)
	}
	if res, err := reopened.UseMFACode(ctx, "jdoe", code(t, again, clock.t)); err != nil || res.Kind != CodeApp {
		t.Errorf("new key's code: %+v %v", res, err)
	}

	// Starting again while one waits gives yet another key; stopping the
	// set-up keeps the codes and drops the waiting key.
	if _, err := reopened.RemoveApp(ctx, "jdoe"); err != nil {
		t.Fatal(err)
	}
	third, _ := reopened.BeginMFA(ctx, "jdoe")
	fourth, _ := reopened.BeginMFA(ctx, "jdoe")
	if third == again || fourth == third || fourth == again {
		t.Error("a set-up started again reused a key")
	}
	if _, err := reopened.RemoveApp(ctx, "jdoe"); err != nil {
		t.Fatal(err)
	}
	if m, _ := reopened.MFA("jdoe"); m.SetupSecret != "" || m.Pending || !m.NoApp || m.Secret != again {
		t.Errorf("set-up stopped: %+v", m)
	}
	if res, err := reopened.UseMFACode(ctx, "jdoe", codes[1]); err != nil || res.Kind != CodeRecovery {
		t.Errorf("recovery code after stopping the set-up: %+v %v", res, err)
	}
}
