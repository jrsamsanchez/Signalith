// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

func TestCheckNewPassword(t *testing.T) {
	for _, c := range []struct {
		user, pw string
		want     error
	}{
		// Common passwords, whatever the case.
		{"alice", "password", ErrCommonPassword},
		{"alice", "PassWord1", ErrCommonPassword},
		{"alice", "iloveyou", ErrCommonPassword},
		{"alice", "changeme", ErrCommonPassword},
		{"alice", "QWERTYUIOP", ErrCommonPassword},
		// Common passwords with digits or symbols at the end, or with
		// look-alike characters for letters (UI-ACC-01, SH-14).
		{"alice", "password123", ErrCommonPassword},
		{"alice", "P@ssw0rd", ErrCommonPassword},
		{"alice", "admin123", ErrCommonPassword},
		{"alice", "password1!", ErrCommonPassword},
		{"alice", "welcome123", ErrCommonPassword},
		{"alice", "monkey123", ErrCommonPassword},
		{"alice", "dragon123", ErrCommonPassword},
		{"alice", "p@ssword1", ErrCommonPassword},
		{"alice", "administrator", ErrCommonPassword},
		{"alice", "password@123", ErrCommonPassword},
		{"alice", "Admin2024", ErrCommonPassword},
		{"alice", "W3lc0me!2026", ErrCommonPassword},
		{"alice", "Sunsh1ne99", ErrCommonPassword},
		{"alice", "football!!!", ErrCommonPassword},
		// Only the whole password is judged: a passphrase that holds
		// common words, or has digits in the middle, is not refused.
		{"alice", "password manager for my dog", nil},
		{"alice", "dragon-mountain-tea-41", nil},
		{"alice", "admin console 2024 key", nil},
		{"alice", "monkey1234wrench", nil},
		// Too little is left after the digits to look up.
		{"alice", "abc12345!", nil},
		// Repeated and sequential runs.
		{"alice", "qqqqqqqqq", ErrSequencePassword},
		{"alice", "zzzzzzzzzzzz", ErrSequencePassword},
		{"alice", "abcabcabc", ErrSequencePassword},
		{"alice", "xy12xy12xy12", ErrSequencePassword},
		{"alice", "23456789", ErrSequencePassword},
		{"alice", "abcdefghij", ErrSequencePassword},
		{"alice", "ZYXWVUTS", ErrSequencePassword},
		{"alice", "76543210", ErrSequencePassword},
		// The username, in any case and anywhere in the password.
		{"jlee", "jlee-at-work", ErrUsernamePassword},
		{"Jlee", "my JLEE pass 7", ErrUsernamePassword},
		{"admin", "superadmin-77", ErrUsernamePassword},
		// A short username is not looked for.
		{"al", "al-paints-boats", nil},
		{"", "a long enough pass", nil},
		// The product's name with only digits or symbols around it.
		{"alice", "Signalith1", ErrProductPassword},
		{"alice", "signalith2026!", ErrProductPassword},
		{"alice", "!!SIGNALITH!!", ErrProductPassword},
		{"alice", "signalith rocks", nil},
		// Good passwords.
		{"alice", "correct horse battery", nil},
		{"alice", "kq7m-3xhp-9tvd-w2fa", nil},
		{"alice", "s3cret-passphrase", nil},
	} {
		// The rules other than length, checked on their own so that
		// short examples can show them.
		if err := checkRules(c.user, NormalizePassword(c.pw)); !errors.Is(err, c.want) {
			t.Errorf("%s %q: %v, want %v", c.user, c.pw, err, c.want)
		}
	}
	// The same rules at the length a new password needs.
	for _, c := range []struct {
		user, pw string
		want     error
	}{
		{"alice", "Password12345678", ErrCommonPassword},
		{"alice", "zzzzzzzzzzzzzzzz", ErrSequencePassword},
		{"jlee", "jlee-at-work-today", ErrUsernamePassword},
		{"alice", "signalith2026!!!", ErrProductPassword},
		{"alice", "correct horse battery", nil},
		{"alice", "fifteen-chars-x", nil},
	} {
		if err := CheckNewPassword(c.user, c.pw); !errors.Is(err, c.want) {
			t.Errorf("%s %q: %v, want %v", c.user, c.pw, err, c.want)
		}
	}
	// The length rules come first: at least 15 characters (SH-14), counted
	// in characters, not bytes.
	for _, pw := range []string{"abc", "s3cret-pass", "fourteen-chars"} {
		if err := CheckNewPassword("alice", pw); err == nil || !strings.Contains(err.Error(), "at least 15") {
			t.Errorf("short %q: %v", pw, err)
		}
	}
	if err := CheckNewPassword("alice", "日本語のとても長い合言葉です鳥"); err != nil {
		t.Errorf("15 characters in another script: %v", err)
	}
	if err := CheckNewPassword("alice", strings.Repeat("xyz", 86)); err == nil || !strings.Contains(err.Error(), "at most 256") {
		t.Errorf("long: %v", err)
	}
	if !strings.Contains(ErrCommonPassword.Error(), "commonly used one") {
		t.Errorf("message %q", ErrCommonPassword)
	}
}

// Every entry of the list that the length rules allow is refused, and
// the shorter ones are there to be found once digits or symbols are
// stripped: they end with a letter. The list is sorted, in lower case,
// with about 100,000 common passwords behind it.
func TestCommonPasswordList(t *testing.T) {
	list := commonPasswords()
	if len(list) < 50000 {
		t.Fatalf("%d common passwords", len(list))
	}
	if !slices.IsSorted(list) {
		t.Error("the list is not sorted")
	}
	for _, pw := range list {
		if pw != strings.ToLower(pw) || pw != NormalizePassword(pw) || len([]rune(pw)) < minCommonBase {
			t.Errorf("list entry %q", pw)
		}
		if len([]rune(pw)) < minKeptPasswordLength {
			r := []rune(pw)
			if !unicode.IsLetter(r[len(r)-1]) {
				t.Errorf("short entry %q can never be found", pw)
			}
			if err := checkRules("", pw+"2024!"); !errors.Is(err, ErrCommonPassword) && !errors.Is(err, ErrSequencePassword) {
				t.Errorf("%q with digits added: %v", pw, err)
			}
			continue
		}
		if err := checkRules("", pw); err == nil {
			t.Errorf("%q accepted", pw)
		}
	}
}

// The temporary passwords Signalith makes up always pass.
func TestGeneratedPasswordsPass(t *testing.T) {
	for range 2000 {
		if pw := GeneratePassword(); CheckNewPassword("someone", pw) != nil {
			t.Fatalf("%q: %v", pw, CheckNewPassword("someone", pw))
		}
	}
}

// Adding a user and setting a password check the new password against the
// username; a password stored before is not checked again at sign-in.
func TestStoreChecksNewPasswords(t *testing.T) {
	s := NewMemory()
	ctx := context.Background()
	in := newUser("mallory", Viewer)
	in.Password = "Password1234567"
	_, err := s.Create(ctx, in)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "password" || !errors.Is(err, ErrCommonPassword) {
		t.Fatalf("common password: %v", err)
	}
	in.Password = "mallory-2026-at-work"
	if _, err := s.Create(ctx, in); !errors.Is(err, ErrUsernamePassword) {
		t.Fatalf("username in password: %v", err)
	}
	in.Password = "temporary-passphrase"
	if _, err := s.Create(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetPassword(ctx, "mallory", "qwqwqwqwqwqwqwqw", false); !errors.Is(err, ErrSequencePassword) {
		t.Errorf("sequence: %v", err)
	}
	if _, err := s.SetPassword(ctx, "mallory", GeneratePassword(), true); err != nil {
		t.Errorf("generated: %v", err)
	}
	// A weak password already stored still signs in.
	s.mu.Lock()
	h, _ := HashPassword("password")
	s.hashes["mallory"] = h
	s.mu.Unlock()
	if !s.CheckPassword("mallory", "password") {
		t.Error("a stored password was checked against the new password rules")
	}
	// So does one shorter than MinPasswordLength from an older version,
	// and it is hashed again at the current cost (SH-14).
	old, err := bcrypt.GenerateFromPassword([]byte("ten-chars!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.b.Change(ctx, "test", "mallory", "", func(r *Record) error { r.Hash = string(old); return nil }); err != nil {
		t.Fatal(err)
	}
	if !s.CheckPassword("mallory", "ten-chars!") {
		t.Error("a short password from an older version no longer signs in")
	}
	if c, err := bcrypt.Cost([]byte(s.PasswordVersion("mallory"))); err != nil || c != hashCost {
		t.Errorf("short password not hashed again: cost %d (%v)", c, err)
	}
	if !s.CheckPassword("mallory", "ten-chars!") {
		t.Error("a short password no longer signs in after it was hashed again")
	}
}
