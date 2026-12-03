// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// commonPasswordList is a gzip-compressed list of commonly used
// passwords, one per line, in NFKC and lower case, sorted. It comes from
// SecLists (see NOTICE), made with .github/scripts/common-passwords.py:
// about 100,000 of the most common passwords, less those the check finds
// through another entry (password1 through password, p@ssw0rd through
// password). Entries shorter than minKeptPasswordLength, the minimum when
// the list was made, are there to be found as what is left of a password
// after folding and stripping (commonForms); since the minimum became
// MinPasswordLength, longer entries are found that way too.
//
//go:embed common-passwords.txt.gz
var commonPasswordList []byte

// commonPasswords is commonPasswordList as a sorted list.
var commonPasswords = sync.OnceValue(func() []string {
	zr, err := gzip.NewReader(bytes.NewReader(commonPasswordList))
	if err != nil {
		panic("users: the common password list is damaged: " + err.Error())
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		panic("users: the common password list is damaged: " + err.Error())
	}
	list := strings.Fields(string(data))
	if !slices.IsSorted(list) {
		slices.Sort(list)
	}
	return list
})

// isCommonPassword reports whether lower, a password in NFKC and lower
// case, is a commonly used one, or one dressed up (commonForms).
func isCommonPassword(lower string) bool {
	list := commonPasswords()
	for _, f := range commonForms(lower) {
		if _, ok := slices.BinarySearch(list, f); ok {
			return true
		}
	}
	return false
}

// minCommonBase is the fewest characters a folded or stripped form of a
// password needs to be looked up: a password that is "abc" with digits
// after it is refused for other reasons or not at all.
const minCommonBase = 4

// leet folds the characters that commonly stand in for letters ("p@ssw0rd")
// back to the letters. 1 stands for i or l, so it is folded both ways.
var (
	leetI = strings.NewReplacer("@", "a", "4", "a", "0", "o", "3", "e", "5", "s", "$", "s", "7", "t", "!", "i", "1", "i")
	leetL = strings.NewReplacer("@", "a", "4", "a", "0", "o", "3", "e", "5", "s", "$", "s", "7", "t", "!", "i", "1", "l")
)

// commonForms returns the forms of lower to look up in the list: lower
// itself, lower without the digits and symbols at its end ("password123!"
// and "admin2024" are password and admin), and both of those with look-
// alike characters folded to letters ("P@ssw0rd1" is password). Only the
// whole password is judged this way: a long passphrase that merely holds
// a common word is not one of these forms.
// .github/scripts/common-passwords.py does the same.
func commonForms(lower string) []string {
	forms := []string{lower}
	add := func(f string) {
		if len([]rune(f)) >= minCommonBase && !slices.Contains(forms, f) {
			forms = append(forms, f)
		}
	}
	stripped := strings.TrimRightFunc(lower, func(r rune) bool { return !unicode.IsLetter(r) })
	for _, x := range []string{lower, stripped} {
		add(x)
		add(leetI.Replace(x))
		add(leetL.Replace(x))
	}
	return forms
}

// The reasons a new password is refused besides its length.
var (
	ErrCommonPassword   = errors.New("this password is a commonly used one, or one with only digits, symbols or look-alike characters changed; choose another")
	ErrSequencePassword = errors.New("this password is a repeated or sequential run of characters (such as aaaaaaaa, 12345678 or abcdefgh); choose another")
	ErrUsernamePassword = errors.New("this password contains the username; choose another")
	ErrProductPassword  = errors.New("this password is the word signalith with only digits or symbols added; choose another")
)

// CheckNewPassword checks a password someone chooses for the user named
// username, as NIST SP 800-63B asks: long enough, not too long,
// not a commonly used password (or one with digits or symbols added, or
// letters swapped for look-alikes), not a repeated or sequential run of
// characters, and not the username or the product's name dressed up. It
// checks the password as HashPassword keeps it, normalized.
// username may be empty when it is not known. Passwords already set are
// never checked again: this is for new ones only.
func CheckNewPassword(username, pw string) error {
	pw = NormalizePassword(pw)
	if err := checkLength(pw, MinPasswordLength); err != nil {
		return err
	}
	return checkRules(username, pw)
}

// checkRules is CheckNewPassword without the length rules, for pw
// already normalized.
func checkRules(username, pw string) error {
	lower := strings.ToLower(pw)
	// The narrower rules come first, so the reason given is the most
	// telling one: 12345678 is a sequence before it is common.
	if isRun(lower) {
		return ErrSequencePassword
	}
	if name := NormalizeUsername(username); len([]rune(name)) >= 3 && strings.Contains(lower, name) {
		return ErrUsernamePassword
	}
	if strings.TrimFunc(lower, func(r rune) bool { return !unicode.IsLetter(r) }) == "signalith" {
		return ErrProductPassword
	}
	if isCommonPassword(lower) {
		return ErrCommonPassword
	}
	return nil
}

// MaxPasswordLength is the longest password Signalith accepts, in
// characters: well past the 64 NIST SP 800-63B asks for, in any script.
const MaxPasswordLength = 256

// checkLength refuses a password shorter than minimum or too long.
func checkLength(pw string, minimum int) error {
	n := len([]rune(pw))
	if n < minimum {
		return fmt.Errorf("password must be at least %d characters", minimum)
	}
	if n > MaxPasswordLength {
		return fmt.Errorf("password must be at most %d characters", MaxPasswordLength)
	}
	return nil
}

// ShortPassword reports whether pw, a password someone signed in with, is
// shorter than MinPasswordLength: one set before that was the minimum.
func ShortPassword(pw string) bool {
	return len([]rune(NormalizePassword(pw))) < MinPasswordLength
}

// isRun reports whether pw is one character repeated ("aaaaaaaa"), a short
// group of up to four characters repeated ("abcabcabc"), or a run of
// characters that each come one after the other, up or down ("12345678",
// "abcdefgh", "87654321").
func isRun(pw string) bool {
	r := []rune(pw)
	for unit := 1; unit <= 4 && unit < len(r); unit++ {
		if len(r)%unit != 0 {
			continue
		}
		repeated := true
		for i := unit; i < len(r); i++ {
			if r[i] != r[i-unit] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}
	for _, step := range []rune{1, -1} {
		sequential := true
		for i := 1; i < len(r); i++ {
			if r[i]-r[i-1] != step {
				sequential = false
				break
			}
		}
		if sequential {
			return true
		}
	}
	return false
}
