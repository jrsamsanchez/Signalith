// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// Passwords are compared in Unicode form NFKC, so the same password typed
// with a composed or a decomposed accent, or in full-width characters,
// matches. A hash made before from the password as typed still matches it.
func TestPasswordNormalization(t *testing.T) {
	composed := "café-Schön-2026"     // é and ö as one character each
	decomposed := "café-Schön-2026" // e and o followed by combining marks
	h, err := HashPassword(decomposed)
	if err != nil {
		t.Fatal(err)
	}
	if !ComparePassword(h, composed) || !ComparePassword(h, decomposed) {
		t.Error("the two spellings of the same password do not both match")
	}
	if ComparePassword(h, "cafe-Schon-2026") {
		t.Error("the accents were dropped")
	}
	full := "ｐａｓｓ-７３１２" // ｐａｓｓ-７３１２
	hf, err := HashPassword(full)
	if err != nil {
		t.Fatal(err)
	}
	if !ComparePassword(hf, "pass-7312") {
		t.Error("full-width characters do not match their ASCII form")
	}

	// A hash made from a password not in NFKC, before normalization.
	old, err := bcrypt.GenerateFromPassword([]byte(decomposed), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if !ComparePassword(string(old), decomposed) {
		t.Error("a hash made before normalization no longer matches")
	}

	// The rules check the normalized password: full-width password1234567
	// and abcdefghijklmno are the common password or sequence they look like.
	if err := CheckNewPassword("", "ｐａｓｓｗｏｒｄ１２３４５６７"); err != ErrCommonPassword {
		t.Errorf("full-width password1234567: %v", err)
	}
	if err := CheckNewPassword("", "ａｂｃｄｅｆｇｈｉｊｋｌｍｎｏ"); err != ErrSequencePassword {
		t.Errorf("full-width abcdefghijklmno: %v", err)
	}
}

// A huge password sent to the sign-in page is not normalized, so it costs
// no more than any other wrong password.
func TestHugePasswordIsNotNormalized(t *testing.T) {
	huge := strings.Repeat("ﷺ", maxNormalizeBytes) // expands 18 times under NFKC
	if NormalizePassword(huge) != huge {
		t.Error("a password over the limit was normalized")
	}
	at := strings.Repeat("ａ", maxNormalizeBytes/3) // full-width a, 3 bytes each
	if got := NormalizePassword(at); got != strings.Repeat("a", maxNormalizeBytes/3) {
		t.Error("a password at the limit was not normalized")
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if ComparePassword(h, huge) {
		t.Error("a huge password matched")
	}
	WasteTime(huge)
	if _, err := HashPassword(huge); err == nil {
		t.Error("a huge password was accepted")
	}
}
