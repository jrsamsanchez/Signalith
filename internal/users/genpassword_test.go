// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package users

import "testing"

// A generated password never contains a short user name, which the rules
// for new passwords refuse.
func TestGeneratePasswordForShortName(t *testing.T) {
	for i := 0; i < 20000; i++ {
		if pw := GeneratePasswordFor("ben"); CheckNewPassword("ben", pw) != nil {
			t.Fatalf("%q: %v", pw, CheckNewPassword("ben", pw))
		}
	}
}
