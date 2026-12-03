// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

// TestMFARequiredDefault checks that a signalith.yaml without
// auth.mfa_required, or with it empty, requires two-step sign-in of
// admins, and that only off turns it off, in the file or on the page
// (SH-05 follow-up). A Config made in code keeps empty as off.
func TestMFARequiredDefault(t *testing.T) {
	for _, tc := range []struct{ extra, page, want string }{
		{"", "", "admins"},
		{"  mfa_required: \"\"\n", "", "admins"},
		{"  mfa_required: \"off\"\n", "", "off"},
		{"  mfa_required: everyone\n", "", "everyone"},
		{"", "settings:\n  auth.mfa_required:\n    value: \"off\"\n", "off"},
		{"  mfa_required: \"off\"\n", "settings:\n  auth.mfa_required:\n    value: \"\"\n", "admins"},
	} {
		path := writeConfig(t, tc.extra)
		if tc.page != "" {
			writePage(t, path, tc.page)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.MFARequiredMode(); got != tc.want {
			t.Errorf("file %q, page %q: MFARequiredMode = %q, want %q", tc.extra, tc.page, got, tc.want)
		}
	}
	if got := Default().MFARequiredMode(); got != "off" {
		t.Errorf("Default() = %q, want off", got)
	}
}
