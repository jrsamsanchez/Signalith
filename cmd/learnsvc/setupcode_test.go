// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/learnsvc"
)

func newCodeFS(t *testing.T) {
	t.Helper()
	h := newHelperFS(t)
	oldIssue, oldCheck := issueFile, safetyCheck
	t.Cleanup(func() { issueFile, safetyCheck = oldIssue, oldCheck })
	issueFile = filepath.Join(h.dir, "run", "issue.d", "learnsvc-setup.issue")
	safetyCheck = func() error { return nil }
}

// The code's text is on tmpfs and its hash is on disk. After a reboot the
// hourly run must show a new code instead of trusting the stored one,
// or the login screen stays empty for a day (T-01).
func TestSetupCodeComesBackAfterAReboot(t *testing.T) {
	newCodeFS(t)
	if err := showCode(false, true); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(codeFile())
	if err != nil {
		t.Fatal(err)
	}
	shown, _ := os.ReadFile(issueFile)
	if !strings.Contains(string(shown), learnsvc.SetupIssueMark) {
		t.Fatalf("login screen text has no code: %q", shown)
	}

	// Same boot, an hour later: the code on the screen stays.
	if err := showCode(false, true); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(codeFile()); string(again) != string(first) {
		t.Fatal("a code that is still on the screen was replaced")
	}

	// A reboot empties /run.
	os.Remove(issueFile)
	if err := showCode(false, true); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(codeFile()); string(again) == string(first) {
		t.Fatal("after a reboot the old code was kept although it is no longer on the screen")
	}
	if shown, _ := os.ReadFile(issueFile); !strings.Contains(string(shown), learnsvc.SetupIssueMark) {
		t.Fatalf("after a reboot the login screen has no code: %q", shown)
	}
}

// When the machine is not safe for setup the earlier code stops working
// and the login screen says why (T-02).
func TestFailedSafetyCheckRevokesTheCode(t *testing.T) {
	newCodeFS(t)
	if err := showCode(false, false); err != nil {
		t.Fatal(err)
	}
	safetyCheck = func() error { return errors.New("something is listening on port 22") }
	for _, ifNeeded := range []bool{true, false} {
		if err := showCode(false, ifNeeded); err == nil {
			t.Fatal("a code was made on an unsafe machine")
		}
		if _, err := os.Lstat(codeFile()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the old code is still stored: %v", err)
		}
		shown, _ := os.ReadFile(issueFile)
		if strings.Contains(string(shown), learnsvc.SetupIssueMark) || !strings.Contains(string(shown), "no setup code, because something is listening on port 22") {
			t.Fatalf("login screen text: %q", shown)
		}
	}
}
