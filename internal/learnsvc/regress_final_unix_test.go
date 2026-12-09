// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package learnsvc

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// FB-13: the key file is opened without following links and checked on
// the open file; a FIFO in its place is refused without hanging.
func TestRegress_FB13_KeyFileOpenIsChecked(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "badge.key")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := (&BadgeKey{Path: fifo}).Info(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was used as the key")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO key hung")
	}
	// A symlink to a good key is refused.
	good := filepath.Join(dir, "real.key")
	if _, _, err := (&BadgeKey{Path: good}).Ensure(time.Now()); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	os.Symlink(good, link)
	if _, err := (&BadgeKey{Path: link}).Info(); err == nil {
		t.Fatal("a symlinked key was used")
	}
	if _, err := (&BadgeKey{Path: good}).Info(); err != nil {
		t.Fatalf("the real key: %v", err)
	}
}
