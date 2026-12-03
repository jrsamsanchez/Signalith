// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestRemoveHomeWaitsForOpenFile: a jar the stopped service's Java process
// still has open for a moment does not stop OpenSearch's program folder
// being removed.
func TestRemoveHomeWaitsForOpenFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "OpenSearch")
	jar := filepath.Join(dir, "agent", "byte-buddy.jar")
	if err := os.MkdirAll(filepath.Dir(jar), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jar, []byte("jar"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Open as Java does, without delete sharing.
	name, err := windows.UTF16PtrFromString(jar)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err == nil || !homeInUse(err) {
		windows.CloseHandle(h)
		t.Fatalf("removing while the jar is open: %v, want a file in use", err)
	}
	go func() {
		time.Sleep(1500 * time.Millisecond)
		windows.CloseHandle(h)
	}()
	if err := removeHome(dir); err != nil {
		t.Fatalf("removeHome: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the folder is still there: %v", err)
	}
}
