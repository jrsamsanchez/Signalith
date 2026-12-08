// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewerVersionOrder(t *testing.T) {
	order := []string{"v0.4.5", "v0.4.6-0.20261208010203-abcdefabcdef", "v0.4.6", "v0.5.0", "v1.0.0"}
	for i := 0; i+1 < len(order); i++ {
		a, ok1 := parseVersion(order[i])
		b, ok2 := parseVersion(order[i+1])
		if !ok1 || !ok2 || !a.less(b) || b.less(a) {
			t.Fatalf("%s should sort before %s", order[i], order[i+1])
		}
	}
	for _, bad := range []string{"0.4.5", "v0.4", "v0.4.x", "(devel)", "v-1.0.0"} {
		if _, ok := parseVersion(bad); ok {
			t.Fatalf("%q parsed as a version", bad)
		}
	}
}

func TestSetupCodeShape(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		c := randomCode()
		if len(c) != 34 || strings.Count(c, "-") != 6 || strings.ContainsAny(c, "IO01") {
			t.Fatalf("setup code %q has the wrong shape", c)
		}
		if seen[c] {
			t.Fatal("setup code repeated")
		}
		seen[c] = true
	}
}

// Root reads the service's files only as plain files inside its folder:
// no symlink out, no device, nothing over the cap (L4).
func TestRootReadsOnlyPlainServiceFiles(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	serviceUser = u.Username
	defer func() { serviceUser = "learnsvc" }()
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("root's secret"), 0o600)
	os.WriteFile(filepath.Join(dir, "learn.db"), []byte("db"), 0o600)
	os.Symlink(outside, filepath.Join(dir, "out"))
	os.Symlink("/dev/zero", filepath.Join(dir, "zero"))
	os.Symlink("learn.db", filepath.Join(dir, "inside"))
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if b, err := readOwned(r, "learn.db", 10); err != nil || string(b) != "db" {
		t.Fatalf("plain file: %q %v", b, err)
	}
	for _, name := range []string{"out", "zero", "inside"} {
		if b, err := readOwned(r, name, 1<<20); err == nil {
			t.Errorf("read through link %s: %q", name, b)
		}
	}
	if _, err := readOwned(r, "learn.db", 1); err == nil {
		t.Error("size cap not kept")
	}
	if err := writeOwned(r, "out", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "root's secret" {
		t.Fatal("writeOwned wrote through a symlink")
	}
}
