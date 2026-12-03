// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The lab installs the Go of go.mod only if its tarball matches
// lab/go.sha256, so a Go bump must move the pinned checksums with it (CI's
// lab job checks them against what go.dev publishes).
func TestLabPinsTheGoOfGoMod(t *testing.T) {
	mod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^go (\S+)\r?$`).FindSubmatch(mod)
	if m == nil {
		t.Fatal("no go line in go.mod")
	}
	sums, err := os.ReadFile("lab/go.sha256")
	if err != nil {
		t.Fatal(err)
	}
	pinned := map[string]bool{}
	line := regexp.MustCompile(`^[0-9a-f]{64}  (\S+)$`)
	for _, l := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		f := line.FindStringSubmatch(strings.TrimSuffix(l, "\r"))
		if f == nil {
			t.Fatalf("lab/go.sha256: %q is not a sha256sum line", l)
		}
		pinned[f[1]] = true
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if file := "go" + string(m[1]) + ".linux-" + arch + ".tar.gz"; !pinned[file] {
			t.Errorf("lab/go.sha256 pins no checksum for %s", file)
		}
	}
}
