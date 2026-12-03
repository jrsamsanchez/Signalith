// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// postremove.sh runs as root and leaves a marker in the state folder,
// which the service account owns. A link planted at the marker's name
// must be replaced, never written through (SH-23).
func TestPostremoveDoesNotFollowLinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("GNU mv only")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(state, ".package-removed")
	if err := os.Symlink(victim, marker); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("packages/postremove.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "postremove.sh")
	body := strings.ReplaceAll(string(src), "/var/lib/signalith", state)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", script, "remove").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("the link's target was written: %q", b)
	}
	fi, err := os.Lstat(marker)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("marker = %v, %v; want a regular file", fi, err)
	}
	left, _ := filepath.Glob(filepath.Join(state, ".package-removed.*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
