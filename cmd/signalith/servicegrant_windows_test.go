// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/jrsamsanchez/signalith/internal/securefile"
)

// A junction in a data folder is checked as the folder it leads to, so
// one that leads to the Windows folder is refused like that folder. The
// check always refuses here, so nothing is changed.
func TestGrantServiceAccessFollowsJunctions(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "archive")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	var seen string
	err := grantServiceAccess(link, "S-1-5-80-0", modifyAccess, true, func(p string) string {
		seen = p
		return "test"
	})
	var r *refusedError
	if !errors.As(err, &r) {
		t.Fatalf("grantServiceAccess = %v, want refused", err)
	}
	want, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	if !winEqual(seen, want) {
		t.Errorf("checked %s, want %s", seen, want)
	}
	l := windowsGrantLimits(filepath.Join(`C:\Program Files\Signalith`, "signalith.exe"), `C:\ProgramData\Signalith`)
	if sys := os.Getenv("SystemRoot"); sys != "" && l.refusal(sys+`\System32`) == "" {
		t.Errorf("%s is not refused by this computer's limits: %+v", sys, l)
	}
}

// The service account may read signalith.yaml but not change, delete or
// rename it, though the folder lets it change what else is in there.
func TestDenyConfigChanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "signalith.yaml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sid := "S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555"
	if err := grantAccess(dir, sid, modifyAccess, true); err != nil {
		t.Fatal(err)
	}
	if err := denyConfigChanges(path, sid); err != nil {
		t.Fatal(err)
	}
	if deny := deniedTo(t, path, sid); deny&configChangeRights != configChangeRights {
		t.Errorf("denied %#x on signalith.yaml, want %#x", deny, configChangeRights)
	}
	// An admin command that writes the file again (a new file renamed
	// into place) keeps the denial.
	if err := securefile.WriteFile(path, []byte("server: {listen: 127.0.0.1:9000}\n")); err != nil {
		t.Fatal(err)
	}
	if deny := deniedTo(t, path, sid); deny&configChangeRights != configChangeRights {
		t.Errorf("after a rewrite, denied %#x on signalith.yaml, want %#x", deny, configChangeRights)
	}
}

// deniedTo returns the rights path's access list denies to sid.
func deniedTo(t *testing.T, path, sid string) windows.ACCESS_MASK {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("no access list: %v", err)
	}
	var deny windows.ACCESS_MASK
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() == sid {
			deny |= ace.Mask
		}
	}
	return deny
}
