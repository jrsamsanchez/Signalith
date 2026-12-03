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
// one in the config folder that leads out of it is refused, and one that
// leads into it is given. A folder set in the service's environment is
// taken as the folder a junction to it leads to.
func TestGrantServiceAccessFollowsJunctions(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "Signalith")
	elsewhere := filepath.Join(root, "elsewhere")
	inside := filepath.Join(config, "lookups")
	for _, d := range []string{config, elsewhere, inside} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	junction := func(link, target string) {
		t.Helper()
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			needOnCI(t, "mklink /J: %v %s", err, out)
		}
	}
	out := filepath.Join(config, "archive")
	junction(out, elsewhere)
	in := filepath.Join(root, "to-lookups")
	junction(in, inside)
	adminLink := filepath.Join(root, "admin-link")
	junction(adminLink, elsewhere)

	l := windowsGrantLimits(filepath.Join(`C:\Program Files\Signalith`, "signalith.exe"), config, nil)
	sid := "S-1-5-80-1111111111-2222222222-3333333333-4044444444-1555555555"
	var r *refusedError
	if err := grantServiceAccess(out, sid, modifyAccess, true, l.refusal); !errors.As(err, &r) {
		t.Fatalf("a junction out of the config folder: %v, want refused", err)
	}
	want, err := filepath.EvalSymlinks(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	if !winEqual(r.path, want) {
		t.Errorf("checked %s, want %s", r.path, want)
	}
	if err := grantServiceAccess(in, sid, modifyAccess, true, l.refusal); err != nil {
		t.Errorf("a junction into the config folder: %v", err)
	}
	// Named through a junction in the service's environment, the folder
	// it leads to is given.
	l = windowsGrantLimits(filepath.Join(`C:\Program Files\Signalith`, "signalith.exe"), config, []string{adminLink})
	if err := grantServiceAccess(elsewhere, sid, modifyAccess, true, l.refusal); err != nil {
		t.Errorf("a folder set in the service's environment through a junction: %v", err)
	}
	if sys := os.Getenv("SystemRoot"); sys != "" && l.refusal(realPath(sys+`\System32`)) == "" {
		t.Errorf("%s is not refused by this computer's limits: %+v", sys, l)
	}
}

// A file with another name (a hard link) is not given, wherever that
// name is: it shares the access list of the file it is.
func TestGrantServiceAccessRefusesHardLinks(t *testing.T) {
	config := t.TempDir()
	f := filepath.Join(config, "cert.pem")
	if err := os.WriteFile(f, []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := windowsGrantLimits(filepath.Join(`C:\Program Files\Signalith`, "signalith.exe"), config, nil)
	sid := "S-1-5-80-1111111111-2222222222-3333333333-4044444444-1555555555"
	if err := grantServiceAccess(f, sid, readAccess, false, l.refusal); err != nil {
		t.Fatalf("a plain file in the config folder: %v", err)
	}
	if err := os.Link(f, filepath.Join(config, "other.pem")); err != nil {
		needOnCI(t, "hard link: %v", err)
	}
	var r *refusedError
	if err := grantServiceAccess(f, sid, readAccess, false, l.refusal); !errors.As(err, &r) {
		t.Errorf("a file with a hard link: %v, want refused", err)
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
	sid := "S-1-5-80-1111111111-2222222222-3333333333-4044444444-1555555555"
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
