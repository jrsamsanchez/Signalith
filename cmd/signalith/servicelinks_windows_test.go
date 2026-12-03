// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// linkedFolders is a config folder with a subfolder holding a junction or
// symbolic link (kind) to a folder elsewhere, and that folder's owner and
// access list (and its file's) as they were.
func linkedFolders(t *testing.T, kind string) (config, sub, link, target, before string) {
	t.Helper()
	root := t.TempDir()
	config, target = filepath.Join(root, "config"), filepath.Join(root, "target")
	sub = filepath.Join(config, "data")
	for _, d := range []string{config, sub, target} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(target, "secret.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(sub, "link")
	switch kind {
	case "junction":
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			needOnCI(t, "mklink /J: %v %s", err, out)
		}
	case "symlink":
		if err := os.Symlink(target, link); err != nil {
			needOnCI(t, "symbolic link: %v", err)
		}
	}
	return config, sub, link, target, securityOf(t, target) + securityOf(t, filepath.Join(target, "secret.txt"))
}

// securityOf is path's owner and access list.
func securityOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// grantThroughHandle sets an inheritable entry for sid on dir through an
// open handle, as grantServiceAccess does, without removing links first.
func grantThroughHandle(t *testing.T, dir, sid string) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	s, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	acl, info, err := addEntry(sd, s, modifyAccess, windows.GRANT_ACCESS, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// An inheritable entry set on a folder is passed down to what is in it,
// but not through a junction or symbolic link to the folder it leads to:
// Windows does not follow them as it passes entries down, whether the
// access list is set by name or through a handle. grantServiceAccess
// removes such links first anyway, and keeps what they led to. (SH-07)
func TestGrantDoesNotPassThroughLinks(t *testing.T) {
	sid := "S-1-5-80-1111111111-2222222222-3333333333-4044444444-1555555555"
	for _, kind := range []string{"junction", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			for _, set := range []struct {
				name string
				set  func(dir string)
			}{
				{"by name", func(dir string) {
					if err := grantAccess(dir, sid, modifyAccess, true); err != nil {
						t.Fatal(err)
					}
				}},
				{"by handle", func(dir string) { grantThroughHandle(t, dir, sid) }},
			} {
				config, sub, link, target, before := linkedFolders(t, kind)
				set.set(config)
				if !strings.Contains(securityOf(t, sub), sid) {
					t.Fatalf("%s: the entry was not passed down to %s", set.name, sub)
				}
				if _, err := os.Lstat(link); err != nil {
					t.Fatalf("%s: the %s is gone: %v", set.name, kind, err)
				}
				if after := securityOf(t, target) + securityOf(t, filepath.Join(target, "secret.txt")); after != before {
					t.Errorf("%s: the entry was passed through the %s:\n%s\n->\n%s", set.name, kind, before, after)
				}
			}

			config, sub, link, target, before := linkedFolders(t, kind)
			l := windowsGrantLimits(filepath.Join(`C:\Program Files\Signalith`, "signalith.exe"), config, nil)
			if err := grantServiceAccess(config, sid, modifyAccess, true, l.refusal); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(link); !os.IsNotExist(err) {
				t.Errorf("grantServiceAccess kept the %s: %v", kind, err)
			}
			if _, err := os.Stat(filepath.Join(target, "secret.txt")); err != nil {
				t.Errorf("what the %s led to was removed: %v", kind, err)
			}
			if after := securityOf(t, target) + securityOf(t, filepath.Join(target, "secret.txt")); after != before {
				t.Errorf("grantServiceAccess changed the folder the %s led to:\n%s\n->\n%s", kind, before, after)
			}
			if !strings.Contains(securityOf(t, sub), sid) {
				t.Errorf("the entry was not passed down to %s", sub)
			}
		})
	}
}

// removeLinksIn removes links in subfolders too, and keeps the files and
// folders that are not links, and what the links led to.
func TestRemoveLinksIn(t *testing.T) {
	config, sub, link, target, _ := linkedFolders(t, "junction")
	if err := os.WriteFile(filepath.Join(sub, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, errs := removeLinksIn(config)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(removed) != 1 || !strings.EqualFold(filepath.Base(removed[0].path), "link") {
		t.Errorf("removed %+v, want %s", removed, link)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Errorf("the junction is still there: %v", err)
	}
	for _, p := range []string{filepath.Join(sub, "keep.txt"), filepath.Join(target, "secret.txt")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
}

// Access an earlier version gave outside the allowed places is taken
// back; access inside them, and entries that deny, are kept.
func TestRevokeServiceAccess(t *testing.T) {
	root := t.TempDir()
	config, outside := filepath.Join(root, "Signalith"), filepath.Join(root, "elsewhere")
	for _, d := range []string{config, outside} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sid := "S-1-5-80-1111111111-2222222222-3333333333-4044444444-1555555555"
	for _, d := range []string{config, outside} {
		if err := grantAccess(d, sid, modifyAccess, true); err != nil {
			t.Fatal(err)
		}
	}
	s, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	explicit := func(p string) bool {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return len(explicitAllows(sd, s)) > 0
	}
	l := windowsGrantLimits(filepath.Join(`C:\Program Files\Signalith`, "signalith.exe"), config, nil)
	if removed, err := revokeServiceAccess(config, sid, l.refusal); err != nil || removed {
		t.Errorf("the config folder: removed %v, %v; want kept", removed, err)
	}
	if !explicit(config) {
		t.Error("the config folder lost the service's access")
	}
	if removed, err := revokeServiceAccess(outside, sid, l.refusal); err != nil || !removed {
		t.Errorf("a folder outside: removed %v, %v; want removed", removed, err)
	}
	if explicit(outside) {
		t.Error("a folder outside keeps the service's access")
	}
	if removed, err := revokeServiceAccess(outside, sid, l.refusal); err != nil || removed {
		t.Errorf("again: removed %v, %v; want nothing to remove", removed, err)
	}
	// A path that is gone reads as "does not exist", which revokeEach
	// counts as dealt with, so it does not hold back the registry note.
	if _, err := revokeServiceAccess(filepath.Join(outside, "gone"), sid, l.refusal); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a path that is gone: %v; want one that does not exist", err)
	}
	// A file outside: its Read & execute goes, an entry that denies stays.
	f := filepath.Join(outside, "cert.pem")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := grantAccess(f, sid, readAccess, false); err != nil {
		t.Fatal(err)
	}
	if err := denyConfigChanges(f, sid); err != nil {
		t.Fatal(err)
	}
	if removed, err := revokeServiceAccess(f, sid, l.refusal); err != nil || !removed {
		t.Errorf("a file outside: removed %v, %v; want removed", removed, err)
	}
	if explicit(f) {
		t.Error("a file outside keeps the service's access")
	}
	if deny := deniedTo(t, f, sid); deny&configChangeRights != configChangeRights {
		t.Errorf("the entry that denies was removed too: %#x", deny)
	}
}

// A file in the folder with another name (hard link) outside it, which
// may be a file of anyone's, loses its name in the folder before the
// grant, so the entry passed down never reaches it; a file whose names
// are all in the folder is kept. (SH-07)
func TestGrantRemovesHardLinksOut(t *testing.T) {
	sid := "S-1-5-80-1111111111-2222222222-3333333333-4044444444-1555555555"
	root := t.TempDir()
	config, target := filepath.Join(root, "config"), filepath.Join(root, "target")
	sub := filepath.Join(config, "data")
	for _, d := range []string{config, sub, target} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	secret, linked := filepath.Join(target, "secret.txt"), filepath.Join(sub, "linked.txt")
	a, b := filepath.Join(sub, "a.txt"), filepath.Join(config, "b.txt")
	for _, f := range []string{secret, a} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(secret, linked); err != nil {
		needOnCI(t, "hard link: %v", err)
	}
	if err := os.Link(a, b); err != nil {
		needOnCI(t, "hard link: %v", err)
	}
	if names, err := fileNames(secret); err != nil || len(names) != 2 {
		t.Fatalf("names of %s: %q, %v; want 2", secret, names, err)
	}
	before := securityOf(t, secret)
	l := windowsGrantLimits(filepath.Join(`C:\Program Files\Signalith`, "signalith.exe"), config, nil)
	if err := grantServiceAccess(config, sid, modifyAccess, true, l.refusal); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(linked); !os.IsNotExist(err) {
		t.Errorf("the hard link to a file outside is still in the folder: %v", err)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Errorf("the file outside was removed: %v", err)
	}
	if after := securityOf(t, secret); after != before {
		t.Errorf("the grant changed the file outside through its hard link:\n%s\n->\n%s", before, after)
	}
	for _, f := range []string{a, b} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s, whose names are all in the folder, was removed: %v", f, err)
		}
	}
	if !strings.Contains(securityOf(t, a), sid) {
		t.Errorf("the entry was not passed down to %s", a)
	}
}
