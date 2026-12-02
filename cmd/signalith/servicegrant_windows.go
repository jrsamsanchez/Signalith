// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// windowsGrantLimits are the grantLimits of this computer, for the
// program exe, the config folder configDir and the folders admin set in
// the service's environment. Each folder is taken as what it really is,
// after links, junctions and short (8.3) names, as the paths it is
// compared with are.
func windowsGrantLimits(exe, configDir string, admin []string) grantLimits {
	known := func(id *windows.KNOWNFOLDERID, env string) string {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" {
			return p
		}
		return os.Getenv(env)
	}
	l := grantLimits{
		windows: realPath(known(windows.FOLDERID_Windows, "SystemRoot")),
		program: realPath(filepath.Dir(exe)),
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		l.program = realPath(filepath.Dir(real))
	}
	for _, p := range []string{known(windows.FOLDERID_ProgramFiles, "ProgramFiles"), known(windows.FOLDERID_ProgramFilesX86, "ProgramFiles(x86)"), os.Getenv("ProgramW6432")} {
		if p != "" {
			l.programs = append(l.programs, realPath(p))
		}
	}
	l.own = []string{realPath(configDir)}
	if data := known(windows.FOLDERID_ProgramData, "ProgramData"); data != "" {
		l.own = append(l.own, realPath(filepath.Join(data, "Signalith")))
	}
	for _, d := range admin {
		l.admin = append(l.admin, realPath(d))
	}
	return l
}

// realPath is the full path of the folder or file p really is, after
// links, junctions and short names, or p cleaned when it cannot be
// opened (it does not exist yet, so nothing in it is given either).
func realPath(p string) string {
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return winClean(p)
	}
	h, err := windows.CreateFile(u, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return winClean(p)
	}
	defer windows.CloseHandle(h)
	final, err := finalPath(h)
	if err != nil {
		return winClean(p)
	}
	return winClean(final)
}

// refusedError is a path the service account is not given access to.
type refusedError struct{ path, why string }

func (e *refusedError) Error() string { return e.path + ": " + e.why }

// grantServiceAccess adds rights for sid to a file's or folder's access
// list, as grantAccess does, unless refuse names a reason against the
// path it really is: it is opened first, following links and junctions,
// and the access list is changed through that handle, so a junction put
// in its place after the check cannot redirect the change. A file with
// more than one name (a hard link) is refused, since its other name may
// be anywhere on the disk and shares its access list.
func grantServiceAccess(path, sid string, rights windows.ACCESS_MASK, inherit bool, refuse func(string) string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	final, err := finalPath(h)
	if err != nil {
		return fmt.Errorf("could not tell where %s is: %w", path, err)
	}
	if why := refuse(final); why != "" {
		return &refusedError{path: final, why: why}
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && fi.NumberOfLinks > 1 {
		return &refusedError{path: final, why: "it is a file with other names (hard links), which may be anywhere on the disk"}
	}
	s, err := windows.StringToSid(sid)
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, info, err := addEntry(sd, s, rights, windows.GRANT_ACCESS, inherit)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil)
}

// configChangeRights are what the service account is denied on
// signalith.yaml: writing it, its attributes and its access list, taking
// it over and deleting or renaming it. The server never writes the file
// (the Settings page has a file of its own), and "signalith service
// install", run as an administrator or SYSTEM, gives access to the paths
// it names.
const configChangeRights = windows.ACCESS_MASK(0x2 | 0x4 | 0x10 | 0x100 | 0x10000 | 0x40000 | 0x80000)

// denyConfigChanges keeps the service account from changing signalith.yaml
// at path, which it may otherwise through the config folder's access
// list, and from deleting or renaming that folder itself (and with it
// the file). An explicit deny comes before what the folder passes down,
// and a file the commands write again keeps it.
func denyConfigChanges(path, sid string) error {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return err
	}
	for _, target := range []struct {
		path   string
		rights windows.ACCESS_MASK
	}{{path, configChangeRights}, {filepath.Dir(path), windows.DELETE}} {
		sd, err := windows.GetNamedSecurityInfo(target.path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		acl, info, err := addEntry(sd, s, target.rights, windows.DENY_ACCESS, false)
		if err != nil {
			return err
		}
		if err := windows.SetNamedSecurityInfo(target.path, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil); err != nil {
			return err
		}
	}
	return nil
}

// addEntry returns sd's access list with an entry for s added, and how to
// set it: protected or inherited from the folder above as sd's is.
func addEntry(sd *windows.SECURITY_DESCRIPTOR, s *windows.SID, rights windows.ACCESS_MASK, mode windows.ACCESS_MODE, inherit bool) (*windows.ACL, windows.SECURITY_INFORMATION, error) {
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, 0, err
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return nil, 0, err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctrl&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	inheritance := uint32(windows.NO_INHERITANCE)
	if inherit {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: rights,
		AccessMode:        mode,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(s),
		},
	}}, dacl)
	return acl, info, err
}

// finalPath is the full path of what h is open on, after links and
// junctions (\\?\C:\... or \\?\UNC\server\share\...).
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}
