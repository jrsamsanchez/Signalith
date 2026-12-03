// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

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
	// The service may change what is in a folder it is given, so it could
	// have put a junction or link in it to a folder of Windows or of an
	// administrator. Windows passes the new entry down to what is in the
	// folder (SetSecurityInfo below) without following junctions and
	// links: the link itself gets it, the folder it leads to does not
	// (TestGrantDoesNotPassThroughLinks checks this). They are removed
	// first all the same, as install.ps1 does in the config folder before
	// it runs icacls, which may follow them.
	if inherit && fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		removed, errs := removeLinksIn(final)
		for _, r := range removed {
			if r.hard {
				fmt.Printf("Warning: removed %s, a file with other names (hard links) elsewhere, from a folder %s may change. Only this name was removed; the file keeps its other names.\n", winClean(r.path), serviceAccount)
				continue
			}
			fmt.Printf("Warning: removed %s, a junction or link to %s, from a folder %s may change. Only the link was removed, not what it led to.\n", winClean(r.path), r.target, serviceAccount)
		}
		for _, err := range errs {
			// The entry passed down would reach a file elsewhere through
			// a hard link that is still here.
			if errors.Is(err, errHardLinkKept) {
				return err
			}
			fmt.Printf("Warning: %v\n", err)
		}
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

// errHardLinkKept marks an error of removeLinksIn about a file that may
// have a name outside the folder and is still there.
var errHardLinkKept = errors.New("a hard link may lead out of the folder")

// removedLink is a junction, mount point or symbolic link removeLinksIn
// removed, and the path it led to ("" when that could not be read), or
// (hard) one name of a file that has other names.
type removedLink struct {
	path, target string
	hard         bool
}

// removeLinksIn removes the junctions, mount points and symbolic links
// anywhere in dir, but not dir itself, without following any: a folder is
// looked into only when it is not a reparse point. Only the link is
// removed (RemoveDirectory or DeleteFile on the link's own name), never
// what it leads to. Other reparse points, such as deduplicated or cloud
// files, are kept and not looked into. A file with a name (hard link)
// outside dir may be a file of anyone's anywhere on the volume, and the
// access list passed down from the folder would change that file, so
// its name in dir is removed too; the file keeps its other names.
func removeLinksIn(dir string) (removed []removedLink, errs []error) {
	root := winClean(dir)
	var walk func(d string)
	walk = func(d string) {
		pattern, err := windows.UTF16PtrFromString(d + `\*`)
		if err != nil {
			errs = append(errs, err)
			return
		}
		var fd windows.Win32finddata
		h, err := windows.FindFirstFile(pattern, &fd)
		if err != nil {
			if err != windows.ERROR_FILE_NOT_FOUND {
				errs = append(errs, fmt.Errorf("could not look for links in %s: %w", winClean(d), err))
			}
			return
		}
		var dirs []string
		for {
			name := windows.UTF16ToString(fd.FileName[:])
			p := d + `\` + name
			isDir := fd.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
			switch {
			case name == "." || name == "..":
			case fd.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
				// For a reparse point, Reserved0 is its tag.
				if fd.Reserved0 != windows.IO_REPARSE_TAG_MOUNT_POINT && fd.Reserved0 != windows.IO_REPARSE_TAG_SYMLINK {
					break
				}
				target, _ := os.Readlink(p)
				if err := removeLink(p, isDir); err != nil {
					errs = append(errs, fmt.Errorf("could not remove %s, a junction or link to %s: %w", winClean(p), target, err))
					break
				}
				removed = append(removed, removedLink{path: p, target: target})
			case isDir:
				dirs = append(dirs, p)
			default:
				names, err := fileNames(p)
				if err != nil {
					errs = append(errs, fmt.Errorf("%w: could not tell whether %s has other names (hard links), so no access was given (%w)", errHardLinkKept, winClean(p), err))
					break
				}
				if !namesOutside(names, root) {
					break
				}
				if err := removeLink(p, false); err != nil {
					errs = append(errs, fmt.Errorf("%w: could not remove %s, which has other names (hard links) outside %s, so no access was given; remove that name first (%w)", errHardLinkKept, winClean(p), winClean(dir), err))
					break
				}
				removed = append(removed, removedLink{path: p, hard: true})
			}
			if err := windows.FindNextFile(h, &fd); err != nil {
				if err != windows.ERROR_NO_MORE_FILES {
					errs = append(errs, fmt.Errorf("could not look for links in %s: %w", winClean(d), err))
				}
				break
			}
		}
		windows.FindClose(h)
		for _, sub := range dirs {
			walk(sub)
		}
	}
	walk(dir)
	return removed, errs
}

// fileNames returns every name (hard link) of the file at path, each
// from the root of its volume, such as \ProgramData\Signalith\node.id.
func fileNames(path string) ([]string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	h, _, err := procFindFirstFileName.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
	if windows.Handle(h) == windows.InvalidHandle {
		return nil, err
	}
	defer windows.FindClose(windows.Handle(h))
	names := []string{windows.UTF16ToString(buf)}
	for {
		n = uint32(len(buf))
		if r, _, err := procFindNextFileName.Call(h, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0]))); r == 0 {
			if err == windows.ERROR_HANDLE_EOF {
				return names, nil
			}
			return nil, err
		}
		names = append(names, windows.UTF16ToString(buf))
	}
}

// procFindFirstFileName and procFindNextFileName are kernel32's
// FindFirstFileNameW and FindNextFileNameW, which golang.org/x/sys/windows
// does not wrap.
var (
	procFindFirstFileName = windows.NewLazySystemDLL("kernel32.dll").NewProc("FindFirstFileNameW")
	procFindNextFileName  = windows.NewLazySystemDLL("kernel32.dll").NewProc("FindNextFileNameW")
)

// removeLink removes a junction or link itself: RemoveDirectory and
// DeleteFile act on a reparse point's own name, not on what it leads to.
func removeLink(path string, isDir bool) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if isDir {
		return windows.RemoveDirectory(p)
	}
	return windows.DeleteFile(p)
}

// revokeServiceAccess removes the entries of path's access list that
// allow sid something (its own entries, not those passed down from the
// folder above), when refuse names a reason against the path it really
// is, and reports whether there were any. Earlier versions gave the
// service account every folder and file signalith.yaml and the Settings
// page named; this takes back what is now outside the places it may be
// given. As grantServiceAccess does, it checks the path it opened and
// changes the access list through that handle. Entries that deny access
// are kept.
func revokeServiceAccess(path, sid string, refuse func(string) string) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	final, err := finalPath(h)
	if err != nil {
		return false, fmt.Errorf("could not tell where %s is: %w", path, err)
	}
	if refuse(final) == "" {
		return false, nil
	}
	s, err := windows.StringToSid(sid)
	if err != nil {
		return false, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	allows := explicitAllows(sd, s)
	if len(allows) == 0 {
		return false, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, err
	}
	// The entries are removed from sd's own copy of the list, last first
	// so the earlier ones keep their places.
	for i := len(allows) - 1; i >= 0; i-- {
		if r, _, err := procDeleteAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(allows[i])); r == 0 {
			return false, err
		}
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return false, err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctrl&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		return false, err
	}
	return true, nil
}

// procDeleteAce is advapi32's DeleteAce, which golang.org/x/sys/windows
// does not wrap.
var procDeleteAce = windows.NewLazySystemDLL("advapi32.dll").NewProc("DeleteAce")

// explicitAllows returns the places in sd's access list of the entries of
// its own (not passed down from the folder above) that allow s something.
func explicitAllows(sd *windows.SECURITY_DESCRIPTOR, s *windows.SID) []uint32 {
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return nil
	}
	var out []uint32
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil {
			return nil
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			continue
		}
		if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(s) {
			out = append(out, i)
		}
	}
	return out
}
