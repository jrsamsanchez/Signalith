// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
)

// grantLimits are the places "signalith service install" may give the
// Windows service account, NT SERVICE\Signalith, access to. It runs as an
// administrator or, from the .msi, as SYSTEM, and gives that account the
// folders and files that signalith.yaml and the Settings page name. The
// service may change the Settings page's file, and an older version let
// it change signalith.yaml too, so neither is trusted to say where: a
// service that someone took over could point them at Windows' own
// folders, a program's or another service's, and be given what it needs
// to run code as SYSTEM or another user at the next upgrade or repair.
//
// So access is given only inside Signalith's own folders (the config
// folder and C:\ProgramData\Signalith) and the folders set in the
// service's environment in the registry, which only administrators can
// change. Anything else is skipped with the icacls command that gives it
// by hand. Paths are Windows paths, after links and junctions are
// followed, compared without regard to case, so the rules can be tested
// on any system.
type grantLimits struct {
	// own are Signalith's own folders: the folder of signalith.yaml, which
	// the administrator chose ("service install -c"), and
	// ProgramData\Signalith. What is in them may be given, wherever they
	// are, except the program's folder.
	own []string
	// admin are the folders set in the service's environment
	// (SIGNALITH_ARCHIVE_DIR, the folder of SIGNALITH_SETTINGS_FILE and
	// such): what is in them may be given unless it is in the Windows
	// folder or Program Files.
	admin []string

	// program is the folder of signalith.exe, never given.
	program string
	// windows and programs are the Windows folder (C:\Windows) and the
	// Program Files folders, never given even when the service's
	// environment names a folder in them.
	windows  string
	programs []string
}

// refusal says why the service account must not be given access to path
// (a full path, after links and junctions are followed), or returns ""
// when it may be.
func (l grantLimits) refusal(path string) string {
	p := winClean(path)
	if !winAbs(p) {
		return "it is not a full path"
	}
	if winRoot(p) {
		return "it is the root of a drive or share"
	}
	if winWithin(p, l.program) {
		return "it is in the folder of signalith.exe"
	}
	for _, dir := range l.own {
		if l.usable(dir) && winWithin(p, dir) {
			return ""
		}
	}
	for _, dir := range l.admin {
		if l.usable(dir) && winWithin(p, dir) {
			return l.system(p)
		}
	}
	return "it is outside Signalith's folders and the folders set in the service's environment, and only those are given, since the service could change where signalith.yaml or the Settings page points"
}

// usable reports whether dir may be one of the folders whose content is
// given: a full path that is not a drive's root and holds neither the
// Windows folder, Program Files nor the program's folder.
func (l grantLimits) usable(dir string) bool {
	d := winClean(dir)
	if !winAbs(d) || winRoot(d) {
		return false
	}
	for _, never := range append([]string{l.windows, l.program}, l.programs...) {
		if never != "" && winWithin(never, d) {
			return false
		}
	}
	return true
}

// system says why p, a cleaned full path, is in the Windows folder or
// Program Files, or returns "".
func (l grantLimits) system(p string) string {
	if winWithin(p, l.windows) {
		return "it is in the Windows folder"
	}
	for _, dir := range l.programs {
		if winWithin(p, dir) {
			return "it is in Program Files, where programs are installed"
		}
	}
	return ""
}

// adminFolderVars are the settings of the service's environment that name
// its folders, or files whose folder it writes to.
var adminFolderVars = []string{
	"SIGNALITH_STATE_DIR", "SIGNALITH_LOOKUPS_DIR", "SIGNALITH_DETECTIONS_DIR", "SIGNALITH_DASHBOARDS_DIR",
	"SIGNALITH_ARCHIVE_DIR", "SIGNALITH_RESPONSE_SCRIPTS_DIR",
	"SIGNALITH_USERS_FILE", "SIGNALITH_INTEL_FEEDS_FILE", "SIGNALITH_NOTIFY_FILE", "SIGNALITH_SETTINGS_FILE",
	"SIGNALITH_RESPONSE_FILE", "SIGNALITH_PLAYBOOKS_FILE", "SIGNALITH_TICKETING_FILE",
}

// adminFolders are the folders env (the service's environment, which only
// administrators can set) names: a _DIR setting's folder, and the folder
// of a _FILE setting. Only full paths count.
func adminFolders(env func(string) string) []string {
	var out []string
	for _, k := range adminFolderVars {
		v := winClean(env(k))
		if !winAbs(v) {
			continue
		}
		if strings.HasSuffix(k, "_FILE") {
			i := strings.LastIndex(v, `\`)
			v = winClean(v[:i])
		}
		if winAbs(v) && !winRoot(v) {
			out = append(out, v)
		}
	}
	return out
}

// winClean returns a Windows path with / as \, the \\?\ prefix removed,
// no empty, . or .. parts, and no \ at the end except a drive's root.
func winClean(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		p = `\\` + p[len(`\\?\UNC\`):]
	case strings.HasPrefix(p, `\\?\`), strings.HasPrefix(p, `\??\`):
		p = p[len(`\\?\`):]
	}
	prefix := ""
	switch {
	case strings.HasPrefix(p, `\\`):
		prefix, p = `\\`, p[2:]
	case len(p) >= 2 && p[1] == ':':
		prefix, p = strings.ToUpper(p[:2])+`\`, p[2:]
	}
	var parts []string
	for _, part := range strings.Split(p, `\`) {
		switch part {
		case "", ".":
		case "..":
			// Never above a share's name.
			if len(parts) > 0 && (prefix != `\\` || len(parts) > 2) {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, part)
		}
	}
	return prefix + strings.Join(parts, `\`)
}

// winAbs reports whether a cleaned path starts at a drive or a share.
func winAbs(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return len(strings.Split(p[2:], `\`)) >= 2
	}
	return len(p) >= 3 && p[1] == ':' && p[2] == '\\'
}

// winRoot reports whether a cleaned path is a drive's root (C:\) or a
// share's (\\server\share).
func winRoot(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return len(strings.Split(p[2:], `\`)) <= 2
	}
	return len(p) == 3 && p[1] == ':'
}

func winEqual(a, b string) bool { return strings.EqualFold(winClean(a), winClean(b)) }

// winRel returns path relative to dir when it is inside it (not dir
// itself).
func winRel(path, dir string) (string, bool) {
	if dir == "" {
		return "", false
	}
	p, d := winClean(path), strings.TrimSuffix(winClean(dir), `\`)
	if len(p) <= len(d)+1 || !strings.EqualFold(p[:len(d)], d) || p[len(d)] != '\\' {
		return "", false
	}
	return p[len(d)+1:], true
}

// winWithin reports whether path is dir or inside it.
func winWithin(path, dir string) bool {
	if dir == "" {
		return false
	}
	if winEqual(path, dir) {
		return true
	}
	_, ok := winRel(path, dir)
	return ok
}

// namesOutside reports whether a file whose names (hard links) are names,
// each from the root of its volume as Windows lists them, has one outside
// dir, a folder on a drive (C:\...). Only a file with more than one name
// can; a name that cannot be placed, as on a share, counts as outside.
func namesOutside(names []string, dir string) bool {
	if len(names) <= 1 {
		return false
	}
	d := winClean(dir)
	if !winAbs(d) || strings.HasPrefix(d, `\\`) {
		return true
	}
	for _, n := range names {
		if !strings.HasPrefix(n, `\`) {
			return true
		}
		if _, ok := winRel(d[:2]+n, d); !ok {
			return true
		}
	}
	return false
}
