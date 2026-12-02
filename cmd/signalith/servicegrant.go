// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
)

// grantLimits are the places "signalith service install" never gives the
// Windows service account, NT SERVICE\Signalith, access to. It runs as an
// administrator or, from the .msi, as SYSTEM, and gives that account the
// folders and files that signalith.yaml and the Settings page name. A
// service that someone took over could point those at Windows' own
// folders or a program's, and be given what it needs to run code as
// SYSTEM or another user at the next upgrade or repair. Paths are
// Windows paths, compared without regard to case, so the rules can be
// tested on any system.
type grantLimits struct {
	// windows is the Windows folder, such as C:\Windows.
	windows string
	// programs are the Program Files folders.
	programs []string
	// programData is C:\ProgramData. Only Signalith's own folders in it
	// may be given.
	programData string
	// users is the folder of user profiles, such as C:\Users.
	users string
	// program is the folder of signalith.exe.
	program string
	// config is the folder of signalith.yaml, which the administrator
	// chose ("service install -c"): what is really in it may be given,
	// wherever it is, except the program's folder.
	config string
	// own are Signalith's own folders in ProgramData: ProgramData\Signalith
	// and the config folder.
	own []string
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
	if winWithin(p, l.config) {
		return ""
	}
	if winWithin(p, l.windows) {
		return "it is in the Windows folder"
	}
	for _, dir := range l.programs {
		if winWithin(p, dir) {
			return "it is in Program Files, where programs are installed"
		}
	}
	if l.users != "" {
		if winEqual(p, l.users) {
			return "it is the folder of user profiles"
		}
		if rel, ok := winRel(p, l.users); ok {
			// C:\Users\name is a profile; its AppData holds what runs when
			// that user signs in. Default is the template of new profiles,
			// and All Users and Default User are links to ProgramData and
			// to Default.
			parts := strings.Split(rel, `\`)
			name := strings.ToLower(parts[0])
			switch {
			case name == "default" || name == "default user" || name == "all users":
				return "it is in the profile new users get"
			case len(parts) == 1:
				return "it is a user's profile folder"
			case strings.EqualFold(parts[1], "AppData"):
				return "it is in a user's AppData folder"
			}
		}
	}
	if winWithin(p, l.programData) {
		for _, dir := range l.own {
			if winWithin(p, dir) {
				return ""
			}
		}
		return "it is in ProgramData outside Signalith's own folder"
	}
	return ""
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
