// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"testing"
)

// testGrantLimits are the limits of a computer with Signalith's config in
// C:\ProgramData\Signalith, its program in D:\Apps\Signalith, and an
// archive and a share set in the service's environment.
func testGrantLimits() grantLimits {
	return grantLimits{
		own:      []string{`C:\ProgramData\Signalith`},
		admin:    []string{`D:\SignalithArchive`, `\\nas\backups\signalith`},
		program:  `D:\Apps\Signalith`,
		windows:  `C:\Windows`,
		programs: []string{`C:\Program Files`, `C:\Program Files (x86)`},
	}
}

// "signalith service install" gives the service account only what is in
// Signalith's own folders and the folders set in the service's
// environment, whatever signalith.yaml or the Settings page names, since
// a service someone took over could change those and be given what it
// needs to run code as SYSTEM or another user.
func TestGrantLimitsAllowOnlySignalithFolders(t *testing.T) {
	l := testGrantLimits()
	refused := []string{
		// Roots, relative paths.
		`C:\`, `c:`, `D:\`, `\\server\share`, `\\?\UNC\server\share\`, `\\nas\backups`,
		`signalith\archive`, `\archive`, `..\Signalith`,
		// System and program folders, another service's, user profiles.
		`C:\Windows`, `c:\windows\System32\config\SAM`, `\\?\C:\Windows\System32`,
		`C:\Program Files\Signalith`, `C:\PROGRAM FILES (X86)\Other\bin`,
		`D:\Apps\Signalith`, `D:\Apps\Signalith\agents`,
		`C:\ProgramData`, `C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys`,
		`C:\ProgramData\SignalithOpenSearch`, `C:\ProgramData\SignalithEvil`, `C:\ProgramData\Signalith2\x`,
		`C:\Users\admin`, `C:\Users\admin\Documents\certs\ca.pem`,
		`C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`,
		`D:\OtherService\bin`, `D:\SignalithArchiveX`, `D:\SignalithArchive2\x`,
		// Other drives and shares.
		`E:\certs\signalith.pem`, `\\nas\other\signalith`, `\\nas\backups\signalith2`, `\\evil\backups\signalith`,
		// Out of an allowed folder with "..".
		`C:\ProgramData\Signalith\..\Microsoft`,
		`C:\ProgramData\Signalith\lookups\..\..\..\Windows\System32`,
		`D:\SignalithArchive\..\Windows`,
		`\\nas\backups\signalith\..\other`,
		// A short (8.3) name is not what Windows' final path of a folder
		// looks like, so it is refused rather than guessed at.
		`C:\PROGRA~3\Signalith\tls`,
	}
	for _, p := range refused {
		if why := l.refusal(p); why == "" {
			t.Errorf("%s was not refused", p)
		}
	}
	allowed := []string{
		`C:\ProgramData\Signalith`,
		`C:\ProgramData\Signalith\`,
		`C:\ProgramData\Signalith\lookups`,
		`c:/programdata/SIGNALITH/tls/cert.pem`,
		`\\?\C:\ProgramData\Signalith\archive`,
		`C:\ProgramData\Signalith\.\keys\..\tls\`,
		`D:\SignalithArchive`,
		`d:\signalitharchive\2026\`,
		`\\nas\backups\signalith`,
		`\\?\UNC\nas\backups\SIGNALITH\x`,
	}
	for _, p := range allowed {
		if why := l.refusal(p); why != "" {
			t.Errorf("%s was refused: %s", p, why)
		}
	}
}

// The config folder the administrator chose is given wherever it is, a
// folder set in the service's environment unless it is in the Windows
// folder or Program Files, and neither when it is a drive's root or holds
// the program or Windows.
func TestGrantLimitsFolders(t *testing.T) {
	l := testGrantLimits()
	l.own = []string{`C:\Users\admin\signalith`}
	if why := l.refusal(`C:\Users\admin\signalith\lookups`); why != "" {
		t.Errorf("the config folder was refused: %s", why)
	}
	if l.refusal(`C:\Users\admin\Documents`) == "" {
		t.Error("a folder next to the config folder was given")
	}
	l.admin = []string{`C:\Windows\Temp\signalith`, `C:\Program Files\Signalith\data`}
	for _, p := range []string{`C:\Windows\Temp\signalith\x`, `C:\Program Files\Signalith\data`} {
		if l.refusal(p) == "" {
			t.Errorf("%s was given because the service's environment names it", p)
		}
	}
	for _, own := range []string{`D:\Apps\Signalith`, `D:\Apps`, `D:\`, `\\nas\backups`, `C:\`, `relative`} {
		l.own, l.admin = []string{own}, []string{own}
		if l.refusal(`D:\Apps\Signalith\lookups`) == "" || l.refusal(`C:\Windows\System32`) == "" || l.refusal(`\\nas\backups\x`) == "" {
			t.Errorf("%s as Signalith's folder gave the program's, Windows' or a share's folder", own)
		}
	}
}

// The folders set in the service's environment: a _DIR setting's folder
// and a _FILE setting's folder, full paths only.
func TestAdminFolders(t *testing.T) {
	env := map[string]string{
		"SIGNALITH_ARCHIVE_DIR":    `D:\SignalithArchive\`,
		"SIGNALITH_SETTINGS_FILE":  `E:/conf/signalith/settings.yaml`,
		"SIGNALITH_LOOKUPS_DIR":    `lookups`,
		"SIGNALITH_USERS_FILE":     `C:\users.yaml`,
		"SIGNALITH_NOTIFY_FILE":    `\\nas\share\notify.yaml`,
		"SIGNALITH_DASHBOARDS_DIR": `\\nas\share\dashboards`,
		"SIGNALITH_STATE_DIR":      `C:\`,
		"SIGNALITH_MASTER_KEY":     `C:\not\a\folder`,
	}
	got := adminFolders(func(k string) string { return env[k] })
	want := []string{`D:\SignalithArchive`, `\\nas\share\dashboards`, `E:\conf\signalith`}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("adminFolders = %q, want %q", got, want)
	}
}

func TestWinClean(t *testing.T) {
	for in, want := range map[string]string{
		`c:\a\.\b\..\c\`:          `C:\a\c`,
		`C:`:                      `C:\`,
		`c:/x//y`:                 `C:\x\y`,
		`\\?\C:\Windows`:          `C:\Windows`,
		`\\?\UNC\srv\share\x`:     `\\srv\share\x`,
		`\\srv\share\..\..\other`: `\\srv\share\other`,
		`C:\..\..\Windows`:        `C:\Windows`,
		`relative\..\..\path`:     `path`,
	} {
		if got := winClean(in); got != want {
			t.Errorf("winClean(%q) = %q, want %q", in, got, want)
		}
	}
}

// A file in the config folder is removed only when one of its names
// (hard links) is outside the folder: a file with one name, or with all
// its names inside (as securefile's CommitNew has for a moment), is kept.
func TestNamesOutside(t *testing.T) {
	dir := `C:\ProgramData\Signalith`
	for _, tc := range []struct {
		names []string
		dir   string
		want  bool
	}{
		{[]string{`\ProgramData\Signalith\node.id`}, dir, false},
		{[]string{`\ProgramData\Signalith\node.id`, `\ProgramData\Signalith\state\.node.id.tmp`}, dir, false},
		{[]string{`\programdata\signalith\a`, `\ProgramData\Signalith\b`}, dir + `\`, false},
		{[]string{`\ProgramData\Signalith\link.txt`, `\Users\admin\secret.txt`}, dir, true},
		{[]string{`\ProgramData\Signalith\link.txt`, `\ProgramData\Signalith2\b`}, dir, true},
		{[]string{`\ProgramData\Signalith\link.txt`, `\ProgramData`}, dir, true},
		{[]string{`\a`, `\b`}, `\\server\share\Signalith`, true},
		{[]string{`\a`}, `\\server\share\Signalith`, false},
	} {
		if got := namesOutside(tc.names, tc.dir); got != tc.want {
			t.Errorf("namesOutside(%q, %q) = %v, want %v", tc.names, tc.dir, got, tc.want)
		}
	}
}
