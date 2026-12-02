// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// "signalith service install" gives the service account the folders and
// files signalith.yaml and the Settings page name, but never Windows' own
// folders, a program's, a drive's root, a user's profile or the rest of
// ProgramData, where a service someone took over could be given what it
// needs to run code as SYSTEM or another user.
func TestGrantLimitsRefuseSystemAndProgramFolders(t *testing.T) {
	l := grantLimits{
		windows:     `C:\Windows`,
		programs:    []string{`C:\Program Files`, `C:\Program Files (x86)`},
		programData: `C:\ProgramData`,
		users:       `C:\Users`,
		program:     `D:\Apps\Signalith`,
		config:      `C:\ProgramData\Signalith`,
		own:         []string{`C:\ProgramData\Signalith`},
	}
	refused := []string{
		`C:\`,
		`c:`,
		`D:\`,
		`\\server\share`,
		`\\?\UNC\server\share\`,
		`C:\Windows`,
		`c:\windows\System32\config\SAM`,
		`\\?\C:\Windows\System32`,
		`C:\Windows\..\Windows\Tasks`,
		`C:\Program Files`,
		`C:\Program Files\Signalith`,
		`C:\Program Files\Signalith\OpenSearch`,
		`C:\PROGRAM FILES (X86)\Other\bin`,
		`D:\Apps\Signalith`,
		`D:\Apps\Signalith\agents`,
		`C:\ProgramData`,
		`C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys`,
		`C:\ProgramData\SignalithOpenSearch`,
		`C:\ProgramData\SignalithEvil`,
		`C:\ProgramData\Signalith\..\Microsoft`,
		`C:\Users`,
		`C:\Users\admin`,
		`C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`,
		`C:\Users\Default\Desktop`,
		`C:\Users\All Users\Microsoft`,
		`signalith\archive`,
		`\archive`,
	}
	for _, p := range refused {
		if why := l.refusal(p); why == "" {
			t.Errorf("%s was not refused", p)
		}
	}
	allowed := []string{
		`C:\ProgramData\Signalith`,
		`C:\ProgramData\Signalith\lookups`,
		`c:/programdata/signalith/tls/cert.pem`,
		`\\?\C:\ProgramData\Signalith\archive`,
		`D:\SignalithArchive`,
		`E:\certs\signalith.pem`,
		`\\nas\backups\signalith`,
		`\\?\UNC\nas\backups\signalith`,
		`C:\Users\admin\Documents\certs\ca.pem`,
		`C:\Windowsish\data`,
		`D:\Apps\SignalithData`,
	}
	for _, p := range allowed {
		if why := l.refusal(p); why != "" {
			t.Errorf("%s was refused: %s", p, why)
		}
	}

	// A config folder the administrator chose is given wherever it is,
	// but never the program's folder or a drive's root.
	l.config = `C:\Users\admin\signalith`
	if why := l.refusal(`C:\Users\admin\signalith\lookups`); why != "" {
		t.Errorf("the config folder was refused: %s", why)
	}
	l.config = `D:\Apps\Signalith`
	if l.refusal(`D:\Apps\Signalith\lookups`) == "" {
		t.Error("the program's folder was given because it is the config folder")
	}
	l.config = `D:\`
	if l.refusal(`D:\`) == "" {
		t.Error("a drive's root was given because it is the config folder")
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
