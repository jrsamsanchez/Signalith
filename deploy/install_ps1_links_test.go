// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"regexp"
	"strings"
	"testing"
)

// install.ps1 removes the junctions and links the service may have put in
// the config folder before its owner check and before each icacls line
// that goes through the folder, and those lines change a link itself
// (/L), never what it leads to. TestInstallPS1LeavesWhatConfigLinksLeadTo
// runs them on Windows. (SH-07)
func TestInstallPS1RemovesConfigLinksFirst(t *testing.T) {
	ps1 := strings.ReplaceAll(string(InstallPS1), "\r\n", "\n")
	first := strings.Index(ps1, "\nRemove-FolderLinks $ConfigDir\n")
	check := strings.Index(ps1, "Get-ChildItem -LiteralPath $ConfigDir -Recurse")
	if first < 0 || check < 0 || first > check {
		t.Error("install.ps1 must run Remove-FolderLinks $ConfigDir before it checks who owns what is in the folder")
	}
	start := strings.Index(ps1, "function Protect-ConfigFolder {")
	if start < 0 {
		t.Fatal("install.ps1 has no Protect-ConfigFolder")
	}
	body := ps1[start:]
	body = body[:strings.Index(body, "\n}\n")]
	icacls := strings.Index(body, "icacls")
	if r := strings.Index(body, "Remove-FolderLinks $ConfigDir"); r < 0 || r > icacls {
		t.Error("Protect-ConfigFolder must remove links before its first icacls")
	}
	for _, line := range regexp.MustCompile(`icacls [^}]*`).FindAllString(body, -1) {
		if strings.Contains(line, "/T") && !strings.Contains(line, "/L") {
			t.Errorf("icacls goes through the config folder without /L: %s", line)
		}
	}
	// Get-ChildItem -Recurse would follow junctions on Windows PowerShell.
	fn := ps1[strings.Index(ps1, "function Remove-FolderLinks {"):]
	fn = fn[:strings.Index(fn, "\n}\n")]
	if strings.Contains(fn, "-Recurse") || !strings.Contains(fn, `@("Junction", "SymbolicLink") -contains $item.LinkType`) {
		t.Error("Remove-FolderLinks must look into folders itself, never through a reparse point, and remove only junctions and symbolic links")
	}
	// A file's access list is the same under all its names, so a hard
	// link to a file elsewhere loses its name in the folder too.
	if !strings.Contains(fn, "FindFirstFileNameW") || !strings.Contains(fn, "[SignalithFileNames]::Of($item.FullName)") {
		t.Error("Remove-FolderLinks must remove the names in the folder of files that have other names (hard links) outside it")
	}
}
