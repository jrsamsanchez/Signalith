// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// testServiceSID stands for NT SERVICE\Signalith; no account needs to have
// it for an access list to name it.
const testServiceSID = "S-1-5-80-1111111111-2222222222-3333333333-4044444444-1555555555"

// markerSID is given on the folder a link leads to, so a reset of its
// access list shows.
const markerSID = "S-1-5-80-9999999999-8888888888-7777777777-6666666666-5555555555"

// linkSetup is a config folder, as the service may leave it, with a link
// in it to a folder of an administrator's elsewhere.
type linkSetup struct {
	config, target, inside string
	link                   string
	before                 map[string]string
}

// newLinkSetup makes the folders: config, which gives the service account
// Modify as an earlier install left it, with a file in a subfolder that
// has an entry of its own, and target, owned by this account (not
// Administrators) with an entry of its own for markerSID and a file. kind
// is "junction" (mklink /J), "symlink" (a symbolic link to a folder) or
// "hardlink" (another name of target's file).
func newLinkSetup(t *testing.T, kind string) *linkSetup {
	t.Helper()
	root := t.TempDir()
	s := &linkSetup{config: filepath.Join(root, "config"), target: filepath.Join(root, "target")}
	s.inside = filepath.Join(s.config, "data", "keep.txt")
	for _, d := range []string{s.config, filepath.Join(s.config, "data"), s.target} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{s.inside, filepath.Join(s.target, "secret.txt")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	addAllow(t, s.config, testServiceSID, 0x1301BF, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	addAllow(t, s.inside, markerSID, 0x1200A9, windows.NO_INHERITANCE)
	addAllow(t, s.target, markerSID, 0x1200A9, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	me := windows.GetCurrentProcessToken()
	u, err := me.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{s.target, filepath.Join(s.target, "secret.txt")} {
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	s.link = filepath.Join(s.config, "link")
	switch kind {
	case "junction":
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", s.link, s.target).CombinedOutput(); err != nil {
			needOnCI(t, "mklink /J: %v %s", err, out)
		}
	case "symlink":
		if err := os.Symlink(s.target, s.link); err != nil {
			needOnCI(t, "symbolic link: %v", err)
		}
	case "hardlink":
		if err := os.Link(filepath.Join(s.target, "secret.txt"), s.link); err != nil {
			needOnCI(t, "hard link: %v", err)
		}
	}
	s.before = s.snapshot(t)
	return s
}

// snapshot is the owner and access list of target and the file in it.
func (s *linkSetup) snapshot(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range []string{s.target, filepath.Join(s.target, "secret.txt")} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		out[p] = sd.String()
	}
	return out
}

// changed lists what changed in target since newLinkSetup.
func (s *linkSetup) changed(t *testing.T) []string {
	t.Helper()
	var out []string
	for p, now := range s.snapshot(t) {
		if now != s.before[p] {
			out = append(out, p+": "+s.before[p]+" -> "+now)
		}
	}
	return out
}

// addAllow adds an entry allowing sid mask on path.
func addAllow(t *testing.T, path, sid string, mask windows.ACCESS_MASK, inherit uint32) {
	t.Helper()
	s, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask, AccessMode: windows.GRANT_ACCESS, Inheritance: inherit,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(s)},
	}}, dacl)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// requireAdmin skips the test unless it runs elevated, as install.ps1
// does (icacls /setowner needs it); the GitHub Windows runners are.
func requireAdmin(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		needOnCI(t, "%v", "needs an elevated (administrator) test run, as install.ps1 has")
	}
}

// installPS1Harness runs install.ps1's own functions (not the whole
// script, which installs Signalith) on a config folder, in the order the
// script runs them on an upgrade or repair: Remove-FolderLinks before the
// owner check, Protect-ConfigFolder (its icacls /setowner and /reset
// lines) and Grant-ServiceAccess for the service's Modify.
const installPS1Harness = `param([string]$Script, [string]$ConfigDir, [string]$ServiceSid)
$ErrorActionPreference = "Stop"
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$tokens, [ref]$errors)
if ($errors) { $errors | Format-List; exit 1 }
foreach ($name in @("Invoke-Checked", "Grant-ServiceAccess", "Remove-FolderLinks", "Protect-ConfigFolder")) {
  $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
  if (-not $fn) { throw "install.ps1 has no $name" }
  . ([scriptblock]::Create($fn.Extent.Text))
}
$system = "S-1-5-18"
$admins = "S-1-5-32-544"
$serviceSid = $ServiceSid
Remove-FolderLinks $ConfigDir
Protect-ConfigFolder
Grant-ServiceAccess $ConfigDir "Modify"
`

// A junction or symbolic link the service put in the config folder, to
// a folder of an administrator's, or a hard link to a file of one, is
// removed by install.ps1 before its icacls lines run, and neither they nor
// the service's inherited Modify reach that folder or file: its owner and
// access list stay as they were, while what really is in the config
// folder is still reset. (SH-07)
func TestInstallPS1LeavesWhatConfigLinksLeadTo(t *testing.T) {
	requireAdmin(t)
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		needOnCI(t, "%v", "no Windows PowerShell")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "install.ps1")
	harness := filepath.Join(dir, "harness.ps1")
	if err := os.WriteFile(script, InstallPS1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(harness, []byte(installPS1Harness), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"junction", "symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			s := newLinkSetup(t, kind)
			out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", harness,
				"-Script", script, "-ConfigDir", s.config, "-ServiceSid", testServiceSID).CombinedOutput()
			if err != nil {
				t.Fatalf("install.ps1's functions: %v\n%s", err, out)
			}
			if _, err := os.Lstat(s.link); !os.IsNotExist(err) {
				t.Errorf("the %s is still in the config folder: %v", kind, err)
			}
			if !strings.Contains(string(out), "Removed ") || !strings.Contains(string(out), `\link`) {
				t.Errorf("no warning names the %s removed:\n%s", kind, out)
			}
			if _, err := os.Stat(filepath.Join(s.target, "secret.txt")); err != nil {
				t.Errorf("what the %s led to was removed: %v", kind, err)
			}
			if c := s.changed(t); len(c) > 0 {
				t.Errorf("the folder the %s led to changed:\n%s", kind, strings.Join(c, "\n"))
			}
			// The config folder's own content is still made Administrators'
			// and reset to what the folder passes down (/L changes nothing
			// for what is not a link).
			sd, err := windows.GetNamedSecurityInfo(s.inside, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			if o, _, _ := sd.Owner(); o == nil || o.String() != "S-1-5-32-544" {
				t.Errorf("%s is owned by %v, want Administrators", s.inside, o)
			}
			if sddl := sd.String(); strings.Contains(sddl, markerSID) {
				t.Errorf("%s keeps its own entry after the reset: %s", s.inside, sddl)
			} else if !strings.Contains(sddl, testServiceSID) {
				t.Errorf("%s does not get the service's Modify from the config folder: %s", s.inside, sddl)
			}
		})
	}
}

// The icacls lines install.ps1 ran before this fix (Protect-ConfigFolder
// in deploy/windows/install.ps1 up to 0.4.2: /setowner /T on the config
// folder, /inheritance:r /grant:r, and /reset /T on what is in it) follow
// a junction or symbolic link in the config folder and change the owner
// and access list of the folder it leads to, and change a file elsewhere
// that has a name (hard link) in the config folder. This shows the SH-07
// open question is real, and why Remove-FolderLinks runs first: if
// Windows ever stops following links, this test says so.
func TestOldIcaclsFollowConfigLinks(t *testing.T) {
	requireAdmin(t)
	for _, kind := range []string{"junction", "symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			s := newLinkSetup(t, kind)
			for _, args := range [][]string{
				{s.config, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"},
				{s.config, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"},
				{s.config + `\*`, "/reset", "/T", "/C", "/Q"},
			} {
				if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
					t.Fatalf("icacls %s: %v\n%s", strings.Join(args, " "), err, out)
				}
			}
			c := s.changed(t)
			if len(c) == 0 {
				t.Fatalf("the earlier icacls lines left the folder a %s in the config folder led to as it was, so they do not follow it (SH-07 open question disproved)", kind)
			}
			t.Logf("the earlier icacls lines changed, through a %s:\n%s", kind, strings.Join(c, "\n"))
		})
	}
}

// installPS1RecursiveIcacls runs, exactly as install.ps1 has them, the
// icacls lines of Protect-ConfigFolder that go through what is in the
// config folder (/T), and only those: Remove-FolderLinks is not run.
const installPS1RecursiveIcacls = `param([string]$Script, [string]$ConfigDir)
$ErrorActionPreference = "Stop"
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$tokens, [ref]$errors)
if ($errors) { $errors | Format-List; exit 1 }
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "Protect-ConfigFolder" }, $true)
if (-not $fn) { throw "install.ps1 has no Protect-ConfigFolder" }
$admins = "S-1-5-32-544"
$lines = @($fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq "icacls" -and $n.Extent.Text -match ' /T( |$)' }, $true))
if ($lines.Count -eq 0) { throw "Protect-ConfigFolder has no recursive icacls line" }
foreach ($line in $lines) {
  if ($line.Extent.Text -notmatch ' /L( |$)') { throw "without /L: $($line.Extent.Text)" }
  Write-Output "RUN $($line.Extent.Text)"
  & ([scriptblock]::Create($line.Extent.Text))
  Write-Output "EXIT $LASTEXITCODE"
}
`

// The recursive icacls lines of install.ps1 (/T with /L) change a
// junction or symbolic link in the config folder itself, not the folder
// it leads to, even when Remove-FolderLinks missed it: /L holds on its
// own, as the second layer. What really is in the config folder is still
// reset, so the lines did run. (SH-07)
func TestInstallPS1IcaclsKeepLinkTargetsWithoutRemoval(t *testing.T) {
	requireAdmin(t)
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		needOnCI(t, "%v", "no Windows PowerShell")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "install.ps1")
	harness := filepath.Join(dir, "icacls.ps1")
	if err := os.WriteFile(script, InstallPS1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(harness, []byte(installPS1RecursiveIcacls), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"junction", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			s := newLinkSetup(t, kind)
			out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", harness,
				"-Script", script, "-ConfigDir", s.config).CombinedOutput()
			if err != nil {
				t.Fatalf("install.ps1's recursive icacls lines: %v\n%s", err, out)
			}
			if n := strings.Count(string(out), "RUN "); n < 2 {
				t.Errorf("ran %d recursive icacls lines, want /setowner and /reset:\n%s", n, out)
			}
			if _, err := os.Lstat(s.link); err != nil {
				t.Fatalf("the %s is gone, so this did not test /L on its own: %v", kind, err)
			}
			if c := s.changed(t); len(c) > 0 {
				t.Errorf("icacls /T /L went through the %s and changed the folder it leads to:\n%s\n%s", kind, strings.Join(c, "\n"), out)
			}
			sd, err := windows.GetNamedSecurityInfo(s.inside, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			if o, _, _ := sd.Owner(); o == nil || o.String() != "S-1-5-32-544" {
				t.Errorf("%s is owned by %v, want Administrators:\n%s", s.inside, o, out)
			}
			if sddl := sd.String(); strings.Contains(sddl, markerSID) {
				t.Errorf("%s keeps its own entry after the reset: %s\n%s", s.inside, sddl, out)
			}
		})
	}
}
