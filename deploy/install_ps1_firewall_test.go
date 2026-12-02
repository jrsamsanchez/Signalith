// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Windows installer's firewall rules (the web page, agents and syslog)
// apply on domain and private networks unless -FirewallProfile (the .msi's
// FIREWALLPROFILE) says otherwise, so a laptop on a public network does not
// offer the sign-in page there. Rules from older versions, which applied
// on every profile, are moved unless the computer is on a public network
// now.
func TestInstallPS1FirewallRulesSkipPublicNetworks(t *testing.T) {
	ps1 := strings.ReplaceAll(string(InstallPS1), "\r\n", "\n")
	for _, want := range []string{
		`[string]$FirewallProfile = ""`,
		`$fwProfile = "Domain,Private"`,
		`$firewall = @{ Profile = `,
		`Get-NetConnectionProfile`,
		// Syslog rules the config no longer has are removed.
		`Remove-NetFirewallRule -DisplayName 'Signalith syslog *'`,
	} {
		if !strings.Contains(ps1, want) {
			t.Errorf("install.ps1 lacks %s", want)
		}
	}
	// Every rule the script makes carries the profile.
	news := regexp.MustCompile(`(?m)^\s*New-NetFirewallRule[^\n]*`).FindAllString(ps1, -1)
	if len(news) != 3 {
		t.Fatalf("install.ps1 makes %d firewall rules, want 3 (web, agents, syslog): %q", len(news), news)
	}
	for _, line := range news {
		if strings.Contains(line, "@rule") {
			continue
		}
		if !strings.Contains(line, "@firewall") {
			t.Errorf("firewall rule without the profile: %s", line)
		}
	}
	if !strings.Contains(ps1, `Action = "Allow" } + $firewall`) {
		t.Error("the syslog rules do not carry the profile")
	}
	// A profile New-NetFirewallRule would refuse stops the script before
	// it changes anything.
	check := strings.Index(ps1, `if ($FirewallProfile -and $FirewallProfile -notmatch`)
	if check < 0 || check > strings.Index(ps1, "function Grant-ServiceAccess") {
		t.Error("install.ps1 must check -FirewallProfile before it changes anything")
	}

	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	setup := read("windows/msi/msi-setup.ps1")
	for _, want := range []string{`[string]$FirewallProfile = "fw:"`, `$FirewallProfile -replace '^fw:', ''`, `-FirewallProfile $FirewallProfile`} {
		if !strings.Contains(setup, want) {
			t.Errorf("msi-setup.ps1 lacks %s", want)
		}
	}
	wxs := read("windows/msi/Package.wxs")
	for _, want := range []string{`<Property Id="FIREWALLPROFILE" Secure="yes" />`, `-FirewallProfile &quot;fw:[FIREWALLPROFILE]&quot;`} {
		if !strings.Contains(wxs, want) {
			t.Errorf("Package.wxs lacks %s", want)
		}
	}
}
