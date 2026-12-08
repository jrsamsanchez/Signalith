// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/learnsvc"
	"gopkg.in/yaml.v3"
)

// The course sign-up server is built from one pasted cloud config, so the
// controls its security review asked for are pinned here.
func TestLearnServiceCloudInit(t *testing.T) {
	b, err := os.ReadFile("learnsvc/cloud-init.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 32<<10 {
		t.Fatalf("cloud-init.yaml is %d bytes; Hetzner takes at most 32 KiB", len(b))
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("cloud-init.yaml does not parse: %v", err)
	}
	s := lf(b)
	for _, want := range []string{
		"apt purge -y openssh-server",
		"passwd -l root",
		"policy drop;",
		"tcp dport 443 accept",
		`meta skuid "learnsvc" counter drop`,
		"admin off",
		"LoadCredentialEncrypted=email.key:",
		"NoNewPrivileges=yes",
		"CapabilityBoundingSet=\n",
		"ProtectSystem=strict",
		"MemoryDenyWriteExecute=yes",
		"65760C51EDEA2017CEA2CA15155B6D79CA56EA34",
		"GOSUMDB=sum.golang.org",
		"learnsvc init-keys",
		"RuntimeDirectory=learnsvc",
		"ConditionPathExists=!/etc/learnsvc/setup-done",
		"systemctl mask --now serial-getty@ttyS0.service",
		"install -d -m 0700 -o learnsvc -g learnsvc /var/lib/learnsvc\n",
		"SystemMaxUse=",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("cloud-init.yaml lost %q", want)
		}
	}
	for _, never := range []string{"ssh_authorized_keys", "\npassword:", "chpasswd", "plain_text_passwd", "tcp dport 22"} {
		if strings.Contains(s, never) {
			t.Errorf("cloud-init.yaml must not contain %q", never)
		}
	}
	for _, want := range []string{
		"set -eu",
		"SETUP FAILED at step",
		"DPkg::Lock::Timeout=300",
		"Dpkg::Options::=--force-confold caddy",
		"grep -c '^pub:')\" = 1",
		`meta skuid "_apt" tcp dport 80 accept`,
		"disable_http_challenge",
		"StartLimitIntervalSec=0",
		"RestartSec=5",
		"OnFailure=learnsvc-failed@%n.service",
		"learnsvc helper recover",
		"learnsvc-relock.timer",
		// Purging openssh-server left sshd running on the trial server.
		"systemctl mask ssh.socket ssh.service sshd.service",
		"pkill -x 'sshd|sshd-session' || true",
		"no_ssh() { l=$(ss -Hltn 'sport = :22') && test -z \"$l\" && { r=0; pgrep -x 'sshd|sshd-session' >/dev/null || r=$?; test \"$r\" -eq 1; }; }",
		"systemctl disable --now learnsvc.service caddy.service learnsvc-helper.path learnsvc-check.timer learnsvc-setup-code.timer learnsvc-relock.timer >/dev/null 2>&1 || true\n",
		"if grep -q \"" + learnsvc.SetupIssueMark + "\" /run/issue.d/learnsvc-setup.issue 2>/dev/null; then rm -f /run/issue.d/learnsvc-setup.issue; fi\n",
		"next \"nothing listens for SSH\"\n      no_ssh\n",
		// First boot fails on the console if no setup code could be made.
		"systemctl start learnsvc-setup-code.service\n      grep -q \"" + learnsvc.SetupIssueMark + "\" /run/issue.d/learnsvc-setup.issue\n",
		// agetty reads /run/issue.d only when /etc/issue is missing.
		"ln -sfn /run/issue.d/learnsvc-setup.issue /etc/issue.d/learnsvc-setup.issue",
		"NoExecPaths=/",
		"runcmd:\n  - [/usr/local/sbin/learnsvc-firstboot]\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("cloud-init.yaml lost %q", want)
		}
	}
	// Everything runs from the one first-boot script, so the first
	// failure stops setup (S-03).
	if i := strings.Index(s, "runcmd:"); strings.Count(s[i:], "\n  - ") != 1 {
		t.Error("runcmd must run only the first-boot script")
	}
	// The Caddy key is checked before anything trusts it.
	check, dearmor := strings.Index(s, "65760C51EDEA2017CEA2CA15155B6D79CA56EA34"), strings.Index(s, "gpg --batch --yes --dearmor")
	if check < 0 || dearmor < 0 || check > dearmor {
		t.Error("the Caddy key must be checked before it is trusted")
	}
	// The release it builds is the one being cut, so the file at a tag
	// builds that tag (S-01).
	pin := regexp.MustCompile(`\n      LEARNSVC=(v[0-9]+\.[0-9]+\.[0-9]+)\n`).FindStringSubmatch(s)
	compose, err := os.ReadFile("docker/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	cur := regexp.MustCompile(`SIGNALITH_VERSION:-([0-9]+\.[0-9]+\.[0-9]+)\}`).FindSubmatch(compose)
	if pin == nil || cur == nil || pin[1] != "v"+string(cur[1]) {
		t.Errorf("in the release commit, set the line \"      LEARNSVC=v%s\" in deploy/learnsvc/cloud-init.yaml (docs/releasing.md), then add its SHA-256 to the release notes", cur[1])
	}
	// Inbound stays HTTPS only.
	if in := s[strings.Index(s, "chain input"):strings.Index(s, "chain forward")]; strings.Count(in, "tcp dport") != 1 || !strings.Contains(in, "tcp dport 443 accept") {
		t.Error("the input chain must open port 443 only")
	}
	// From the first release that can build learnsvc, its notes carry the
	// file's SHA-256, for the owner to compare with the setup page.
	if v := "v" + string(cur[1]); v != "v0.4.5" {
		notes, err := os.ReadFile("../.github/releases/" + string(cur[1]) + ".md")
		// Hashed with LF line ends whatever the checkout did (.gitattributes
		// pins the file to LF too), as pasted into the server (R-02).
		sum := sha256.Sum256([]byte(s))
		if err != nil || !strings.Contains(string(notes), hex.EncodeToString(sum[:])) {
			t.Errorf("add this line to .github/releases/%s.md (docs/releasing.md): \"Course sign-up server cloud config (deploy/learnsvc/cloud-init.yaml) SHA-256: %x\"", cur[1], sum)
		}
	}
	if strings.Contains(s, "@latest") || strings.Contains(s, "LEARNSVC_COMMIT") {
		t.Error("cloud-init.yaml must build a pinned release")
	}
	// The Caddyfile has no log directive: no access log of learners.
	if strings.Contains(s, "\n        log") {
		t.Error("Caddy must keep no access log for the course server")
	}
}
