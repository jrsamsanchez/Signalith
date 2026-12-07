// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os"
	"strings"
	"testing"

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
		"apt-get purge -y openssh-server",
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
		"systemctl mask serial-getty@ttyS0.service",
		"SystemMaxUse=",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("cloud-init.yaml lost %q", want)
		}
	}
	for _, never := range []string{"ssh_authorized_keys", "\npassword:", "chpasswd", "plain_text_passwd", "tcp dport 22", "tcp dport 80 "} {
		if strings.Contains(s, never) {
			t.Errorf("cloud-init.yaml must not contain %q", never)
		}
	}
	// The Caddy key check and everything that trusts the key run in one
	// shell that stops the server on any failure (fail closed).
	caddy := false
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "65760C51EDEA2017CEA2CA15155B6D79CA56EA34") {
			caddy = strings.Contains(line, "sh -ec '") && strings.Contains(line, "gpg --dearmor") &&
				strings.Contains(line, "apt-get install -y caddy") && strings.HasSuffix(strings.TrimSpace(line), "|| poweroff")
		}
	}
	if !caddy {
		t.Error("the Caddy key pin must sit in one sh -ec with the dearmor and install, ending in || poweroff")
	}
	// The Caddyfile has no log directive: no access log of learners.
	if strings.Contains(s, "\n        log") {
		t.Error("Caddy must keep no access log for the course server")
	}
}
