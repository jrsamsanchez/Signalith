// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type composeFile struct {
	Include  []string                  `yaml:"include"`
	Services map[string]composeService `yaml:"services"`
	Networks map[string]any            `yaml:"networks"`
	Volumes  map[string]any            `yaml:"volumes"`
}

type composeService struct {
	Image       string   `yaml:"image"`
	User        string   `yaml:"user"`
	NetworkMode string   `yaml:"network_mode"`
	Networks    any      `yaml:"networks"`
	Ports       []string `yaml:"ports"`
	Environment any      `yaml:"environment"`
	Volumes     []string `yaml:"volumes"`
	CapAdd      []string `yaml:"cap_add"`
	CapDrop     []string `yaml:"cap_drop"`
	SecurityOpt []string `yaml:"security_opt"`
	DependsOn   any      `yaml:"depends_on"`
}

func readCompose(t *testing.T, path string) composeFile {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c composeFile
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return c
}

func envList(t *testing.T, v any) []string {
	t.Helper()
	switch e := v.(type) {
	case nil:
		return nil
	case []any:
		var out []string
		for _, x := range e {
			out = append(out, x.(string))
		}
		return out
	case map[string]any:
		var out []string
		for k, x := range e {
			out = append(out, k+"="+strings.TrimSpace(strings.ReplaceAll(yamlString(x), "\n", " ")))
		}
		return out
	}
	t.Fatalf("environment of unexpected type %T", v)
	return nil
}

func yamlString(v any) string {
	b, _ := yaml.Marshal(v)
	return string(b)
}

// The Docker quick start's OpenVAS add-on connects Signalith to gvmd with
// a password file only Signalith reads, never a password in the compose
// files, and keeps Greenbone off Signalith's network with no ports.
func TestOpenVASAddOn(t *testing.T) {
	addon := readCompose(t, "docker/docker-compose.openvas.yml")
	if len(addon.Include) != 1 || addon.Include[0] != "openvas/greenbone.yml" {
		t.Errorf("include = %v, want [openvas/greenbone.yml]", addon.Include)
	}
	sig, ok := addon.Services["signalith"]
	if !ok || len(addon.Services) != 1 {
		t.Fatalf("the add-on should change only the signalith service, has %v", addon.Services)
	}
	env := strings.Join(envList(t, sig.Environment), "\n")
	for _, want := range []string{
		"SIGNALITH_OPENVAS_ADDRESS=/run/gvmd/gvmd.sock",
		"SIGNALITH_OPENVAS_USERNAME=signalith",
		"SIGNALITH_OPENVAS_PASSWORD_FILE=/run/signalith-openvas/password",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("signalith's environment lacks %s", want)
		}
	}
	for _, v := range sig.Volumes {
		if !strings.HasSuffix(v, ":ro") {
			t.Errorf("signalith mounts %s writable; the add-on's volumes are read-only for it", v)
		}
	}
	if !strings.Contains(yamlString(sig.DependsOn), "openvas-login") {
		t.Error("signalith does not wait for openvas-login, so its password file may not exist yet")
	}

	gb := readCompose(t, "docker/openvas/greenbone.yml")
	if _, ok := gb.Networks["greenbone"]; !ok {
		t.Error("greenbone.yml has no network of its own")
	}
	if _, ok := gb.Volumes["openvas_login_vol"]; !ok {
		t.Error("greenbone.yml has no openvas_login_vol")
	}
	password := regexp.MustCompile(`(?i)password=`)
	// Greenbone removes old digests within days, so its images follow
	// their tags as in Greenbone's own compose file, never a digest.
	tagged := regexp.MustCompile(`^registry\.community\.greenbone\.net/community/[a-z0-9-]+:(stable|latest)$`)
	for name, s := range gb.Services {
		if len(s.Ports) > 0 {
			t.Errorf("%s publishes ports %v; Signalith reaches gvmd over its socket only", name, s.Ports)
		}
		if !strings.HasPrefix(s.Image, "registry.community.greenbone.net/community/") {
			t.Errorf("%s: image %s is not Greenbone's", name, s.Image)
		}
		if !tagged.MatchString(s.Image) {
			t.Errorf("%s: image %s must be Greenbone's :stable or :latest tag with no digest: Greenbone removes old digests", name, s.Image)
		}
		for _, e := range envList(t, s.Environment) {
			if password.MatchString(e) {
				t.Errorf("%s sets %s; passwords are made at run time, never written here", name, e)
			}
		}
		if name == "openvas-login" || name == "feed-key-check" {
			continue
		}
		if !strings.Contains(yamlString(s.Networks), "greenbone") {
			t.Errorf("%s is not on the greenbone network", name)
		}
	}

	login, ok := gb.Services["openvas-login"]
	if !ok {
		t.Fatal("greenbone.yml has no openvas-login service")
	}
	if login.NetworkMode != "none" {
		t.Errorf("openvas-login network_mode = %q, want none", login.NetworkMode)
	}
	if strings.Join(login.CapDrop, ",") != "ALL" {
		t.Errorf("openvas-login cap_drop = %v, want ALL", login.CapDrop)
	}
	for _, c := range login.CapAdd {
		if c != "CHOWN" && c != "SETUID" && c != "SETGID" {
			t.Errorf("openvas-login adds capability %s", c)
		}
	}
	if !strings.Contains(strings.Join(login.SecurityOpt, ","), "no-new-privileges:true") {
		t.Error("openvas-login lacks no-new-privileges")
	}
	if !strings.Contains(yamlString(gb.Services["gvmd"].DependsOn), "openvas-login") {
		t.Error("gvmd does not wait for openvas-login")
	}

	// The scanners trust a keyring built from gpg-data's with only
	// Greenbone's published feed key (F-GB1): the images are not pinned,
	// so gpg-data's keyring comes from the same registry as the feed.
	check, ok := gb.Services["feed-key-check"]
	if !ok {
		t.Fatal("greenbone.yml has no feed-key-check service")
	}
	if check.NetworkMode != "none" || strings.Join(check.CapDrop, ",") != "ALL" || strings.Join(check.CapAdd, ",") != "DAC_OVERRIDE,FOWNER" ||
		!strings.Contains(strings.Join(check.SecurityOpt, ","), "no-new-privileges:true") {
		t.Errorf("feed-key-check is not locked down: network %q, cap_drop %v, cap_add %v, security_opt %v",
			check.NetworkMode, check.CapDrop, check.CapAdd, check.SecurityOpt)
	}
	for _, name := range []string{"openvasd", "ospd-openvas"} {
		if !strings.Contains(yamlString(gb.Services[name].DependsOn), "feed-key-check") {
			t.Errorf("%s does not wait for feed-key-check, so it may trust an unchecked keyring", name)
		}
	}
	// gpg-data's own keyring is read only by the check; the scanners
	// mount the checked one, read-only.
	for name, s := range gb.Services {
		for _, v := range s.Volumes {
			if strings.HasPrefix(v, "gpg_data_vol:") && name != "gpg-data" && v != "gpg_data_vol:/signalith/gpg-data:ro" {
				t.Errorf("%s mounts gpg-data's unchecked keyring (%s); the scanners use feed_key_vol", name, v)
			}
			if strings.HasPrefix(v, "feed_key_vol:") && name != "feed-key-check" && !strings.HasSuffix(v, ":ro") {
				t.Errorf("%s mounts the checked feed keyring writable (%s)", name, v)
			}
		}
	}
	for _, name := range []string{"openvasd", "ospd-openvas"} {
		if !slices.Contains(gb.Services[name].Volumes, "feed_key_vol:/etc/openvas/gnupg:ro") {
			t.Errorf("%s does not use the checked feed keyring", name)
		}
	}
	key, err := os.ReadFile("docker/openvas/check-feed-key.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Greenbone's published fingerprint; see the source cited in the script.
	// Windows checkouts may have CRLF line ends.
	if !strings.Contains(strings.ReplaceAll(string(key), "\r\n", "\n"), "\nFEED_KEY=8AE4BE429B60A59B311C2E739823FAA60ED1E580\n") {
		t.Error("check-feed-key.sh does not pin Greenbone's Community Feed integrity key")
	}

	// No password on a command line, and the file goes to Signalith's
	// user only.
	for _, f := range []string{"docker/openvas/openvas-login.sh", "docker/openvas/start-gvmd.sh"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if regexp.MustCompile(`--(new-)?password`).Match(b) {
			t.Errorf("%s passes a password on gvmd's command line", f)
		}
	}
	b, _ := os.ReadFile("docker/openvas/openvas-login.sh")
	for _, want := range []string{"--role=User", "SIGNALITH_OPENVAS_OWNER:-65532:65532", "chown \"$reader\"", "chmod 400", "umask 077"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("openvas-login.sh lacks %q", want)
		}
	}
}

// The Linux packages' OpenVAS setup runs the same Greenbone files, keeps
// Signalith's password file and gvmd's socket away from other users, and
// puts no password on a command line or in the drop-in.
func TestOpenVASLinuxSetup(t *testing.T) {
	b, err := os.ReadFile("linux/openvas-setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`[ "$(id -u)" -eq 0 ]`,
		`install -d -m 0750 -o root -g "$(id -g "$user")" "$state"`,
		`install -d -m 0750 -o root -g "$(id -g "$user")" "$state/login"`,
		`SIGNALITH_OPENVAS_OWNER="$owner"`,
		"Environment=SIGNALITH_OPENVAS_PASSWORD_FILE=$state/login/password",
		`docker compose -p "$project" -f "$files/greenbone.yml"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("openvas-setup.sh lacks %s", want)
		}
	}
	if regexp.MustCompile(`(?i)OPENVAS_PASSWORD=|--password`).MatchString(s) {
		t.Error("openvas-setup.sh handles a password itself; gvmd makes it and only the file carries it")
	}
	nfpm, err := os.ReadFile("packages/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"greenbone.yml", "openvas-login.sh", "start-gvmd.sh", "check-feed-key.sh", "setup.sh"} {
		if !strings.Contains(string(nfpm), "dst: /usr/share/signalith/openvas/"+f) {
			t.Errorf("the packages do not install %s", f)
		}
	}
}
