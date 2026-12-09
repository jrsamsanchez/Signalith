// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package vulnscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/endpoint"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// fakeVigilEnv makes the test binary act as Vigil: "ok" prints vigilJSON,
// "fail" stops as Vigil does on an error. VULNSCAN_TEST_VIGIL_SAW, when
// set, is a file it writes its arguments, scope file and environment to.
const fakeVigilEnv = "VULNSCAN_TEST_FAKE_VIGIL"

const vigilJSON = `{"started_at":"2026-01-01T00:00:00Z","finished_at":"2026-01-01T00:01:00Z","targets":["192.0.2.0/24"],
"services":[
 {"host":"192.0.2.10","ip":"192.0.2.10","port":22,"protocol":"tcp","banner":"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5","product":"OpenSSH","version":"8.2p1","cpe":"cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*","distro":"Ubuntu"},
 {"host":"192.0.2.10","ip":"192.0.2.10","port":443,"protocol":"tcp","product":"Apache httpd","version":"2.4.49","cpe":"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*","tls":{"version":"TLS 1.2","subject":"web","issuer":"ca","not_after":"2027-01-01T00:00:00Z"}},
 {"host":"files.corp.example","ip":"192.0.2.12","port":23,"protocol":"tcp","banner":"login:"}],
"findings":[
 {"id":"files.corp.example:23:vigil-telnet","host":"files.corp.example","ip":"192.0.2.12","port":23,"title":"Telnet service exposed","severity":"high","kev":false,"confidence":"confirmed","risk_score":60,"evidence":"login:","remediation":"Turn Telnet off and use SSH.","source":"vigil-check","first_seen":"2026-01-01T00:01:00Z"},
 {"id":"192.0.2.10:443:CVE-2099-0001","host":"192.0.2.10","ip":"192.0.2.10","port":443,"title":"made up","cve":"CVE-2099-0001","severity":"critical","kev":false,"confidence":"version","risk_score":1,"source":"nvd","first_seen":"2026-01-01T00:01:00Z"}],
"cve_checked":false}
`

func fakeVigilMain(mode string, args []string) int {
	if len(args) > 0 && args[0] == "version" {
		fmt.Println("vigil 0.1.0")
		return 0
	}
	if saw := os.Getenv("VULNSCAN_TEST_VIGIL_SAW"); saw != "" {
		var b strings.Builder
		b.WriteString(strings.Join(args, "\n") + "\n--scope--\n")
		for i, a := range args {
			if a == "--scope" && i+1 < len(args) {
				scope, _ := os.ReadFile(args[i+1])
				b.Write(scope)
			}
		}
		b.WriteString("--env--\n" + strings.Join(os.Environ(), "\n"))
		_ = os.WriteFile(saw, []byte(b.String()), 0o600)
	}
	fmt.Fprintln(os.Stderr, `time=2026-01-01T00:00:01Z level=INFO msg=discovery probes=128 of=256`)
	if mode == "fail" {
		fmt.Fprintln(os.Stderr, "vigil: target 10.0.0.0/8 is not in the scope file")
		return 1
	}
	fmt.Print(vigilJSON)
	return 0
}

// fakeVigilPath returns the path of a program that acts as Vigil in mode.
func fakeVigilPath(t *testing.T, mode string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skip("the test binary cannot be found:", err)
	}
	t.Setenv(fakeVigilEnv, mode)
	return exe
}

func TestVigilArgs(t *testing.T) {
	tg := target("192.0.2.0/24", "198.51.100.10-12", "files.corp.example.")
	tg.Exclude = []string{"192.0.2.5", "192.0.2.64/28"}
	tg.Gentle = true
	a := VigilArgs(tg, "/tmp/s.yaml", "/tmp/c")
	want := []string{"scan", "--scope", "/tmp/s.yaml", "--format", "json", "--no-cve", "--kev-url", "off", "--epss-url", "off",
		"--cache", "/tmp/c", "--verbose", "--ports", vigilPorts(""), "--gentle", "--passive", "--skip", "192.0.2.5,192.0.2.64/28",
		"--", "192.0.2.0/24", "198.51.100.10", "198.51.100.11", "198.51.100.12", "files.corp.example"}
	if !slices.Equal(a, want) {
		t.Errorf("args\n%q\nwant\n%q", a, want)
	}
	scope := string(vigilScope(tg))
	for _, s := range []string{`- "192.0.2.0/24"`, `- "198.51.100.12"`, "domains:\n  - \"files.corp.example\"\n"} {
		if !strings.Contains(scope, s) {
			t.Errorf("scope lacks %q:\n%s", s, scope)
		}
	}
	for p, want := range map[string]string{PortsTop100: "top", PortsAll: "1-65535", "22,80,8000-8100": "22,80,8000-8100"} {
		if got := vigilPorts(p); got != want {
			t.Errorf("ports %q = %q", p, got)
		}
	}
	if !strings.HasPrefix(vigilPorts(PortsTop1000), "1-1024,") {
		t.Error(vigilPorts(PortsTop1000))
	}
	if ok, _ := VigilFits(tg); !ok {
		t.Error("fits")
	}
	for _, bad := range []Target{{Ports: "22,U:161"}, {Exclude: []string{"printer.corp.example"}}} {
		if ok, why := VigilFits(bad); ok || why == "" {
			t.Errorf("%+v fits", bad)
		}
	}
	env := vigilEnv([]string{"PATH=/bin", "SIGNALITH_NVD_API_KEY=x", "VIGIL_SIGNALITH_TOKEN=y", "signalith_opensearch_password=z", "HOME=/h"})
	if !slices.Equal(env, []string{"PATH=/bin", "HOME=/h"}) {
		t.Errorf("env %q", env)
	}
}

func TestVigilProgram(t *testing.T) {
	ctx := context.Background()
	saw := filepath.Join(t.TempDir(), "saw")
	t.Setenv("VULNSCAN_TEST_VIGIL_SAW", saw)
	t.Setenv("SIGNALITH_NVD_API_KEY", "secret-key")
	r := &VigilRunner{Path: fakeVigilPath(t, "ok")}
	var mu sync.Mutex
	var prog []Progress
	hosts, err := r.Scan(ctx, target("192.0.2.0/24"), func(p Progress) { mu.Lock(); prog = append(prog, p); mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts %+v", hosts)
	}
	web, files := hosts[0], hosts[1]
	if web.Address != "192.0.2.10" || web.Hostname != "" || len(web.Services) != 2 {
		t.Errorf("web %+v", web)
	}
	ssh, https := web.Services[0], web.Services[1]
	if ssh.Name != "ssh" || ssh.Product != "OpenSSH" || ssh.Extra != "Ubuntu" || builtBy(ssh) != "Ubuntu" || len(ssh.CPEs) != 1 ||
		https.Tunnel != "ssl" || len(https.Found) != 0 {
		t.Errorf("web services %+v", web.Services)
	}
	if files.Address != "192.0.2.12" || files.Hostname != "files.corp.example" || len(files.Services) != 1 ||
		files.Services[0].Name != "telnet" || len(files.Services[0].Found) != 1 {
		t.Fatalf("files %+v", files)
	}
	f := files.Services[0].Found[0]
	if f.Source != SourceVigil || f.Check != "files.corp.example:23:vigil-telnet" || f.Severity != "high" || f.Solution == "" || f.Key() != f.Check {
		t.Errorf("finding %+v", f)
	}
	mu.Lock()
	if len(prog) != 1 || prog[0].Task != "Vigil" || prog[0].Percent != 47.5 {
		t.Errorf("progress %+v", prog)
	}
	mu.Unlock()
	b, _ := os.ReadFile(saw)
	got := string(b)
	if !strings.Contains(got, "--no-cve") || !strings.Contains(got, `- "192.0.2.0/24"`) || strings.Contains(got, "secret-key") {
		t.Errorf("Vigil saw:\n%s", got)
	}
	// Its files are gone once it ends.
	for _, a := range strings.Split(got, "\n") {
		if strings.HasSuffix(a, "scope.yaml") {
			if _, err := os.Stat(a); !os.IsNotExist(err) {
				t.Errorf("scope file left: %v", err)
			}
		}
	}

	r = &VigilRunner{Path: fakeVigilPath(t, "fail")}
	if _, err := r.Scan(ctx, target("192.0.2.0/24"), nil); err == nil || err.Error() != "Vigil stopped with an error: target 10.0.0.0/8 is not in the scope file" {
		t.Errorf("fail %v", err)
	}
	if _, err := (&VigilRunner{}).Scan(ctx, target("192.0.2.1"), nil); err == nil {
		t.Error("no Vigil")
	}
	if v, err := VigilVersion(ctx, fakeVigilPath(t, "ok")); v != "0.1.0" || err != nil {
		t.Errorf("version %q %v", v, err)
	}
}

func TestFindVigil(t *testing.T) {
	exe := fakeVigilPath(t, "ok")
	t.Setenv("SIGNALITH_VIGIL", exe)
	if FindVigil() != exe {
		t.Error("env path")
	}
	t.Setenv("SIGNALITH_VIGIL", "off")
	if FindVigil() != "" {
		t.Error("off")
	}
	t.Setenv("SIGNALITH_VIGIL", exe+"-missing")
	if FindVigil() != "" {
		t.Error("missing")
	}
}

// With Vigil installed, scans use it; Signalith matches the software it
// finds to CVEs and adds its checks' findings. Nmap scans when Vigil fails
// or when the settings say so.
func TestScanWithVigil(t *testing.T) {
	var calls int
	var mu sync.Mutex
	srv := fakeNVD(t, &calls, &mu)
	defer srv.Close()
	ctx := context.Background()
	var nmapArgs []string
	run := func(mode string, nmapOnly bool) (*Scanner, *Scan, *events) {
		ev := &events{}
		st := NewStore(endpoint.NewMemoryDocs(), "signalith")
		s := &Scanner{Store: st, NVD: &NVD{URL: srv.URL, Gap: time.Millisecond}, Events: ev, Server: "siem-a", Runner: fakeNmap(nmapXML, &nmapArgs),
			Vigil: &VigilRunner{Path: fakeVigilPath(t, mode)}, Checker: &Checker{FindNmap: func() string { return "/usr/bin/nmap" }}}
		set, err := st.SaveSettings(ctx, Settings{Targets: []Target{target("192.0.2.0/24")}, CVELookup: true, NmapOnly: nmapOnly}, store.Version{}, "alice")
		if err != nil {
			t.Fatal(err)
		}
		sc, _ := st.NewScan(ctx, set.Targets[0], TriggerManual, "alice")
		nmapArgs = nil
		if err := s.Step(ctx); err != nil {
			t.Fatal(err)
		}
		got, _, _ := st.Scan(ctx, sc.ID)
		return s, got, ev
	}

	s, sc, ev := run("ok", false)
	if sc.State != StateDone || sc.Engine != EngineVigil || nmapArgs != nil || sc.Counts.Hosts != 2 || sc.Counts.KEV != 2 {
		t.Fatalf("vigil scan %+v nmap %v", sc, nmapArgs)
	}
	hosts, _ := s.Store.Hosts(ctx)
	var telnet *Vuln
	for _, h := range hosts {
		for _, svc := range h.Services {
			for i, v := range svc.Vulns {
				if v.CVE == "CVE-2099-0001" {
					t.Error("Vigil's own CVE kept")
				}
				if v.Source == SourceVigil {
					telnet = &svc.Vulns[i]
				}
			}
		}
	}
	if telnet == nil || telnet.Name != "Telnet service exposed" {
		t.Errorf("telnet finding %+v", telnet)
	}
	var vigilEv map[string]any
	for _, e := range ev.evs {
		if e.Fields["vendor_product"] != "Signalith Vigil scan" {
			t.Errorf("vendor_product %v", e.Fields["vendor_product"])
		}
		if e.Fields["vuln_source"] == SourceVigil {
			vigilEv = e.Fields
		}
	}
	if vigilEv == nil || vigilEv["signature"] != "Telnet service exposed" || vigilEv["signature_id"] != "files.corp.example:23:vigil-telnet" ||
		vigilEv["app"] != "telnet" || vigilEv["severity"] != "high" {
		t.Errorf("vigil event %v", vigilEv)
	}

	_, sc, _ = run("fail", false)
	if sc.State != StateDone || sc.Engine != EngineNmap || nmapArgs == nil || !strings.Contains(sc.EngineNote, "Vigil failed") {
		t.Errorf("fallback %+v", sc)
	}
	_, sc, _ = run("ok", true)
	if sc.State != StateDone || sc.Engine != EngineNmap || nmapArgs == nil || sc.EngineNote != "" {
		t.Errorf("nmap only %+v", sc)
	}
}

func TestVigilCheck(t *testing.T) {
	ctx := context.Background()
	c := &Checker{FindNmap: func() string { return "" }, FindVigil: func() string { return "/opt/vigil/vigil" },
		VigilVersion: func(context.Context, string) (string, error) { return "0.1.0", nil }}
	checks, nmap, vigil := c.RunAll(ctx, DefaultSettings(), nil)
	if nmap != "" || vigil != "/opt/vigil/vigil" || !Ready(checks) {
		t.Errorf("vigil only: %q %q %+v", nmap, vigil, checks)
	}
	set := DefaultSettings()
	set.NmapOnly = true
	if checks, _, vigil = c.RunAll(ctx, set, nil); vigil != "" || Ready(checks) {
		t.Errorf("nmap only without Nmap: %q ready %v", vigil, Ready(checks))
	}
	c.FindVigil = func() string { return "" }
	if checks, _, vigil = c.RunAll(ctx, DefaultSettings(), nil); vigil != "" || Ready(checks) {
		t.Errorf("neither: %q", vigil)
	}
}
