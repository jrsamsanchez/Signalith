// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package vulnscan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// When Vigil (github.com/jrsamsanchez/vigil), an open source vulnerability
// scanner, is installed on a scanning server, Signalith runs it in place
// of Nmap to find the hosts, open ports and software of a network, and
// Nmap stays the fallback: for a network Vigil cannot scan as asked, when
// Vigil fails, and on servers without it. Signalith still matches the
// software to CVEs and ranks them itself, as for Nmap's results, so
// Vigil is run without CVE lookups or downloads of its own; the
// weaknesses its own checks find (Telnet open, an expired certificate)
// are added as findings.

// SourceVigil marks a weakness one of Vigil's checks found, and the
// results the Vigil scanner sent (VigilTarget).
const SourceVigil = "vigil"

// Scan engines, Scan.Engine.
const (
	EngineNmap  = "nmap"
	EngineVigil = "vigil"
)

// vigilPlaces are where Vigil is usually installed, tried after the PATH.
func vigilPlaces() []string {
	if runtime.GOOS == "windows" {
		var out []string
		for _, env := range []string{"ProgramFiles", "ProgramW6432"} {
			if d := os.Getenv(env); d != "" {
				out = append(out, filepath.Join(d, "Vigil", "vigil.exe"))
			}
		}
		return append(out, `C:\Program Files\Vigil\vigil.exe`)
	}
	return []string{"/usr/local/bin/vigil", "/usr/bin/vigil", "/opt/vigil/vigil"}
}

// FindVigil returns the path of the Vigil program, or "" when it is not
// installed. SIGNALITH_VIGIL names it when it is somewhere else; set to
// "off", Signalith never uses Vigil.
func FindVigil() string {
	if p := os.Getenv("SIGNALITH_VIGIL"); p != "" {
		if strings.EqualFold(p, "off") {
			return ""
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
		return ""
	}
	if p, err := exec.LookPath("vigil"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
		return p
	}
	for _, p := range vigilPlaces() {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

var vigilVersionRE = regexp.MustCompile(`^vigil ([0-9A-Za-z][0-9A-Za-z.+-]{0,40})\s*$`)

// VigilVersion runs "vigil version" and returns the version it prints.
func VigilVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if m := vigilVersionRE.FindSubmatch(out); m != nil {
		return string(m[1]), nil
	}
	if err != nil {
		return "", fmt.Errorf("%s version failed: %v %s", path, err, firstLine(out))
	}
	return "", fmt.Errorf("%s version did not say which version of Vigil it is", path)
}

// VigilRunner runs Vigil. Tests replace Exec.
type VigilRunner struct {
	Path string
	// Exec starts the program; nil uses os/exec. stderr gets each line
	// the program writes there.
	Exec func(ctx context.Context, path string, args []string, stderr func(string)) (stdout io.ReadCloser, wait func() error, err error)
}

// ready reports whether r can run Vigil.
func (r *VigilRunner) ready() bool { return r != nil && (r.Path != "" || r.Exec != nil) }

// errVigilCannot is a network Vigil cannot scan as asked: Nmap scans it.
var errVigilCannot = errors.New("Vigil cannot scan this network as asked")

// VigilFits reports whether Vigil can scan a network as its settings ask,
// and why not: Vigil scans TCP only, and skips addresses only.
func VigilFits(t Target) (bool, string) {
	if strings.Contains(strings.ToUpper(t.Ports), "U:") {
		return false, "the network's ports include UDP, which Vigil does not scan"
	}
	if _, names := vigilEntries(t.Exclude); len(names) > 0 {
		return false, "the network skips host names, and Vigil skips only addresses and networks"
	}
	return true, ""
}

// vigilPorts is Vigil's --ports for a network's port choice. Vigil has its
// own list of common ports ("top"); the top 1,000 Nmap scans become ports
// 1 to 1024 and Vigil's common ports above them.
func vigilPorts(p string) string {
	switch p {
	case PortsTop100:
		return "top"
	case PortsTop1000, "":
		return "1-1024,1080,1194,1433,1521,1723,1883,2049,2082,2083,2181,2375,2376,2379,3000,3128,3268,3306,3389,3690," +
			"4443,4848,5000,5060,5432,5601,5672,5900,5985,5986,6379,6443,7001,7443,8000,8008,8080,8081,8086,8088,8443,8500," +
			"8888,9000,9042,9090,9092,9200,9300,9443,10000,10250,11211,15672,27017,50000"
	case PortsAll:
		return "1-65535"
	}
	return p
}

// vigilEntries turns a network's entries into Vigil's: a range of the
// last octet (192.0.2.10-50), which Vigil does not take, becomes its
// addresses. Networks and addresses go in the scope file's networks,
// host names in its domains (each name only).
func vigilEntries(entries []string) (addrs, names []string) {
	for _, e := range entries {
		if lo, hi, ok := lastOctetRange(e); ok {
			base := e[:strings.LastIndexByte(e, '.')]
			for i := lo; i <= hi; i++ {
				addrs = append(addrs, base+"."+strconv.Itoa(i))
			}
			continue
		}
		if _, err := netip.ParseAddr(e); err == nil {
			addrs = append(addrs, e)
			continue
		}
		if _, err := netip.ParsePrefix(e); err == nil {
			addrs = append(addrs, e)
			continue
		}
		names = append(names, strings.TrimSuffix(strings.ToLower(e), "."))
	}
	return addrs, names
}

// vigilScope is the scope file Vigil requires: exactly the network's
// entries, which Target.Validate checked are addresses, networks and
// host names, so quoting them is enough.
func vigilScope(t Target) []byte {
	addrs, names := vigilEntries(t.Networks)
	var b strings.Builder
	b.WriteString("# Written by Signalith for one scan of " + strconv.Quote(t.Name) + ".\nnetworks:\n")
	for _, a := range addrs {
		b.WriteString("  - " + strconv.Quote(a) + "\n")
	}
	b.WriteString("domains:\n")
	for _, n := range names {
		b.WriteString("  - " + strconv.Quote(n) + "\n")
	}
	return []byte(b.String())
}

// VigilArgs returns Vigil's command line for a network, with its scope
// file and a cache folder of its own. CVE lookups and the KEV and EPSS
// downloads are off: Signalith does them.
func VigilArgs(t Target, scopeFile, cacheDir string) []string {
	a := []string{"scan", "--scope", scopeFile, "--format", "json", "--no-cve", "--kev-url", "off", "--epss-url", "off",
		"--cache", cacheDir, "--verbose", "--ports", vigilPorts(t.Ports)}
	if t.Gentle {
		// One probe at a time, 20 a second, and no check that sends a
		// request of its own.
		a = append(a, "--gentle", "--passive")
	}
	if len(t.Exclude) > 0 {
		skip, _ := vigilEntries(t.Exclude)
		a = append(a, "--skip", strings.Join(skip, ","))
	}
	addrs, names := vigilEntries(t.Networks)
	return append(append(a, "--"), append(addrs, names...)...)
}

// vigilMaxOutput caps what is read of Vigil's results.
const vigilMaxOutput = 256 << 20

func execVigil(ctx context.Context, path string, args []string, onErr func(string)) (io.ReadCloser, func() error, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = 10 * time.Second
	// Vigil needs nothing from Signalith's environment: an NVD key or a
	// token there is not handed on.
	cmd.Env = vigilEnv(os.Environ())
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(errPipe)
		sc.Buffer(make([]byte, 64<<10), 64<<10)
		for sc.Scan() {
			onErr(sc.Text())
		}
		_, _ = io.Copy(io.Discard, errPipe)
	}()
	return out, func() error { wg.Wait(); return cmd.Wait() }, nil
}

// vigilEnv is the environment Vigil runs with: Signalith's own variables
// and Vigil's (which could point it elsewhere or hand it a token) are
// left out.
func vigilEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		u := strings.ToUpper(k)
		if strings.HasPrefix(u, "SIGNALITH_") || strings.HasPrefix(u, "VIGIL_") || strings.HasPrefix(u, "OPENSEARCH") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

var vigilProgressRE = regexp.MustCompile(`msg=discovery\b.*\bprobes=(\d+)\b.*\bof=(\d+)\b`)

// Scan runs Vigil on a network and returns the hosts it found up.
func (r *VigilRunner) Scan(ctx context.Context, t Target, progress func(Progress)) ([]ScannedHost, error) {
	if r.Path == "" && r.Exec == nil {
		return nil, errors.New("Vigil is not installed on the scanning server")
	}
	if ok, _ := VigilFits(t); !ok {
		return nil, errVigilCannot
	}
	dir, err := os.MkdirTemp("", "signalith-vigil-")
	if err != nil {
		return nil, fmt.Errorf("could not make a folder for Vigil: %w", err)
	}
	defer os.RemoveAll(dir)
	scope := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(scope, vigilScope(t), 0o600); err != nil {
		return nil, fmt.Errorf("could not write Vigil's scope file: %w", err)
	}
	cache := filepath.Join(dir, "cache")
	if err := os.Mkdir(cache, 0o700); err != nil {
		return nil, fmt.Errorf("could not make Vigil's cache folder: %w", err)
	}
	start := r.Exec
	if start == nil {
		start = execVigil
	}
	var mu sync.Mutex
	var problem string
	onErr := func(line string) {
		if m := vigilProgressRE.FindStringSubmatch(line); m != nil {
			done, _ := strconv.Atoi(m[1])
			total, _ := strconv.Atoi(m[2])
			if total > 0 && progress != nil {
				// Finding the open ports is most of a scan; the checks
				// and fingerprints after it are quick.
				progress(Progress{Task: "Vigil", Percent: min(95, float64(done)*95/float64(total))})
			}
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "vigil:") && problem == "" {
			problem = strings.TrimSpace(strings.TrimPrefix(l, "vigil:"))
			if len(problem) > 300 {
				problem = problem[:300] + "…"
			}
		}
	}
	out, wait, err := start(ctx, r.Path, VigilArgs(t, scope, cache), onErr)
	if err != nil {
		return nil, fmt.Errorf("could not start Vigil: %w", err)
	}
	var res vigilResult
	derr := json.NewDecoder(io.LimitReader(out, vigilMaxOutput)).Decode(&res)
	_, _ = io.Copy(io.Discard, out)
	_ = out.Close()
	werr := wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if werr != nil {
		mu.Lock()
		msg := problem
		mu.Unlock()
		if msg == "" {
			msg = werr.Error()
		}
		return nil, fmt.Errorf("Vigil stopped with an error: %s", msg)
	}
	if derr != nil {
		return nil, fmt.Errorf("could not read Vigil's results: %w", derr)
	}
	return res.hosts(), nil
}

// vigilResult is Vigil's JSON (--format json), the parts read here.
type vigilResult struct {
	Services []struct {
		Host     string `json:"host"`
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
		Product  string `json:"product"`
		Version  string `json:"version"`
		CPE      string `json:"cpe"`
		Distro   string `json:"distro"`
		TLS      *struct {
			Version string `json:"version"`
		} `json:"tls"`
	} `json:"services"`
	Findings []struct {
		ID          string  `json:"id"`
		Host        string  `json:"host"`
		IP          string  `json:"ip"`
		Port        int     `json:"port"`
		Title       string  `json:"title"`
		CVE         string  `json:"cve"`
		Severity    string  `json:"severity"`
		CVSS        float64 `json:"cvss"`
		Evidence    string  `json:"evidence"`
		Remediation string  `json:"remediation"`
	} `json:"findings"`
}

// Caps on what one Vigil result keeps, as for Nmap's.
const (
	vigilMaxServices = 2000
	vigilMaxFindings = 1000
	vigilMaxText     = 500
)

// vigilServiceNames are the service names Nmap gives the ports that
// searches and detections ask about by name (app), for the open ports
// Vigil finds, which it does not name.
var vigilServiceNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3", 111: "rpcbind",
	135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds",
	512: "exec", 513: "login", 514: "shell", 636: "ldapssl", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s",
	1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc",
	5985: "wsman", 5986: "wsmans", 6379: "redis", 8080: "http-proxy", 8443: "https-alt", 9200: "wap-wsp",
	11211: "memcache", 27017: "mongod",
}

// hosts turns Vigil's results into hosts, by address.
func (r *vigilResult) hosts() []ScannedHost {
	byAddr := map[string]*ScannedHost{}
	var order []string
	host := func(name, ip string) *ScannedHost {
		addr := ip
		if a, err := netip.ParseAddr(ip); err == nil {
			addr = a.Unmap().String()
		} else {
			addr = name
		}
		if addr == "" || len(addr) > maxEntryLen {
			return nil
		}
		h := byAddr[addr]
		if h == nil {
			if len(order) >= maxHosts {
				return nil
			}
			h = &ScannedHost{Address: addr, Services: []Service{}}
			if name != "" && name != addr && hostnameRE.MatchString(name) {
				h.Hostname = name
			}
			byAddr[addr] = h
			order = append(order, addr)
		}
		return h
	}
	service := func(h *ScannedHost, port int, transport string) *Service {
		if transport == "" {
			transport = "tcp"
		}
		for i := range h.Services {
			if h.Services[i].Port == port && h.Services[i].Transport == transport {
				return &h.Services[i]
			}
		}
		if len(h.Services) >= vigilMaxServices {
			return nil
		}
		s := Service{Port: port, Transport: transport}
		if port > 0 {
			s.Name = vigilServiceNames[port]
		}
		h.Services = append(h.Services, s)
		return &h.Services[len(h.Services)-1]
	}
	for _, s := range r.Services {
		if s.Port < 1 || s.Port > 65535 || (s.Protocol != "" && s.Protocol != "tcp" && s.Protocol != "udp") {
			continue
		}
		h := host(s.Host, s.IP)
		if h == nil {
			continue
		}
		svc := service(h, s.Port, s.Protocol)
		if svc == nil {
			continue
		}
		svc.Product, svc.Version = cut(s.Product, 200), cut(s.Version, 100)
		// The distribution the banner names, read by builtBy as Nmap's
		// extra info is, so its CVEs are marked version only.
		svc.Extra = cut(s.Distro, 100)
		if s.CPE != "" {
			if _, ok := ParseCPE(s.CPE); ok {
				svc.CPEs = []string{cut(s.CPE, 300)}
			}
		}
		if s.TLS != nil {
			svc.Tunnel = "ssl"
		}
	}
	for _, f := range r.Findings {
		// CVEs are matched by Signalith; Vigil runs with --no-cve, and any
		// CVE it names anyway is left to that match.
		if f.CVE != "" || f.Port < 0 || f.Port > 65535 {
			continue
		}
		h := host(f.Host, f.IP)
		if h == nil {
			continue
		}
		svc := service(h, f.Port, "tcp")
		if svc == nil || len(svc.Found) >= vigilMaxFindings {
			continue
		}
		v := Vuln{Source: SourceVigil, Name: cut(f.Title, 200), Description: cut(f.Evidence, vigilMaxText),
			Solution: cut(f.Remediation, vigilMaxText), Check: cut(f.ID, 300)}
		switch sev := strings.ToLower(f.Severity); sev {
		case "critical", "high", "medium", "low":
			v.Severity = sev
		default:
			v.Severity = "low"
		}
		if f.CVSS > 0 && f.CVSS <= 10 {
			v.CVSS = f.CVSS
		}
		if v.Name == "" || v.Check == "" {
			continue
		}
		svc.Found = append(svc.Found, v)
	}
	out := make([]ScannedHost, 0, len(order))
	for _, a := range order {
		out = append(out, *byAddr[a])
	}
	return out
}

// cut trims s to at most n bytes, on a character boundary.
func cut(s string, n int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, ""))
	if len(s) <= n {
		return s
	}
	for n > 0 && !isRuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }
