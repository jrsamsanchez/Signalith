// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"fmt"
	"strings"
	"time"
)

// The other stories. Lesser true positives are real but small and not
// the intrusion: a failed SSH password guesser, a cryptocurrency miner, a
// credential phishing page, an employee walking off with a share, an
// outside address locking an account out. Decoys look like attacks and
// are not: an admin pushing a patch with PsExec, the authorised
// vulnerability scanner, the nightly backup's big upload, the software
// management agent's encoded PowerShell, a user's stale password
// failing over and over, an admin downloading a tool with certutil, IT
// creating a service account. Each scenario takes 1 or 2 of the first
// and 2 or 3 of the second.

// sideStory is what one of these stories did.
type sideStory struct {
	id     string
	lesser bool // a true positive; else a decoy
	host   *host
	hosts  []*host
	user   *person
	admin  *person
	ip     string
	domain string
	acct   string
	count  int
	t      time.Time
}

type storyTemplate struct {
	id     string
	lesser bool
	build  func(w *world, s *sideStory)
}

var lesserTemplates = []storyTemplate{
	{"sshspray", true, (*world).storySSHSpray},
	{"miner", true, (*world).storyMiner},
	{"phish", true, (*world).storyPhish},
	{"insider", true, (*world).storyInsider},
	{"lockout", true, (*world).storyLockout},
}

var decoyTemplates = []storyTemplate{
	{"adminpsexec", false, (*world).storyAdminPsExec},
	{"scanner", false, (*world).storyScanner},
	{"backup", false, (*world).storyBackup},
	{"mgmtps", false, (*world).storyMgmtPowerShell},
	{"stalepw", false, (*world).storyStalePassword},
	{"certutil", false, (*world).storyCertutil},
	{"newsvc", false, (*world).storyNewServiceAccount},
}

// buildSides picks and writes the lesser true positives and the decoys.
func (w *world) buildSides() {
	g := w.g
	nl, nd := g.between(1, 2), g.between(2, 3)
	chosen := append(shuffled(g, lesserTemplates)[:nl:nl], shuffled(g, decoyTemplates)[:nd]...)
	for _, tpl := range chosen {
		s := &sideStory{id: tpl.id, lesser: tpl.lesser}
		tpl.build(w, s)
		w.others = append(w.others, s)
	}
}

// side finds the scenario's story with an id, or nil.
func (w *world) side(id string) *sideStory {
	for _, s := range w.others {
		if s.id == id {
			return s
		}
	}
	return nil
}

var genericNames = []string{"root", "admin", "oracle", "ubuntu", "test", "deploy", "git", "postgres", "ftpuser",
	"backup", "support", "guest", "pi", "user", "jenkins", "minecraft", "www-data", "tomcat"}

// storySSHSpray: an outside address tries many names over SSH against
// an internet-facing Linux host, and never gets in.
func (w *world) storySSHSpray(s *sideStory) {
	g := w.g
	s.host = w.takeHost("jump", "sftp")
	s.ip = w.takeIP()
	names := append([]string(nil), shuffled(g, genericNames)[:g.between(5, 10)]...)
	for _, p := range shuffled(g, w.people)[:g.between(3, 8)] {
		names = append(names, p.Login)
	}
	names = shuffled(g, names)
	s.count = len(names)
	s.t = w.at(g.r.Float64() * 0.8)
	t := s.t
	for _, n := range names {
		for range g.between(1, 3) {
			who := n
			if w.byLogin[n] == nil {
				who = "invalid user " + n
			}
			port := 30000 + g.intn(30000)
			w.syslog(s.host, "sshd", t, fmt.Sprintf("Failed password for %s from %s port %d ssh2", who, s.ip, port))
			fl := w.newFlow(s.ip, s.host.IP, 22)
			w.conn(t.Add(-2*time.Second), fl, "tcp", "ssh", "SF", g.between(1500, 3000), g.between(1500, 3500), round3(2+float64(g.intn(3000))/1000))
			t = t.Add(g.dur(3*time.Second, 40*time.Second))
		}
	}
}

// storyMiner: a user runs a "free" tool that installs a miner.
func (w *world) storyMiner(s *sideStory) {
	g := w.g
	s.user = w.takeUser()
	s.host = s.user.WS
	s.domain = w.takeDomain()
	s.ip = w.takeIP()
	user := w.co.NetBIOS + `\` + s.user.Login
	s.t = w.at(g.r.Float64() * 0.6)
	tool := pick(g, []string{"PDFConverterFree", "VideoGrabberPro", "FastZipper", "DriverBooster2", "FreeFontPack"})
	setup := w.newProc(fmt.Sprintf(`C:\Users\%s\Downloads\%s_setup.exe`, s.user.Login, tool), fmt.Sprintf(`"C:\Users\%s\Downloads\%s_setup.exe"`, s.user.Login, tool), user)
	setup.hashes = "SHA256=" + strings.ToUpper(g.hex(64))
	w.procCreate(s.host, s.t, setup, w.explorer(s.user))
	path := fmt.Sprintf(`C:\Users\%s\AppData\Roaming\%s\%s.exe`, s.user.Login, tool, pick(g, []string{"svchelper", "runtimebroker", "audiodg64", "updater"}))
	w.fileCreate(s.host, s.t.Add(g.dur(5*time.Second, 20*time.Second)), setup, path)
	port := pick(g, []int{3333, 4444, 5555, 14444})
	miner := w.newProc(path, fmt.Sprintf(`"%s" -o stratum+tcp://%s:%d -u 4%s -p x --donate-level 1 --threads 4 --background`, path, s.domain, port, g.alnum(60)), user)
	miner.hashes = "SHA256=" + strings.ToUpper(g.hex(64))
	tm := s.t.Add(g.dur(30*time.Second, 90*time.Second))
	w.procCreate(s.host, tm, miner, setup)
	w.dns(tm.Add(time.Second), s.host.IP, s.domain, "A", s.ip)
	for t := tm.Add(2 * time.Second); t.Before(w.end.Add(-2 * time.Minute)); t = t.Add(g.dur(15*time.Minute, 35*time.Minute)) {
		fl := w.newFlow(s.host.IP, s.ip, port)
		w.conn(t, fl, "tcp", "", "SF", g.between(200000, 900000), g.between(100000, 600000), float64(g.between(600, 1800)))
	}
}

// storyPhish: a user opens a fake sign-in page for the company and posts
// their password to it.
func (w *world) storyPhish(s *sideStory) {
	g := w.g
	s.user = w.takeUser()
	s.host = s.user.WS
	word := strings.ToLower(strings.Fields(w.co.Name)[0])
	s.domain = pick(g, []string{word + "-sso", "login-" + word, word + "-mail", word + "-portal"}) + pick(g, domainTLDs)
	s.ip = w.takeIP()
	s.t = w.at(0.1 + g.r.Float64()*0.7)
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
	page := "/" + g.alnum(6) + "/"
	w.dns(s.t.Add(-40*time.Second), s.host.IP, s.domain, "A", s.ip)
	w.httpReq(s.t.Add(-39*time.Second), s.host.IP, s.ip, s.domain, "GET", page+"index.html", ua, 200, 0, g.between(8000, 40000))
	w.httpReq(s.t.Add(-38*time.Second), s.host.IP, s.ip, s.domain, "GET", page+"logo.png", ua, 200, 0, g.between(3000, 9000))
	w.httpReq(s.t, s.host.IP, s.ip, s.domain, "POST", page+"auth.php", ua, 302, g.between(60, 140), 0)
}

// storyInsider: an employee archives a department share on their own
// workstation and uploads it to a personal storage site.
func (w *world) storyInsider(s *sideStory) {
	g := w.g
	s.user = w.takeUser()
	s.host = s.user.WS
	s.domain = w.takeDomain()
	s.ip = w.takeIP()
	user := w.co.NetBIOS + `\` + s.user.Login
	s.t = w.at(g.r.Float64() * 0.8)
	fs := pick(g, w.byRole("fs"))
	dept := pick(g, shareDirs)
	archive := fmt.Sprintf(`C:\Users\%s\Documents\personal_%d.7z`, s.user.Login, g.between(1, 9))
	p := w.newProc(`C:\Program Files\7-Zip\7z.exe`, fmt.Sprintf(`"C:\Program Files\7-Zip\7z.exe" a %s \\%s\%s$\*`, archive, fs.Name, dept), user)
	w.procCreate(s.host, s.t, p, w.explorer(s.user))
	w.fileCreate(s.host, s.t.Add(g.dur(60*time.Second, 4*time.Minute)), p, archive)
	tu := s.t.Add(g.dur(6*time.Minute, 12*time.Minute))
	w.dns(tu, s.host.IP, s.domain, "A", s.ip)
	for i := range g.between(3, 6) {
		ti := tu.Add(time.Second).Add(time.Duration(i) * g.dur(30*time.Second, 2*time.Minute))
		fl := w.newFlow(s.host.IP, s.ip, 443)
		w.tls(ti.Add(100*time.Millisecond), fl, s.domain)
		w.conn(ti, fl, "tcp", "ssl", "SF", g.between(50, 250)*1000000+g.intn(999999), g.between(20000, 90000), float64(g.between(100, 700)))
	}
}

// storyLockout: an outside address guesses one person's password on an
// internet-facing Windows server until the account locks.
func (w *world) storyLockout(s *sideStory) {
	g := w.g
	s.host = w.takeHost("rds", "iis")
	var victims []*person
	for _, p := range w.people {
		if !w.usedPeople[p.Login] && p.AdminLogin == "" {
			victims = append(victims, p)
		}
	}
	s.user = pick(g, victims)
	w.usedPeople[s.user.Login] = true
	s.acct = s.user.Login
	s.ip = w.takeIP()
	s.t = w.at(g.r.Float64() * 0.8)
	n := g.between(14, 30)
	lockAt := g.between(5, 10)
	s.count = n
	src := "WIN-" + g.upper(11)
	t := s.t
	for i := range n {
		sub := "0xc000006a"
		if i >= lockAt {
			sub = "0xc0000234"
		}
		w.logonFail(s.host, t, s.acct, w.co.NetBIOS, 3, s.ip, src, sub)
		t = t.Add(g.dur(4*time.Second, 25*time.Second))
	}
}

// storyAdminPsExec: an admin pushes a patch to several servers with
// PsExec from their admin workstation.
func (w *world) storyAdminPsExec(s *sideStory) {
	g := w.g
	s.admin = w.takeAdmin()
	s.host = s.admin.WS
	s.acct = s.admin.AdminLogin
	user := w.co.NetBIOS + `\` + s.acct
	var srv []*host
	for _, h := range w.hosts {
		if h.server() && h.Windows && (w.in == nil || !containsHost(w.in.targets, h)) && h != w.in.p0 {
			srv = append(srv, h)
		}
	}
	s.hosts = shuffled(g, srv)[:g.between(4, 8)]
	s.t = w.at(g.r.Float64() * 0.85)
	mgmt := w.byRole("mgmt")[0]
	patch := fmt.Sprintf("KB50%05d-x64.msi", g.intn(100000))
	ps := w.newProc(`C:\Tools\PSTools\PsExec64.exe`, fmt.Sprintf(`C:\Tools\PSTools\PsExec64.exe @C:\Tools\servers.txt -s msiexec.exe /i \\%s\packages\%s /qn /norestart`, mgmt.Name, patch), user)
	w.procCreate(s.host, s.t, ps, w.newProc(pathPS, `"`+pathPS+`"`, user))
	t := s.t.Add(2 * time.Second)
	for _, h := range s.hosts {
		fl := w.newFlow(s.host.IP, h.IP, 445)
		w.conn(t.Add(-time.Second), fl, "tcp", "smb", "SF", g.between(400000, 900000), g.between(20000, 90000), float64(g.between(30, 200)))
		w.logon(h, t, s.acct, w.co.NetBIOS, 3, s.host.IP, s.host.Name, "Kerberos")
		w.serviceInstalled(h, t.Add(time.Second), s.acct, w.co.NetBIOS, "PSEXESVC", `%SystemRoot%\PSEXESVC.exe`, "LocalSystem")
		svc := w.newProc(`C:\Windows\PSEXESVC.exe`, `C:\Windows\PSEXESVC.exe`, `NT AUTHORITY\SYSTEM`)
		w.procCreate(h, t.Add(2*time.Second), svc, w.newProc(pathServices, `C:\Windows\system32\services.exe`, `NT AUTHORITY\SYSTEM`))
		msi := w.newProc(`C:\Windows\System32\msiexec.exe`, fmt.Sprintf(`msiexec.exe /i \\%s\packages\%s /qn /norestart`, mgmt.Name, patch), `NT AUTHORITY\SYSTEM`)
		w.procCreate(h, t.Add(3*time.Second), msi, svc)
		t = t.Add(g.dur(20*time.Second, 90*time.Second))
	}
}

func containsHost(hs []*host, h *host) bool {
	for _, x := range hs {
		if x == h {
			return true
		}
	}
	return false
}

// storyScanner: the authorised vulnerability scanner sweeps the network,
// with credentials on some hosts.
func (w *world) storyScanner(s *sideStory) {
	g := w.g
	s.host = w.byRole("scan")[0]
	w.usedHosts[s.host.Name] = true
	var pool []*host
	for _, h := range w.hosts {
		if h != s.host {
			pool = append(pool, h)
		}
	}
	s.hosts = shuffled(g, pool)[:g.between(20, 40)]
	s.count = len(s.hosts)
	s.t = w.at(g.r.Float64() * 0.7)
	ua := fmt.Sprintf("vscan-agent/%d.%d (authorised scan; %s)", g.between(7, 9), g.intn(10), w.co.DNS)
	t := s.t
	for _, h := range s.hosts {
		for _, port := range shuffled(g, []int{21, 22, 23, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5985, 8080, 8443})[:g.between(3, 7)] {
			fl := w.newFlow(s.host.IP, h.IP, port)
			state := pick(g, []string{"REJ", "S0", "REJ"})
			if (port == 445 || port == 135) && h.Windows || port == 22 && !h.Windows {
				state = "SF"
			}
			w.conn(t, fl, "tcp", "", state, 0, 0, 0.01)
			t = t.Add(g.dur(50*time.Millisecond, 900*time.Millisecond))
		}
		if h.server() && h.Windows {
			if g.chance(0.25) {
				w.logonFail(h, t, "svc-scan", w.co.NetBIOS, 3, s.host.IP, s.host.Name, "0xc000006a")
			} else {
				w.logon(h, t, "svc-scan", w.co.NetBIOS, 3, s.host.IP, s.host.Name, "NTLM")
			}
		}
		if h.Role == "iis" {
			for _, u := range []string{"/", "/admin/", "/.git/HEAD", "/server-status", "/web.config"} {
				w.httpReq(t, s.host.IP, h.IP, h.Name+"."+w.co.DNS, "GET", u, ua, pick(g, []int{404, 403, 200}), 0, g.between(200, 4000))
				t = t.Add(g.dur(50*time.Millisecond, 400*time.Millisecond))
			}
		}
		if !h.Windows && h.server() {
			w.syslog(h, "sshd", t, fmt.Sprintf("Accepted publickey for svc-scan from %s port %d ssh2: ED25519 SHA256:%s", s.host.IP, 30000+g.intn(30000), g.alnum(43)))
		}
		t = t.Add(g.dur(2*time.Second, 20*time.Second))
	}
}

// storyBackup: the backup server uploads the night's backup to the
// offsite backup service, a lot of data in a few connections.
func (w *world) storyBackup(s *sideStory) {
	g := w.g
	s.host = w.byRole("bkp")[0]
	w.usedHosts[s.host.Name] = true
	s.domain = w.backupDomain
	s.ip = w.takeIP()
	s.t = w.at(g.r.Float64() * 0.6)
	tool := pick(g, []string{"restic", "borg", "duplicity"})
	w.syslog(s.host, tool, s.t, fmt.Sprintf("backup started: repository s3:https://%s/%s-backup", s.domain, strings.ToLower(w.co.NetBIOS)))
	w.dns(s.t.Add(time.Second), s.host.IP, s.domain, "A", s.ip)
	t := s.t.Add(2 * time.Second)
	total := 0
	for range g.between(5, 10) {
		fl := w.newFlow(s.host.IP, s.ip, 443)
		b := g.between(400, 2000) * 1000000
		total += b
		d := g.between(180, 600)
		w.tls(t.Add(100*time.Millisecond), fl, s.domain)
		w.conn(t, fl, "tcp", "ssl", "SF", b, g.between(100000, 900000), float64(d))
		t = t.Add(time.Duration(d) * time.Second / 3)
	}
	w.syslog(s.host, tool, t.Add(time.Minute), fmt.Sprintf("backup finished: added %.1f GiB to repository, snapshot %s saved", float64(total)/(1<<30), g.hex(8)))
}

// storyMgmtPowerShell: the software management agent runs an encoded
// PowerShell inventory script on many workstations.
func (w *world) storyMgmtPowerShell(s *sideStory) {
	g := w.g
	var ws []*host
	for _, h := range w.hosts {
		if h.Role == "ws" && h != w.in.p0 {
			ws = append(ws, h)
		}
	}
	s.hosts = shuffled(g, ws)[:g.between(5, 12)]
	s.t = w.at(g.r.Float64() * 0.8)
	agent := w.mgmtAgent
	script := fmt.Sprintf(`Get-CimInstance Win32_Product | Select-Object Name,Version | ConvertTo-Json | Out-File C:\ProgramData\%s\inventory.json`, strings.Fields(agent)[0])
	t := s.t
	for _, h := range s.hosts {
		parent := w.newProc(`C:\Program Files\`+agent+`\agent.exe`, `"C:\Program Files\`+agent+`\agent.exe" -service`, `NT AUTHORITY\SYSTEM`)
		p := w.newProc(pathPS, "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "+utf16Base64(script), `NT AUTHORITY\SYSTEM`)
		p.integrity = "System"
		w.procCreate(h, t, p, parent)
		t = t.Add(g.dur(5*time.Second, 2*time.Minute))
	}
}

// storyStalePassword: a user changed their password, and a device of
// theirs keeps trying the old one against the file server.
func (w *world) storyStalePassword(s *sideStory) {
	g := w.g
	s.user = w.takeUser()
	s.host = s.user.WS
	s.acct = s.user.Login
	fs := pick(g, w.byRole("fs"))
	s.t = w.at(g.r.Float64() * 0.7)
	n := g.between(8, 18)
	s.count = n
	t := s.t
	for range n {
		w.logonFail(fs, t, s.acct, w.co.NetBIOS, 3, s.host.IP, s.host.Name, "0xc000006a")
		t = t.Add(g.dur(90*time.Second, 5*time.Minute))
	}
	w.logon(fs, t, s.acct, w.co.NetBIOS, 3, s.host.IP, s.host.Name, "Kerberos")
}

// storyCertutil: an admin downloads a vendor's tool with certutil.
func (w *world) storyCertutil(s *sideStory) {
	g := w.g
	s.admin = w.takeAdmin()
	s.host = s.admin.WS
	s.acct = s.admin.AdminLogin
	s.domain = w.vendorDomain
	s.ip = w.takeIP()
	user := w.co.NetBIOS + `\` + s.acct
	s.t = w.at(g.r.Float64() * 0.85)
	tool := pick(g, []string{"diagcollect", "netmon-lite", "drivertool", "sqlcli", "logviewer"})
	p := w.newProc(`C:\Windows\System32\certutil.exe`, fmt.Sprintf(`certutil.exe -urlcache -split -f https://%s/downloads/%s.zip C:\Temp\%s.zip`, s.domain, tool, tool), user)
	p.integrity = "High"
	w.procCreate(s.host, s.t, p, w.newProc(pathCmd, `"C:\Windows\system32\cmd.exe"`, user))
	w.https(s.t.Add(time.Second), s.host.IP, s.domain, s.ip, g.between(800, 2000), g.between(2, 30)*1000000, float64(g.between(3, 40)), true)
	w.fileCreate(s.host, s.t.Add(g.dur(5*time.Second, 40*time.Second)), p, `C:\Temp\`+tool+".zip")
}

// storyNewServiceAccount: IT creates a service account for a new
// application and puts it in the application's group.
func (w *world) storyNewServiceAccount(s *sideStory) {
	g := w.g
	s.admin = w.takeAdmin()
	s.host = s.admin.WS
	dc := w.byRole("dc")[0]
	app := pick(g, []string{"timesheets", "fleet", "lims", "dms", "payroll2", "kiosk"})
	s.acct = "svc-" + app
	s.t = w.at(0.05 + g.r.Float64()*0.8) // the sign-in before it stays in the window
	w.logon(dc, s.t.Add(-g.dur(20*time.Second, 2*time.Minute)), s.admin.AdminLogin, w.co.NetBIOS, 3, s.host.IP, s.host.Name, "Kerberos")
	w.accountCreated(dc, s.t, s.acct, w.co.NetBIOS, s.admin.AdminLogin, w.co.NetBIOS)
	w.groupAdded(dc, s.t.Add(g.dur(20*time.Second, 90*time.Second)), 4728, s.acct, strings.ToUpper(app[:1])+app[1:]+" Service Accounts", w.co.NetBIOS, s.admin.AdminLogin, w.co.NetBIOS)
}
