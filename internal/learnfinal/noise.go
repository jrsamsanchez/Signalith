// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"fmt"
	"strings"
	"time"
)

// Background: what a normal six hours at the company look like. People
// sign in and open documents and web sites, admins work on servers, the
// file servers serve shares, Linux hosts run cron and accept admins'
// keys, and the network sensor reports its health every ten minutes.
// The stories are hidden in this, and some of it is built to look like
// them: logon scripts in PowerShell, a rundll32 control panel, admins
// using RDP and remote PowerShell.

// Programs on every workstation.
const (
	pathExplorer = `C:\Windows\explorer.exe`
	pathEdge     = `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
	pathOutlook  = `C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE`
	pathWord     = `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`
	pathExcel    = `C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE`
	pathNotepad  = `C:\Windows\System32\notepad.exe`
	pathCmd      = `C:\Windows\System32\cmd.exe`
	pathPS       = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	pathRundll   = `C:\Windows\System32\rundll32.exe`
	pathServices = `C:\Windows\System32\services.exe`
	pathSvchost  = `C:\Windows\System32\svchost.exe`
	pathMstsc    = `C:\Windows\System32\mstsc.exe`
	pathMMC      = `C:\Windows\System32\mmc.exe`
	pathW3wp     = `C:\Windows\System32\inetsrv\w3wp.exe`
	pathLsass    = `C:\Windows\System32\lsass.exe`
	pathSchtasks = `C:\Windows\System32\schtasks.exe`
	pathSc       = `C:\Windows\System32\sc.exe`
	pathReg      = `C:\Windows\System32\reg.exe`
	pathNet      = `C:\Windows\System32\net.exe`
)

var docWords = []string{"budget", "minutes", "forecast", "roster", "contract", "proposal", "inventory", "timesheet",
	"report", "schedule", "pricing", "notes", "plan", "review", "summary", "handover"}

// noise writes the background. It runs after the stories, so it knows
// their hosts but never changes what a question asks about.
func (w *world) noise() {
	w.sensorHealth()
	w.makeBenign()
	var active []*person
	for _, p := range w.people {
		if p.WS != nil && p.WS.Role == "ws" {
			active = append(active, p)
		}
	}
	for _, p := range active {
		if w.g.chance(0.8) {
			w.workday(p)
		}
	}
	for _, a := range w.admins {
		w.adminDay(a)
	}
	w.serverChatter()
	w.linuxChatter()
}

// sensorHealth is the uniform grid: one capture_loss line every ten
// minutes across the whole window, the same in every scenario.
func (w *world) sensorHealth() {
	for t := w.start.Add(10 * time.Minute); !t.After(w.end); t = t.Add(10 * time.Minute) {
		w.zeek("capture_loss", t, flow{}, map[string]any{
			"ts_delta": 600.0, "peer": "worker-1", "gaps": 0, "acks": 20000 + w.g.intn(40000), "percent_lost": 0.0,
		})
	}
}

// makeBenign picks the outside sites people visit, each with an address.
func (w *world) makeBenign() {
	for range 60 {
		d := w.takeDomain()
		w.benignDomains = append(w.benignDomains, d)
		w.benignIPs[d] = w.takeIP()
	}
}

func (w *world) benign() (string, string) {
	d := pick(w.g, w.benignDomains)
	return d, w.benignIPs[d]
}

// explorer is a person's shell on their workstation.
func (w *world) explorer(p *person) proc {
	pr := w.newProc(pathExplorer, pathExplorer, w.co.NetBIOS+`\`+p.Login)
	return pr
}

// workday is one person's ordinary activity.
func (w *world) workday(p *person) {
	g := w.g
	h := p.WS
	user := w.co.NetBIOS + `\` + p.Login
	ex := w.explorer(p)
	fs := w.byRole("fs")
	dc := w.byRole("dc")
	t0 := w.at(g.r.Float64() * 0.3)
	w.logon(h, t0, p.Login, w.co.NetBIOS, pick(g, []int{2, 7, 11}), "127.0.0.1", h.Name, "Negotiate")
	// Logon script.
	if g.chance(0.5) {
		ps := w.newProc(pathPS, fmt.Sprintf(`powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\%s\NETLOGON\map-drives.ps1`, w.co.DNS), user)
		w.procCreate(h, t0.Add(g.dur(5*time.Second, 40*time.Second)), ps, ex)
	}
	for range g.between(1, 3) {
		t := w.at(g.r.Float64() * 0.98)
		f := pick(g, fs)
		w.serviceTicket(pick(g, dc), t.Add(-300*time.Millisecond), p.Login, "cifs/"+f.Name+"."+w.co.DNS, "0x12", h.IP)
		w.logon(f, t, p.Login, w.co.NetBIOS, 3, h.IP, h.Name, "Kerberos")
		fl := w.newFlow(h.IP, f.IP, 445)
		w.conn(t, fl, "tcp", "smb,gssapi", "SF", g.between(2000, 90000), g.between(5000, 4000000), float64(g.between(1, 900)))
	}
	for range g.between(4, 11) {
		t := w.at(g.r.Float64() * 0.98)
		var pr proc
		switch g.intn(7) {
		case 0:
			d, _ := w.benign()
			pr = w.newProc(pathEdge, fmt.Sprintf(`"%s" --single-argument https://%s/`, pathEdge, d), user)
		case 1:
			pr = w.newProc(pathOutlook, `"`+pathOutlook+`"`, user)
		case 2:
			pr = w.newProc(pathWord, fmt.Sprintf(`"%s" /n "C:\Users\%s\Documents\%s-%s.docx"`, pathWord, p.Login, pick(g, docWords), pick(g, docWords)), user)
		case 3:
			pr = w.newProc(pathExcel, fmt.Sprintf(`"%s" "C:\Users\%s\Documents\%s-%d.xlsx"`, pathExcel, p.Login, pick(g, docWords), 2020+g.intn(7)), user)
		case 4:
			pr = w.newProc(pathNotepad, fmt.Sprintf(`"%s" C:\Users\%s\Desktop\%s.txt`, pathNotepad, p.Login, pick(g, docWords)), user)
		case 5:
			pr = w.newProc(pathRundll, `"C:\Windows\System32\rundll32.exe" shell32.dll,Control_RunDLL C:\Windows\System32\desk.cpl`, user)
		default:
			pr = w.newProc(pathCmd, `"C:\Windows\System32\cmd.exe"`, user)
		}
		pr.cwd = `C:\Users\` + p.Login + `\`
		w.procCreate(h, t, pr, ex)
	}
	for range g.between(4, 12) {
		t := w.at(g.r.Float64() * 0.98)
		d, ip := w.benign()
		w.https(t, h.IP, d, ip, g.between(800, 40000), g.between(3000, 3000000), float64(g.between(1, 120)), g.chance(0.6))
	}
	if g.chance(0.15) {
		// A mistyped name.
		w.dns(w.at(g.r.Float64()*0.98), h.IP, pick(g, domainWordsA)+pick(g, domainWordsB)+".invalid", "A", "")
	}
}

// adminDay is an IT admin at work: RDP and remote PowerShell to servers,
// SSH with a key to Linux hosts, sudo there.
func (w *world) adminDay(a *person) {
	g := w.g
	aw := a.WS
	user := w.co.NetBIOS + `\` + a.AdminLogin
	ex := w.newProc(pathExplorer, pathExplorer, w.co.NetBIOS+`\`+a.Login)
	w.logon(aw, w.at(g.r.Float64()*0.1), a.Login, w.co.NetBIOS, 2, "127.0.0.1", aw.Name, "Negotiate")
	var winSrv, lxSrv []*host
	for _, h := range w.hosts {
		if h.server() && h.Windows {
			winSrv = append(winSrv, h)
		} else if h.server() {
			lxSrv = append(lxSrv, h)
		}
	}
	for range g.between(1, 3) {
		t := w.at(g.r.Float64() * 0.95)
		s := pick(g, winSrv)
		m := w.newProc(pathMstsc, fmt.Sprintf(`"%s" /v:%s`, pathMstsc, s.Name), user)
		w.procCreate(aw, t, m, ex)
		w.logon(s, t.Add(g.dur(2*time.Second, 6*time.Second)), a.AdminLogin, w.co.NetBIOS, 10, aw.IP, aw.Name, "Negotiate")
		fl := w.newFlow(aw.IP, s.IP, 3389)
		w.conn(t.Add(time.Second), fl, "tcp", "ssl,rdp", "SF", g.between(200000, 4000000), g.between(1000000, 40000000), float64(g.between(300, 2400)))
	}
	for range g.between(0, 2) {
		t := w.at(g.r.Float64() * 0.95)
		s := pick(g, winSrv)
		ps := w.newProc(pathPS, `"`+pathPS+`"`, user)
		w.procCreate(aw, t, ps, ex)
		w.logon(s, t.Add(g.dur(10*time.Second, 90*time.Second)), a.AdminLogin, w.co.NetBIOS, 3, aw.IP, aw.Name, "Kerberos")
		host := w.newProc(`C:\Windows\System32\wsmprovhost.exe`, `C:\Windows\system32\wsmprovhost.exe -Embedding`, user)
		svc := w.newProc(pathSvchost, `C:\Windows\system32\svchost.exe -k DcomLaunch -p`, "NT AUTHORITY\\SYSTEM")
		w.procCreate(s, t.Add(g.dur(11*time.Second, 91*time.Second)), host, svc)
		fl := w.newFlow(aw.IP, s.IP, 5985)
		w.conn(t.Add(10*time.Second), fl, "tcp", "http", "SF", g.between(5000, 90000), g.between(5000, 200000), float64(g.between(20, 600)))
	}
	for range g.between(1, 3) {
		t := w.at(g.r.Float64() * 0.95)
		s := pick(g, lxSrv)
		w.syslog(s, "sshd", t, fmt.Sprintf("Accepted publickey for %s from %s port %d ssh2: ED25519 SHA256:%s", a.AdminLogin, aw.IP, 49152+g.intn(16000), g.alnum(43)))
		fl := w.newFlow(aw.IP, s.IP, 22)
		w.conn(t, fl, "tcp", "ssh", "SF", g.between(3000, 80000), g.between(3000, 200000), float64(g.between(30, 1800)))
		for range g.between(0, 2) {
			cmd := pick(g, []string{"/usr/bin/systemctl restart nginx", "/usr/bin/apt-get upgrade -y", "/usr/bin/journalctl -u ssh --since today",
				"/usr/bin/df -h", "/usr/bin/systemctl status chronyd", "/usr/sbin/ss -tlnp"})
			w.syslog(s, "sudo", t.Add(g.dur(20*time.Second, 5*time.Minute)), fmt.Sprintf("%s : TTY=pts/0 ; PWD=/home/%s ; USER=root ; COMMAND=%s", a.AdminLogin, a.AdminLogin, cmd))
		}
	}
	// Helping a user: RDP to their workstation.
	if g.chance(0.6) {
		t := w.at(g.r.Float64() * 0.95)
		u := pick(g, w.people[numITStaff:])
		if u.WS != nil {
			w.logon(u.WS, t, a.AdminLogin, w.co.NetBIOS, 10, aw.IP, aw.Name, "Negotiate")
		}
	}
}

// serverChatter is what servers do on their own: service accounts, the
// software management server's legitimate scheduled tasks.
func (w *world) serverChatter() {
	g := w.g
	for _, s := range w.byRole("sql") {
		for range g.between(2, 5) {
			app := pick(g, w.byRole("app"))
			w.logon(s, w.at(g.r.Float64()*0.98), "svc-erp", w.co.NetBIOS, 3, app.IP, app.Name, "Kerberos")
		}
	}
	w.legitTasks = []string{`\Microsoft\Windows\UpdateOrchestrator\Schedule Scan`, `\Microsoft\Office\OfficeTelemetryAgentLogOn`,
		`\SoftwareInventory\CollectDaily`, `\Backup\NightlyCatalog`, `\Microsoft\Windows\Defrag\ScheduledDefrag`}
	for range g.between(2, 4) {
		h := pick(g, w.hosts)
		if !h.Windows {
			continue
		}
		name := pick(g, w.legitTasks)
		w.taskCreated(h, w.at(g.r.Float64()*0.98), "SYSTEM", "NT AUTHORITY", name, `C:\Windows\System32\taskhostw.exe`, "", "S-1-5-18")
	}
}

// linuxChatter is cron and the monitoring server's checks.
func (w *world) linuxChatter() {
	g := w.g
	mon := w.byRole("mon")[0]
	for _, h := range w.hosts {
		if h.Windows {
			continue
		}
		for t := w.start.Add(g.dur(time.Minute, 29*time.Minute)); t.Before(w.end); t = t.Add(30 * time.Minute) {
			w.syslog(h, "CRON", t, "(root) CMD (/usr/lib/sysstat/debian-sa1 1 1)")
		}
		for range g.between(1, 3) {
			t := w.at(g.r.Float64() * 0.98)
			w.syslog(h, "sshd", t, fmt.Sprintf("Accepted publickey for nagios from %s port %d ssh2: ED25519 SHA256:%s", mon.IP, 49152+g.intn(16000), strings.Repeat("Q", 3)+g.alnum(40)))
		}
	}
}
