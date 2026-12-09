// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The exam file is JSON lines, one record per line, in the shapes real
// senders give Signalith's /api/ingest, so the learner's own Signalith
// parses every one into fields with no parser to write, whatever tag
// they send with (anything not starting with win, linux., syslog, zeek
// or another sender's tag):
//
//   - Windows events as the Windows agent sends them (Channel, EventID,
//     Computer, TimeCreated, Message, StringInserts): the Security log and
//     Sysmon, whose rendered "Key: Value" message the parser reads;
//   - Linux syslog lines as {"log": "<RFC 3339 time> host prog[pid]: msg"}
//     (sshd, sudo, cron and a backup tool);
//   - Zeek logs as the sensor writes them in JSON with ISO 8601 times
//     (conn, dns, ssl, http, capture_loss), each with its _path.
//
// Every time is RFC 3339 in UTC. json.Marshal sorts map keys, so each line
// is the same bytes for the same scenario.

// record is one event line and its time. seq keeps events with the same
// time in the order they were made.
type record struct {
	t    time.Time
	seq  int
	line []byte
	// rid, when set, names the Windows event log (host and channel) whose
	// next record number the line's EventRecordID takes, in time order.
	rid string
}

// ridPlaceholder stands for a Windows event's record number until render
// numbers each log's events in time order. Numbering as the stories are
// written would give the stories, written first, the lowest numbers.
const ridPlaceholder = `"EventRecordID":-1`

// maxLine is the longest line the package writes; tests hold it to this.
const maxLine = 8 << 10

func (w *world) emit(t time.Time, m map[string]any) { w.emitLog(t, m, "") }

func (w *world) emitLog(t time.Time, m map[string]any, rid string) {
	if t.Before(w.start) || t.After(w.end) {
		w.fail("event at %s is outside the window %s to %s", t.Format(time.RFC3339), w.start.Format(time.RFC3339), w.end.Format(time.RFC3339))
		return
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		w.fail("encoding an event: %v", err)
		return
	}
	line := bytes.TrimRight(b.Bytes(), "\n")
	if len(line) > maxLine {
		w.fail("an event line is %d bytes", len(line))
	}
	w.recs = append(w.recs, record{t: t, seq: len(w.recs), line: line, rid: rid})
}

// render sorts the records by time and writes them as JSON lines.
func (w *world) render() []byte {
	recs := append([]record(nil), w.recs...)
	sort.SliceStable(recs, func(i, j int) bool {
		if !recs[i].t.Equal(recs[j].t) {
			return recs[i].t.Before(recs[j].t)
		}
		return recs[i].seq < recs[j].seq
	})
	var b bytes.Buffer
	next := map[string]int{}
	for _, r := range recs {
		line := r.line
		if r.rid != "" {
			next[r.rid] += 1 + w.g.intn(4) // other events in the log go between
			n := fmt.Sprintf(`"EventRecordID":%d`, next[r.rid])
			line = bytes.Replace(line, []byte(ridPlaceholder), []byte(n), 1)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// Time formats.
const (
	winTime    = "2006-01-02T15:04:05.000Z"
	sysmonUTC  = "2006-01-02 15:04:05.000"
	zeekTime   = "2006-01-02T15:04:05.000000Z"
	syslogTime = "2006-01-02T15:04:05.000000Z"
)

const (
	securityChannel = "Security"
	sysmonChannel   = "Microsoft-Windows-Sysmon/Operational"
	securityAudit   = "Microsoft-Windows-Security-Auditing"
)

// win writes a Windows Security event with its insertion strings (the
// event data in schema order). Positions not given are "-", as Windows
// writes an empty value.
func (w *world) win(h *host, id int, t time.Time, msg string, n int, ins map[int]string) {
	in := make([]any, n)
	for i := range in {
		in[i] = "-"
		if v, ok := ins[i]; ok {
			in[i] = v
		}
	}
	w.emitLog(t, map[string]any{
		"Channel":       securityChannel,
		"ProviderName":  securityAudit,
		"Computer":      h.Name,
		"EventID":       id,
		"EventRecordID": -1,
		"TimeCreated":   t.UTC().Format(winTime),
		"Message":       msg,
		"StringInserts": in,
	}, h.Name+"/"+securityChannel)
}

// sysmon writes a Sysmon event; kv are its "Key: Value" lines in order.
func (w *world) sysmon(h *host, id int, t time.Time, kv [][2]string) {
	var sb strings.Builder
	sb.WriteString(sysmonTitles[id])
	sb.WriteString(":\n")
	fmt.Fprintf(&sb, "RuleName: -\nUtcTime: %s\n", t.UTC().Format(sysmonUTC))
	for _, p := range kv {
		fmt.Fprintf(&sb, "%s: %s\n", p[0], p[1])
	}
	w.emitLog(t, map[string]any{
		"Channel":       sysmonChannel,
		"ProviderName":  "Microsoft-Windows-Sysmon",
		"Computer":      h.Name,
		"EventID":       id,
		"EventRecordID": -1,
		"TimeCreated":   t.UTC().Format(winTime),
		"Message":       strings.TrimRight(sb.String(), "\n"),
	}, h.Name+"/"+sysmonChannel)
}

var sysmonTitles = map[int]string{
	1:  "Process Create",
	3:  "Network connection detected",
	10: "Process accessed",
	11: "File created",
	13: "Registry value set",
}

// syslog writes a Linux syslog line, as the agent forwards it.
func (w *world) syslog(h *host, prog string, t time.Time, msg string) {
	pid := 1000 + w.g.intn(60000)
	w.emit(t, map[string]any{
		"log": fmt.Sprintf("%s %s %s[%d]: %s", t.UTC().Format(syslogTime), h.Name, prog, pid, msg),
	})
}

// flow is one network connection the sensor saw.
type flow struct {
	src, dest         string
	srcPort, destPort int
	uid               string
}

func (w *world) newFlow(src, dest string, destPort int) flow {
	return flow{src: src, dest: dest, srcPort: 49152 + w.g.intn(16000), destPort: destPort, uid: "C" + w.g.alnum(17)}
}

func (w *world) zeek(path string, t time.Time, fl flow, m map[string]any) {
	m["_path"] = path
	m["_node_name"] = w.co.Sensor
	m["ts"] = t.UTC().Format(zeekTime)
	if fl.uid != "" {
		m["uid"] = fl.uid
		m["id.orig_h"] = fl.src
		m["id.orig_p"] = fl.srcPort
		m["id.resp_h"] = fl.dest
		m["id.resp_p"] = fl.destPort
	}
	w.emit(t, m)
}

// local reports whether an address is the company's.
func (w *world) local(ip string) bool {
	return strings.HasPrefix(ip, "10."+strconv.Itoa(w.co.Net)+".")
}

// conn writes the conn.log line of a finished TCP or UDP flow.
func (w *world) conn(t time.Time, fl flow, proto, service, state string, out, in int, dur float64) {
	m := map[string]any{
		"proto": proto, "duration": round3(dur), "orig_bytes": out, "resp_bytes": in, "conn_state": state,
		"local_orig": w.local(fl.src), "local_resp": w.local(fl.dest), "missed_bytes": 0,
		"orig_pkts": 3 + out/1200, "resp_pkts": 2 + in/1400, "orig_ip_bytes": out + 180, "resp_ip_bytes": in + 140,
	}
	if service != "" {
		m["service"] = service
	}
	switch state {
	case "SF":
		m["history"] = "ShADadFf"
	case "S0":
		m["history"] = "S"
		delete(m, "duration")
	case "REJ":
		m["history"] = "Sr"
	case "RSTO":
		m["history"] = "ShADadR"
	}
	w.zeek("conn", t, fl, m)
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }

// dns writes a dns.log line: src asked the domain controller for query,
// which answered with answer (NXDOMAIN when empty).
func (w *world) dns(t time.Time, src string, query, qtype, answer string) {
	dc := w.byRole("dc")[0]
	fl := w.newFlow(src, dc.IP, 53)
	m := map[string]any{
		"proto": "udp", "trans_id": w.g.intn(65536), "rtt": round3(0.001 + float64(w.g.intn(40))/1000),
		"query": query, "qclass": 1, "qclass_name": "C_INTERNET", "qtype": qtypes[qtype], "qtype_name": qtype,
		"AA": false, "TC": false, "RD": true, "RA": true, "Z": 0, "rejected": false,
	}
	if answer == "" {
		m["rcode"], m["rcode_name"] = 3, "NXDOMAIN"
	} else {
		m["rcode"], m["rcode_name"] = 0, "NOERROR"
		m["answers"] = []any{answer}
		m["TTLs"] = []any{float64(60 * (1 + w.g.intn(10)))}
	}
	w.zeek("dns", t, fl, m)
}

var qtypes = map[string]int{"A": 1, "TXT": 16, "AAAA": 28}

// tls writes the ssl.log line of a TLS session to sni.
func (w *world) tls(t time.Time, fl flow, sni string) {
	w.zeek("ssl", t, fl, map[string]any{
		"version": "TLSv13", "cipher": "TLS_AES_128_GCM_SHA256", "curve": "x25519", "server_name": sni,
		"resumed": false, "established": true, "next_protocol": "h2",
	})
}

// https writes a whole HTTPS visit: the lookup (when lookup), the TLS
// session and the connection, with the bytes each way.
func (w *world) https(t time.Time, src, domain, ip string, out, in int, dur float64, lookup bool) {
	if lookup {
		w.dns(t, src, domain, "A", ip)
		t = t.Add(w.g.dur(20*time.Millisecond, 400*time.Millisecond))
	}
	fl := w.newFlow(src, ip, 443)
	w.tls(t.Add(80*time.Millisecond), fl, domain)
	w.conn(t, fl, "tcp", "ssl", "SF", out, in, dur)
}

// httpReq writes an http.log line and its connection.
func (w *world) httpReq(t time.Time, src, dest, host, method, uri, ua string, status, reqLen, respLen int) {
	fl := w.newFlow(src, dest, 80)
	w.zeek("http", t, fl, map[string]any{
		"trans_depth": 1, "method": method, "host": host, "uri": uri, "version": "1.1", "user_agent": ua,
		"request_body_len": reqLen, "response_body_len": respLen, "status_code": status,
		"status_msg": statusText[status], "tags": []any{},
	})
	w.conn(t, fl, "tcp", "http", "SF", reqLen+300, respLen+400, round3(0.05+float64(w.g.intn(900))/1000))
}

var statusText = map[int]string{200: "OK", 302: "Found", 403: "Forbidden", 404: "Not Found", 500: "Internal Server Error"}

// Windows event builders. Each fills the insertion strings the parser
// reads, at the positions Windows writes them.

// logon writes a 4624 successful logon of account (in domain) on h from
// the address src (and workstation srcHost).
func (w *world) logon(h *host, t time.Time, account, domain string, logonType int, src, srcHost, auth string) {
	sid := w.sidOf(account)
	ins := map[int]string{
		0: "S-1-5-18", 1: strings.ToUpper(h.Name) + "$", 2: w.co.NetBIOS, 3: "0x3e7",
		4: sid, 5: account, 6: domain, 7: fmt.Sprintf("0x%x", 0x100000+w.g.intn(0xeffffff)),
		8: strconv.Itoa(logonType), 9: map[bool]string{true: "User32 ", false: "NtLmSsp "}[logonType == 2 || logonType == 10 || logonType == 11],
		10: auth, 11: srcHost, 12: "{00000000-0000-0000-0000-000000000000}", 15: "0",
		16: "0x0", 17: "-", 18: src, 19: "0",
	}
	if logonType == 2 || logonType == 10 || logonType == 11 || logonType == 7 {
		ins[16] = fmt.Sprintf("0x%x", 0x200+w.g.intn(0x2000))
		ins[17] = `C:\Windows\System32\svchost.exe`
		if logonType == 2 || logonType == 11 {
			ins[17] = `C:\Windows\System32\winlogon.exe`
		}
	}
	if src != "-" && src != "127.0.0.1" {
		ins[19] = strconv.Itoa(49152 + w.g.intn(16000))
	}
	if auth == "Kerberos" {
		ins[9] = "Kerberos"
		ins[15] = "0"
	} else if auth == "NTLM" {
		ins[14] = "NTLM V2"
		ins[15] = "128"
	}
	ins[20], ins[21], ins[26] = "%%1833", "-", "%%1843"
	w.win(h, 4624, t, "An account was successfully logged on.", 27, ins)
}

// logonFail writes a 4625 failed logon; sub is the status that says why
// (0xc000006a bad password, 0xc0000064 no such user, 0xc0000234 locked).
func (w *world) logonFail(h *host, t time.Time, account, domain string, logonType int, src, srcHost, sub string) {
	w.win(h, 4625, t, "An account failed to log on.", 21, map[int]string{
		0: "S-1-0-0", 4: "S-1-0-0", 5: account, 6: domain, 7: "0xc000006d", 8: "%%2313", 9: sub,
		10: strconv.Itoa(logonType), 11: "NtLmSsp ", 12: "NTLM", 13: srcHost, 14: "-", 15: "-", 16: "0",
		17: "0x0", 18: "-", 19: src, 20: strconv.Itoa(49152 + w.g.intn(16000)),
	})
}

// serviceInstalled writes a 4697 (a service installed).
func (w *world) serviceInstalled(h *host, t time.Time, by, domain, name, path, account string) {
	w.win(h, 4697, t, "A service was installed in the system.", 9, map[int]string{
		0: w.sidOf(by), 1: by, 2: domain, 3: fmt.Sprintf("0x%x", 0x100000+w.g.intn(0xeffffff)),
		4: name, 5: path, 6: "0x10", 7: "3", 8: account,
	})
}

// taskCreated writes a 4698 (a scheduled task created) whose action runs
// command with args.
func (w *world) taskCreated(h *host, t time.Time, by, domain, name, command, args, runAs string) {
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><Date>%s</Date><Author>%s\%s</Author><URI>%s</URI></RegistrationInfo><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Principals><Principal id="Author"><UserId>%s</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><Hidden>false</Hidden></Settings><Actions Context="Author"><Exec><Command>%s</Command><Arguments>%s</Arguments></Exec></Actions></Task>`,
		t.UTC().Format("2006-01-02T15:04:05"), domain, by, name, runAs, command, args)
	w.win(h, 4698, t, "A scheduled task was created.", 6, map[int]string{
		0: w.sidOf(by), 1: by, 2: domain, 3: fmt.Sprintf("0x%x", 0x100000+w.g.intn(0xeffffff)), 4: name, 5: xml,
	})
}

// accountCreated writes a 4720 (account created on h by by).
func (w *world) accountCreated(h *host, t time.Time, account, accDomain, by, byDomain string) {
	sid := fmt.Sprintf("S-1-5-21-%d-%d-%d-%d", 1e9+w.g.intn(1e9), 1e9+w.g.intn(1e9), 1e9+w.g.intn(1e9), 1000+w.g.intn(500))
	w.win(h, 4720, t, "A user account was created.", 25, map[int]string{
		0: account, 1: accDomain, 2: sid, 3: w.sidOf(by), 4: by, 5: byDomain,
		6: fmt.Sprintf("0x%x", 0x100000+w.g.intn(0xeffffff)), 8: account, 9: "%%1793", 10: "-",
		18: "513", 20: "0x0", 21: "0x15", 22: "%%2080 %%2082 %%2084",
	})
}

// groupAdded writes a 4732 (local group) or 4728 (domain global group).
func (w *world) groupAdded(h *host, t time.Time, id int, member, group, groupDomain, by, byDomain string) {
	w.win(h, id, t, "A member was added to a security-enabled group.", 9, map[int]string{
		0: "-", 1: w.sidOf(member), 2: group, 3: groupDomain, 4: "S-1-5-32-544",
		5: w.sidOf(by), 6: by, 7: byDomain, 8: fmt.Sprintf("0x%x", 0x100000+w.g.intn(0xeffffff)),
	})
}

// serviceTicket writes a 4769 (a Kerberos service ticket asked of a
// domain controller); enc is the ticket's encryption type.
func (w *world) serviceTicket(dc *host, t time.Time, account, service, enc, src string) {
	w.win(dc, 4769, t, "A Kerberos service ticket was requested.", 11, map[int]string{
		0: account + "@" + strings.ToUpper(w.co.DNS), 1: strings.ToUpper(w.co.DNS), 2: service,
		3: w.sidOf(service), 4: "0x40810000", 5: enc, 6: "::ffff:" + src, 7: strconv.Itoa(49152 + w.g.intn(16000)),
		8: "0x0", 9: "-", 10: "",
	})
}

// sidOf is a stable SID for an account name.
func (w *world) sidOf(account string) string {
	if p := w.byLogin[account]; p != nil {
		if account == p.AdminLogin {
			return p.SID + "1"
		}
		return p.SID
	}
	if account == "SYSTEM" || strings.HasSuffix(account, "$") {
		return "S-1-5-18"
	}
	// Service and local accounts: a SID from the name, so it is the same
	// in every event.
	h := 0
	for _, c := range account {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	return fmt.Sprintf("S-1-5-21-%d-%d", 3000000000+h%999999, 1100+h%800)
}

// Sysmon builders.

// proc is one process: what Sysmon event 1 says about it.
type proc struct {
	image, cmd, user, cwd, hashes, guid string
	pid                                 int
	integrity                           string
}

// newProc makes a process; hashes come from the image's name, so the same
// program has the same hash everywhere.
func (w *world) newProc(image, cmd, user string) proc {
	return proc{image: image, cmd: cmd, user: user, guid: w.g.guid(), pid: 1000 + w.g.intn(30000),
		cwd: `C:\Windows\system32\`, hashes: fileHashes(image), integrity: "Medium"}
}

// fileHashes is the SHA256 Sysmon logs for a program, derived from its
// file name so it is stable (it is not any real file's hash).
func fileHashes(image string) string {
	return "SHA256=" + strings.ToUpper(nameHash(strings.ToLower(baseName(image))))
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// procCreate writes Sysmon event 1 for p, started by parent.
func (w *world) procCreate(h *host, t time.Time, p, parent proc) {
	integrity := p.integrity
	if integrity == "" {
		integrity = "Medium"
	}
	w.sysmon(h, 1, t, [][2]string{
		{"ProcessGuid", p.guid}, {"ProcessId", strconv.Itoa(p.pid)}, {"Image", p.image},
		{"FileVersion", "-"}, {"Description", "-"}, {"Product", "-"}, {"Company", "-"},
		{"OriginalFileName", baseName(p.image)},
		{"CommandLine", p.cmd}, {"CurrentDirectory", p.cwd}, {"User", p.user},
		{"LogonGuid", w.g.guid()}, {"LogonId", fmt.Sprintf("0x%x", 0x10000+w.g.intn(0xfffff))},
		{"TerminalSessionId", "1"}, {"IntegrityLevel", integrity}, {"Hashes", p.hashes},
		{"ParentProcessGuid", parent.guid}, {"ParentProcessId", strconv.Itoa(parent.pid)},
		{"ParentImage", parent.image}, {"ParentCommandLine", parent.cmd}, {"ParentUser", parent.user},
	})
}

// netConnect writes Sysmon event 3 for a connection p made.
func (w *world) netConnect(h *host, t time.Time, p proc, fl flow, destHost string) {
	w.sysmon(h, 3, t, [][2]string{
		{"ProcessGuid", p.guid}, {"ProcessId", strconv.Itoa(p.pid)}, {"Image", p.image}, {"User", p.user},
		{"Protocol", "tcp"}, {"Initiated", "true"}, {"SourceIsIpv6", "false"}, {"SourceIp", fl.src},
		{"SourceHostname", h.Name + "." + w.co.DNS}, {"SourcePort", strconv.Itoa(fl.srcPort)},
		{"DestinationIsIpv6", "false"}, {"DestinationIp", fl.dest}, {"DestinationHostname", destHost},
		{"DestinationPort", strconv.Itoa(fl.destPort)},
	})
}

// fileCreate writes Sysmon event 11: p created path.
func (w *world) fileCreate(h *host, t time.Time, p proc, path string) {
	w.sysmon(h, 11, t, [][2]string{
		{"ProcessGuid", p.guid}, {"ProcessId", strconv.Itoa(p.pid)}, {"Image", p.image},
		{"TargetFilename", path}, {"CreationUtcTime", t.UTC().Format(sysmonUTC)}, {"User", p.user},
	})
}

// regSet writes Sysmon event 13: p set a registry value.
func (w *world) regSet(h *host, t time.Time, p proc, key, details string) {
	w.sysmon(h, 13, t, [][2]string{
		{"EventType", "SetValue"}, {"ProcessGuid", p.guid}, {"ProcessId", strconv.Itoa(p.pid)},
		{"Image", p.image}, {"TargetObject", key}, {"Details", details}, {"User", p.user},
	})
}

// procAccess writes Sysmon event 10: p opened target with access.
func (w *world) procAccess(h *host, t time.Time, p, target proc, access string) {
	w.sysmon(h, 10, t, [][2]string{
		{"SourceProcessGUID", p.guid}, {"SourceProcessId", strconv.Itoa(p.pid)}, {"SourceThreadId", strconv.Itoa(1000 + w.g.intn(9000))},
		{"SourceImage", p.image}, {"TargetProcessGUID", target.guid}, {"TargetProcessId", strconv.Itoa(target.pid)},
		{"TargetImage", target.image}, {"GrantedAccess", access},
		{"CallTrace", `C:\Windows\SYSTEM32\ntdll.dll+9d204|C:\Windows\System32\KERNELBASE.dll+2c13e|UNKNOWN(00007ff8a1b2c3d4)`},
		{"SourceUser", p.user}, {"TargetUser", target.user},
	})
}
