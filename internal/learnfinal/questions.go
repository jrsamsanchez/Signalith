// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// The question bank. Each template looks at what the scenario's stories
// did and, when it applies, writes a question with its accepted answers.
// Questions name no entity the learner must find elsewhere, so most can
// be asked together; when one would give away another's answer (its text
// names a host another asks for), the two are never drawn together.
//
// A "decision" question is one where the scenario holds a plausible wrong
// answer from another story: the admin's PsExec when the attacker used
// PsExec too, the backup's upload when the attacker uploaded, an intel
// domain that is only harmless traffic. Every plan has at least
// minDecisions of them.

const minDecisions = 3

// draft is a question being written, with what grading needs.
type draft struct {
	text     string
	kind     string
	answers  []string // accepted, as written
	choices  []string
	decoys   []string // plausible wrong answers from other stories
	decision bool
	uses     []string // entities the text names, as kind:value
}

type qtemplate struct {
	id   string
	make func(w *world) *draft
}

func at(t time.Time) string { return t.UTC().Format(timeFormat) }

// minutes is the distinct minutes of times, for an answer that two
// records of one moment (a lookup and its connection) could straddle.
func minutes(ts ...time.Time) []string {
	var out []string
	for _, t := range ts {
		if m := at(t); !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

func hostAnswers(h *host) []string { return []string{h.Name, h.IP} }

var priorityRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// The decoy pools: entities from the scenario's other stories.

func (w *world) decoyHosts() []string {
	var out []string
	for _, s := range w.others {
		if s.host != nil && s.id != "scanner" {
			out = append(out, s.host.Name)
		}
		if s.id == "adminpsexec" || s.id == "mgmtps" {
			for _, h := range s.hosts {
				out = append(out, h.Name)
			}
		}
	}
	return out
}

func (w *world) decoyAccounts() []string {
	var out []string
	for _, s := range w.others {
		if s.admin != nil {
			out = append(out, s.admin.AdminLogin)
		}
		if s.acct != "" {
			out = append(out, s.acct)
		}
		if s.user != nil {
			out = append(out, s.user.Login)
		}
	}
	return out
}

func (w *world) decoyDomains() []string {
	var out []string
	for _, s := range w.others {
		if s.domain != "" {
			out = append(out, s.domain)
		}
	}
	for _, ind := range w.intelPresent {
		if ind.Kind == "domain" && !w.isAttackerIntel(ind.Value) {
			out = append(out, ind.Value)
		}
	}
	return out
}

func (w *world) decoyIPs() []string {
	var out []string
	for _, s := range w.others {
		if s.ip != "" {
			out = append(out, s.ip)
		}
	}
	for _, ind := range w.intelPresent {
		if ind.Kind == "ip" && !w.isAttackerIntel(ind.Value) {
			out = append(out, ind.Value)
		}
	}
	return out
}

// withDecoys sets d's decoys, leaving out any that is an accepted
// answer, and marks it a decision when any is left.
func (d *draft) withDecoys(ds []string) *draft {
	acc := map[string]bool{}
	for _, a := range d.answers {
		acc[Normalize(d.kind, a)] = true
	}
	for _, x := range ds {
		n := Normalize(d.kind, x)
		if n != "" && !acc[n] && !slices.Contains(d.decoys, x) {
			d.decoys = append(d.decoys, x)
		}
	}
	d.decision = len(d.decoys) > 0
	return d
}

// choiceList is twenty choices: the right one and 19 others from cands
// (then filler), in random order, distinct once normalised.
func (w *world) choiceList(right string, cands []string, filler func(i int) string) []string {
	out := []string{right}
	seen := map[string]bool{Normalize(KindChoice, right): true}
	add := func(c string) {
		n := Normalize(KindChoice, c)
		if len(out) < 20 && n != "" && !seen[n] {
			seen[n] = true
			out = append(out, c)
		}
	}
	for _, c := range shuffled(w.g, cands) {
		add(c)
	}
	for i := 0; len(out) < 20 && i < 1000; i++ {
		add(filler(i))
	}
	return shuffled(w.g, out)
}

var entryDistractors = []string{
	"A malicious USB drive left in the car park",
	"A VPN account without two-step sign-in",
	"SQL injection against a database server",
	"A trojanised update from a software vendor",
	"A watering-hole web site exploiting the browser",
	"A consent grant to a malicious cloud application",
	"Push notifications sent until a user approved one",
	"A QR code in an e-mail leading to a fake sign-in page",
	"A contractor's remote access tool",
	"A rogue Wi-Fi access point in the office",
	"An exploited flaw in the mail server",
	"A malicious calendar invitation",
	"Credential stuffing against webmail",
	"A malicious browser extension",
	"A cracked password hash from an old breach",
	"A misconfigured cloud storage bucket",
	"A stolen laptop with a saved password",
}

// storyEntries are the wrong ways in that the scenario's smaller attacks
// look like.
var storyEntries = map[string]string{
	"sshspray": "SSH password guessing against an internet-facing Linux host",
	"phish":    "A fake company sign-in page that captured a password",
	"lockout":  "Guessing one account's password until it worked",
	"miner":    "A poisoned download of free software",
	"insider":  "An employee who uploaded a share to a personal storage site",
}

var programChoices = []string{"winword.exe", "excel.exe", "outlook.exe", "explorer.exe", "w3wp.exe", "msedge.exe",
	"svchost.exe", "services.exe", "wmiprvse.exe", "mshta.exe", "cmd.exe", "powershell.exe", "rundll32.exe",
	"taskhostw.exe", "sqlservr.exe", "spoolsv.exe", "onenote.exe", "acrord32.exe", "userinit.exe", "psexesvc.exe",
	"wscript.exe", "regsvr32.exe", "teams.exe", "notepad.exe", "lsass.exe", "winlogon.exe"}

// bank is the question bank.
var bank = []qtemplate{
	{"in.p0host", func(w *world) *draft {
		in := w.in
		return (&draft{kind: KindHost, answers: hostAnswers(in.p0),
			text: "Which host did the attacker compromise first?"}).withDecoys(w.decoyHosts())
	}},
	{"in.p0user", func(w *world) *draft {
		in := w.in
		if in.victim == nil {
			return nil
		}
		return (&draft{kind: KindAccount, answers: []string{in.victim.Login},
			text: "Whose account did the attacker use first, on the first host they compromised?"}).withDecoys(w.decoyAccounts())
	}},
	{"in.entry", func(w *world) *draft {
		in := w.in
		var cands, decoys []string
		for _, v := range entryVariants {
			if v.id != in.entry.id {
				cands = append(cands, v.desc)
			}
		}
		for _, s := range w.others {
			if e, ok := storyEntries[s.id]; ok {
				cands = append(cands, e)
				decoys = append(decoys, e)
			}
		}
		pool := append(cands, shuffled(w.g, entryDistractors)...)
		d := &draft{kind: KindChoice, answers: []string{in.entry.desc},
			text: "How did the attacker first get in?"}
		d.choices = w.choiceList(in.entry.desc, pool[:min(len(pool), 19)], func(i int) string { return entryDistractors[i%len(entryDistractors)] })
		return d.withDecoys(decoys)
	}},
	{"in.parent", func(w *world) *draft {
		in := w.in
		d := &draft{kind: KindChoice, answers: []string{in.parent},
			text: "Which program started the attacker's first command on the first host they compromised?"}
		d.choices = w.choiceList(in.parent, programChoices, func(i int) string { return fmt.Sprintf("helper%d.exe", i) })
		return d
	}},
	{"in.exectech", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindTechnique, answers: []string{in.exec.technique},
			text: "The attacker's first command on the first host they compromised ran in a script engine or a signed Windows program, which then fetched the implant. Which ATT&CK technique fits that program, down to the sub-technique?"}
	}},
	{"in.implant", func(w *world) *draft {
		in := w.in
		name := baseName(in.implant)
		cands := append(append([]string(nil), implantNames...), "msedge.exe", "outlook.exe", "onedrive.exe", "teams.exe",
			"searchindexer.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "agent.exe", "7z.exe")
		d := &draft{kind: KindChoice, answers: []string{name},
			text: "Which file is the attacker's implant on the first host they compromised (the program that kept connecting out)?"}
		d.choices = w.choiceList(name, cands, func(i int) string { return fmt.Sprintf("svc%02d.exe", i) })
		return d
	}},
	{"in.c2domain", func(w *world) *draft {
		in := w.in
		return (&draft{kind: KindDomain, answers: []string{in.c2Domain},
			text: "Which domain did the attacker's implant use for command and control?"}).withDecoys(append(w.decoyDomains(), in.stageDomain, in.exfilDomain))
	}},
	{"in.c2ip", func(w *world) *draft {
		in := w.in
		return (&draft{kind: KindIP, answers: []string{in.c2IP},
			text: "Which IP address did the implant's command-and-control domain resolve to?"}).withDecoys(w.decoyIPs())
	}},
	{"in.c2first", func(w *world) *draft {
		return &draft{kind: KindTime, answers: w.firstConnMinutes(),
			text: "When did the first compromised host first connect to the attacker's command-and-control address? (UTC, to the minute)"}
	}},
	{"in.beacons", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(in.c2conns)},
			text: "How many connections from the first compromised host to the command-and-control address did the network sensor log? Count Zeek conn records."}
	}},
	{"in.credtech", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindTechnique, answers: []string{in.cred.technique},
			text: "Which ATT&CK technique, down to the sub-technique, describes how the attacker got the credentials they moved with?"}
	}},
	{"in.stolen", func(w *world) *draft {
		in := w.in
		return (&draft{kind: KindAccount, answers: []string{in.stolen},
			text: "Which account did the attacker use to sign in to other hosts from the first compromised host?"}).withDecoys(w.decoyAccounts())
	}},
	{"in.lmhost", func(w *world) *draft {
		in := w.in
		return (&draft{kind: KindHost, answers: hostAnswers(in.targets[0]),
			text: "With a stolen account, the attacker moved from the first compromised host to other hosts. Which host did they reach first?"}).withDecoys(w.decoyHosts())
	}},
	{"in.lmtime", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindTime, answers: minutes(in.lmFirst, in.lmFirst.Add(-2*time.Second)),
			text: "When did the attacker first sign in to another host with a stolen account? (UTC, to the minute)"}
	}},
	{"in.lmtech", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindTechnique, answers: []string{in.lateral.technique},
			text: "Which ATT&CK technique describes how the attacker moved to other hosts? Give the sub-technique where one exists."}
	}},
	{"in.lmcount", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(len(in.targets))},
			text: "From the first compromised host, to how many other hosts did the attacker sign in with the stolen account?"}
	}},
	{"in.lmchoice", func(w *world) *draft {
		in := w.in
		right := in.targets[len(in.targets)-1]
		var decoys, cands []string
		for _, h := range w.hosts {
			if h == in.p0 || containsHost(in.targets, h) || !h.server() {
				continue
			}
			cands = append(cands, h.Name)
		}
		for _, s := range w.others {
			if s.id == "adminpsexec" {
				for _, h := range s.hosts {
					decoys = append(decoys, h.Name)
				}
			}
		}
		d := &draft{kind: KindChoice, answers: []string{right.Name}, uses: []string{KindHost + ":" + Normalize(KindHost, right.Name)},
			text: "Only one of these hosts is one the attacker signed in to with the stolen account. Which?"}
		pool := append(append([]string(nil), decoys...), shuffled(w.g, cands)...)
		// No other host the attacker reached is offered, so one is right.
		d.choices = w.choiceList(right.Name, pool[:min(19, len(pool))], func(int) string { return "" })
		return d.withDecoys(decoys)
	}},
	{"in.persisttech", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindTechnique, answers: []string{in.persist.technique},
			text: "Which ATT&CK technique, down to the sub-technique, describes how the attacker made sure they would keep their access?"}
	}},
	{"in.persistname", func(w *world) *draft {
		in := w.in
		cands := append(append([]string(nil), persistNames...), newAccountNames...)
		cands = append(cands, "PSEXESVC")
		for _, t := range w.legitTasks {
			cands = append(cands, strings.TrimPrefix(t[strings.LastIndexByte(t, '\\'):], `\`))
		}
		d := &draft{kind: KindChoice, answers: []string{in.persistName},
			text: "What name did the attacker give the thing they created to keep their access (a scheduled task, a service, a Run value or an account)?"}
		d.choices = w.choiceList(in.persistName, cands, func(i int) string { return fmt.Sprintf("Helper%02d", i) })
		return d
	}},
	{"in.persisthost", func(w *world) *draft {
		in := w.in
		return (&draft{kind: KindHost, answers: hostAnswers(in.persistHost),
			text: "On which host did the attacker set up the way to keep their access?"}).withDecoys(w.decoyHosts())
	}},
	{"in.persisttime", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindTime, answers: minutes(in.persistTime, in.persistTime.Add(400*time.Millisecond)),
			text: "When did the attacker create the thing that keeps their access? (UTC, to the minute)"}
	}},
	{"in.newaccount", func(w *world) *draft {
		in := w.in
		if in.newAccount == "" {
			return nil
		}
		return (&draft{kind: KindAccount, answers: []string{in.newAccount},
			text: "Which account did the attacker create?"}).withDecoys(w.decoyAccounts())
	}},
	{"in.exfilhost", func(w *world) *draft {
		in := w.in
		if in.exfil.id == "ransom" {
			return nil
		}
		return (&draft{kind: KindHost, answers: hostAnswers(in.exfilHost),
			text: "From which host did the attacker send the company's data out?"}).withDecoys(append(w.decoyHosts(), w.sideHost("backup", "insider")...))
	}},
	{"in.exfildomain", func(w *world) *draft {
		in := w.in
		if in.exfilDomain == "" || in.exfil.id == "c2" {
			return nil
		}
		return (&draft{kind: KindDomain, answers: []string{in.exfilDomain},
			text: "To which domain did the attacker send the company's data?"}).withDecoys(w.decoyDomains())
	}},
	{"in.exfilip", func(w *world) *draft {
		in := w.in
		if in.exfilIP == "" || in.exfil.id == "c2" {
			return nil
		}
		return (&draft{kind: KindIP, answers: []string{in.exfilIP},
			text: "To which IP address did the attacker send the company's data?"}).withDecoys(w.decoyIPs())
	}},
	{"in.exfiltime", func(w *world) *draft {
		in := w.in
		if in.exfil.id == "ransom" {
			return nil
		}
		ts := []time.Time{in.exfilTime, in.exfilTime.Add(-200 * time.Millisecond)}
		if !in.exfilTool.IsZero() {
			ts = append(ts, in.exfilTool)
		}
		return &draft{kind: KindTime, answers: minutes(ts...),
			text: "When did the company's data start leaving for the attacker? (UTC, to the minute)"}
	}},
	{"in.exfiltech", func(w *world) *draft {
		in := w.in
		d := &draft{kind: KindTechnique, answers: []string{in.exfil.technique},
			text: "Which ATT&CK technique describes how the attacker got the data out? Give the sub-technique where one exists."}
		switch in.exfil.id {
		case "ransom":
			d.text = "What was the attacker's final aim on the last host they reached? Give the ATT&CK technique ID of what they did to the files there."
		case "dns":
			d.answers = append(d.answers, "T1071.004")
		}
		return d
	}},
	{"in.ransomext", func(w *world) *draft {
		in := w.in
		if in.ransomExt == "" {
			return nil
		}
		d := &draft{kind: KindChoice, answers: []string{"." + in.ransomExt},
			text: "Which extension did the attacker's ransomware add to the files it encrypted?"}
		var cands []string
		for _, e := range ransomExts {
			cands = append(cands, "."+e)
		}
		d.choices = w.choiceList("."+in.ransomExt, cands, func(i int) string { return fmt.Sprintf(".x%02d", i) })
		return d
	}},
	{"in.encrypted", func(w *world) *draft {
		in := w.in
		if in.ransomExt == "" {
			return nil
		}
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(in.encrypted)},
			text: "How many encrypted files did the ransomware write? Do not count its ransom note."}
	}},
	{"in.shadowtime", func(w *world) *draft {
		in := w.in
		if in.ransomExt == "" {
			return nil
		}
		return &draft{kind: KindTime, answers: minutes(in.exfilTime),
			text: "When did the attacker delete the volume shadow copies? (UTC, to the minute)"}
	}},
	{"in.tunnel", func(w *world) *draft {
		in := w.in
		if in.tunnelCount == 0 {
			return nil
		}
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(in.tunnelCount)},
			text: "The attacker sent data out inside DNS queries. How many DNS queries for their tunnel domain, or names under it, did the sensor log?"}
	}},
	{"in.roasted", func(w *world) *draft {
		in := w.in
		if in.roasted == 0 {
			return nil
		}
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(in.roasted)},
			text: "For how many different services did the attacker ask for Kerberos service tickets with the weak RC4 encryption (type 0x17)?"}
	}},
	{"in.atkip", func(w *world) *draft {
		in := w.in
		if in.atkIP == "" {
			return nil
		}
		return (&draft{kind: KindIP, answers: []string{in.atkIP},
			text: "From which outside address did the attacker first get in?"}).withDecoys(w.decoyIPs())
	}},
	{"in.spraycount", func(w *world) *draft {
		in := w.in
		if in.spray == 0 {
			return nil
		}
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(in.spray)},
			text: "The attacker got in with a password spray. How many different account names did their address try, counting the one that worked?"}
	}},
	{"in.intelip", func(w *world) *draft {
		var mine []string
		for _, ind := range w.intel {
			if ind.Kind == "ip" && w.isAttackerIntel(ind.Value) {
				mine = append(mine, ind.Value)
			}
		}
		if len(mine) != 1 {
			return nil
		}
		return (&draft{kind: KindIP, answers: mine,
			text: "Exactly one IP address on the threat intel list belongs to the attacker. Which?"}).withDecoys(w.decoyIPs())
	}},
	{"in.inteldomain", func(w *world) *draft {
		var mine []string
		for _, ind := range w.intel {
			if ind.Kind == "domain" && w.isAttackerIntel(ind.Value) {
				mine = append(mine, ind.Value)
			}
		}
		if len(mine) != 1 {
			return nil
		}
		return (&draft{kind: KindDomain, answers: mine,
			text: "Exactly one domain on the threat intel list belongs to the attacker. Which?"}).withDecoys(w.decoyDomains())
	}},
	{"intel.present", func(w *world) *draft {
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(len(w.intelPresent))},
			text: "How many of the threat intel indicators appear anywhere in the events, whether they matter or not?"}
	}},
	{"in.priority", func(w *world) *draft {
		in := w.in
		hs := append([]*host{in.p0}, in.targets...)
		best, n := hs[0], 0
		for _, h := range hs {
			switch r := priorityRank[h.Priority]; {
			case r > priorityRank[best.Priority]:
				best, n = h, 1
			case r == priorityRank[best.Priority]:
				n++
			}
		}
		if n != 1 {
			return nil
		}
		return &draft{kind: KindHost, answers: hostAnswers(best),
			text: "Of the hosts the attacker compromised or signed in to, which has the highest priority in the asset list?"}
	}},
	{"in.owner", func(w *world) *draft {
		in := w.in
		return &draft{kind: KindAccount, answers: []string{in.targets[0].Owner.Login},
			text: "Who owns, by the asset list, the first host the attacker moved to with a stolen account?"}
	}},
	// The smaller attacks.
	{"ssh.ip", func(w *world) *draft {
		s := w.side("sshspray")
		if s == nil {
			return nil
		}
		return (&draft{kind: KindIP, answers: []string{s.ip},
			text: "One outside address tried many account names over SSH and never got in. Which address?"}).withDecoys(w.decoyIPs())
	}},
	{"ssh.count", func(w *world) *draft {
		s := w.side("sshspray")
		if s == nil {
			return nil
		}
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(s.count)},
			text: "How many different account names did the address that guessed SSH passwords try?"}
	}},
	{"miner.host", func(w *world) *draft {
		s := w.side("miner")
		if s == nil {
			return nil
		}
		return (&draft{kind: KindHost, answers: hostAnswers(s.host),
			text: "Which workstation is mining cryptocurrency?"}).withDecoys([]string{w.in.p0.Name})
	}},
	{"miner.domain", func(w *world) *draft {
		s := w.side("miner")
		if s == nil {
			return nil
		}
		return (&draft{kind: KindDomain, answers: []string{s.domain},
			text: "Which domain is the mining pool that the cryptocurrency miner connects to?"}).withDecoys(append(w.decoyDomains(), w.in.c2Domain))
	}},
	{"phish.host", func(w *world) *draft {
		s := w.side("phish")
		if s == nil {
			return nil
		}
		ds := w.decoyHosts()
		if w.in.entry.id == "link" {
			ds = append(ds, w.in.p0.Name)
		}
		return (&draft{kind: KindHost, answers: hostAnswers(s.host),
			text: "Someone typed their password into a fake sign-in page for the company. From which host was it sent?"}).withDecoys(ds)
	}},
	{"phish.domain", func(w *world) *draft {
		s := w.side("phish")
		if s == nil {
			return nil
		}
		return (&draft{kind: KindDomain, answers: []string{s.domain},
			text: "Which domain hosts the fake sign-in page that someone sent their password to?"}).withDecoys(w.decoyDomains())
	}},
	{"insider.user", func(w *world) *draft {
		s := w.side("insider")
		if s == nil {
			return nil
		}
		return (&draft{kind: KindAccount, answers: []string{s.user.Login},
			text: "Someone archived a department share on their own workstation, then uploaded it to an outside storage site. Whose account did that?"}).withDecoys(append(w.decoyAccounts(), w.in.stolen))
	}},
	{"lockout.acct", func(w *world) *draft {
		s := w.side("lockout")
		if s == nil {
			return nil
		}
		return (&draft{kind: KindAccount, answers: []string{s.acct},
			text: "An outside address guessed one account's password until Windows locked the account. Which account?"}).withDecoys(w.decoyAccounts())
	}},
	{"lockout.ip", func(w *world) *draft {
		s := w.side("lockout")
		if s == nil {
			return nil
		}
		return (&draft{kind: KindIP, answers: []string{s.ip},
			text: "From which address came the guesses that locked an account out?"}).withDecoys(w.decoyIPs())
	}},
	{"scan.count", func(w *world) *draft {
		s := w.side("scanner")
		if s == nil {
			return nil
		}
		return &draft{kind: KindCount, answers: []string{fmt.Sprint(s.count)},
			text: "To how many different hosts did the vulnerability scanner open or try connections? Count distinct destination addresses in Zeek conn records."}
	}},
}

// sideHost is the main hosts of the named stories, when present.
func (w *world) sideHost(ids ...string) []string {
	var out []string
	for _, id := range ids {
		if s := w.side(id); s != nil && s.host != nil {
			out = append(out, s.host.Name)
		}
	}
	return out
}

// firstConnMinutes is the minute of the first host's first connection to
// the C2 address, with the minute of its lookup when that differs.
func (w *world) firstConnMinutes() []string {
	return minutes(w.in.firstConn, w.in.firstConn.Add(-100*time.Millisecond))
}

// questionGroup is the stage of the intrusion a template asks about,
// "side" for the smaller stories.
func questionGroup(id string) string {
	stage, name, _ := strings.Cut(id, ".")
	if stage != "in" {
		if stage == "intel" {
			return "intel"
		}
		return "side"
	}
	for _, g := range [][]string{
		{"entry", "p0host", "p0user", "entry", "parent", "exectech", "atkip", "spraycount"},
		{"c2", "implant", "c2domain", "c2ip", "c2first", "beacons", "inteldomain", "intelip"},
		{"cred", "credtech", "roasted", "stolen"},
		{"lateral", "lmhost", "lmtime", "lmtech", "lmcount", "lmchoice", "owner", "priority"},
		{"persist", "persisttech", "persistname", "persisthost", "persisttime", "newaccount"},
	} {
		if slices.Contains(g[1:], name) {
			return g[0]
		}
	}
	return "exfil"
}

// candidate is a written question with the keys that keep two from
// giving each other away.
type candidate struct {
	id  string
	d   *draft
	key string // kind:normalised answer
}

// drawQuestions writes every template that applies and draws
// NumQuestions: first minDecisions decision questions, then any, never
// two with the same answer, never one whose text names another's answer.
// Most come from the intrusion; at most two from the smaller attacks.
func (w *world) drawQuestions() ([]Item, error) {
	var cands []candidate
	for _, t := range bank {
		d := t.make(w)
		if d == nil {
			continue
		}
		cands = append(cands, candidate{id: t.id, d: d, key: d.kind + ":" + Normalize(d.kind, d.answers[0])})
	}
	cands = shuffled(w.g, cands)
	var chosen []candidate
	perGroup, perKind := map[string]int{}, map[string]int{}
	ok := func(c candidate, cap int) bool {
		for _, x := range chosen {
			if x.id == c.id || x.key == c.key || slices.Contains(x.d.uses, c.key) || slices.Contains(c.d.uses, x.key) {
				return false
			}
		}
		// Recognition is not the point: at most two technique and two
		// choice questions.
		if (c.d.kind == KindTechnique || c.d.kind == KindChoice) && perKind[c.d.kind] >= 2 {
			return false
		}
		g := questionGroup(c.id)
		if g == "side" {
			return perGroup[g] < 2
		}
		return perGroup[g] < cap
	}
	take := func(c candidate) {
		chosen = append(chosen, c)
		perGroup[questionGroup(c.id)]++
		perKind[c.d.kind]++
	}
	for _, c := range cands {
		if len(chosen) < minDecisions && c.d.decision && ok(c, 2) {
			take(c)
		}
	}
	// One time and one count, which need the most careful searching.
	for _, kind := range []string{KindTime, KindCount} {
		for _, c := range cands {
			if perKind[kind] == 0 && c.d.kind == kind && ok(c, 2) {
				take(c)
			}
		}
	}
	// At most two from one stage of the intrusion while others have
	// questions to give, so a plan covers the whole chain.
	for _, cap := range []int{2, 3, NumQuestions} {
		for _, c := range cands {
			if len(chosen) < NumQuestions && ok(c, cap) {
				take(c)
			}
		}
	}
	if len(chosen) != NumQuestions {
		return nil, fmt.Errorf("learnfinal: only %d questions apply", len(chosen))
	}
	decisions := 0
	items := make([]Item, len(chosen))
	for i, c := range chosen {
		if c.d.decision {
			decisions++
		}
		it := Item{
			Question: Question{ID: fmt.Sprintf("q%d", i+1), Text: c.d.text, Kind: c.d.kind, Choices: c.d.choices},
			Template: c.id,
			Decision: c.d.decision,
		}
		for _, a := range c.d.answers {
			if n := Normalize(c.d.kind, a); n != "" && !slices.Contains(it.Answers, n) {
				it.Answers = append(it.Answers, n)
			}
		}
		for _, x := range c.d.decoys {
			it.Decoys = append(it.Decoys, Normalize(c.d.kind, x))
		}
		if len(it.Answers) == 0 {
			return nil, fmt.Errorf("learnfinal: question %s has no answer", c.id)
		}
		items[i] = it
	}
	if decisions < minDecisions {
		return nil, fmt.Errorf("learnfinal: only %d decision questions", decisions)
	}
	return items, nil
}
