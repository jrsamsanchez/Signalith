// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// The briefing the exam page shows: the asset and identity list, the
// threat intel, and the answer rules.

// Briefing is what the learner reads before and during the exam.
type Briefing struct {
	Assets []Asset     `json:"assets"`
	Intel  []Indicator `json:"intel"`
	Rules  []string    `json:"rules"`
}

// Asset is one row of the asset list: a host or a sanctioned outside
// service, who owns it and how much it matters.
type Asset struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Owner    string `json:"owner"`
	Priority string `json:"priority"`
}

// Indicator is one threat intel entry: Kind is ip, domain or sha256.
type Indicator struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Note  string `json:"note"`
}

// numIntel is the length of the intel list.
const numIntel = 40

var (
	mgmtAgents = []string{"Arcwell Endpoint", "Tessaro Deploy", "Nimbrel Agent", "Corrin Manage"}

	ipNotes = []string{"Command-and-control server of a commodity loader", "Source of password guessing (several feeds)",
		"Hosting range abused for malware delivery", "Reported for scanning, low confidence", "Botnet node",
		"Anonymising relay", "Seen in a ransomware affiliate's infrastructure", "Phishing kit host"}
	domainNotes = []string{"Phishing kit domain", "Malware delivery site", "Command and control for a loader family",
		"Newly registered, look-alike", "Cryptomining pool", "Data staging site seen in extortion cases",
		"Reported by a community feed, unconfirmed", "Typosquat of a software vendor"}
	hashNotes = []string{"Loader", "Remote access implant", "Credential stealer", "Ransomware payload",
		"Downloader seen in e-mail campaigns", "Packed backdoor"}
)

// services picks the sanctioned outside services every scenario lists,
// whether or not a story uses them, so the list gives nothing away.
func (w *world) pickServices() {
	w.backupDomain = w.takeDomain()
	w.vendorDomain = w.takeDomain()
	w.mgmtAgent = pick(w.g, mgmtAgents)
}

// makeAssets builds the asset list: every host, then the sanctioned
// outside services.
func (w *world) makeAssets() {
	hs := append([]*host(nil), w.hosts...)
	order := func(h *host) int {
		switch {
		case h.server():
			return 0
		case h.Role == "aw":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(hs, func(a, b *host) int {
		if d := order(a) - order(b); d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	for _, h := range hs {
		w.assets = append(w.assets, Asset{Name: h.Name, Kind: h.Kind, Owner: h.Owner.Login, Priority: h.Priority})
	}
	it := w.itStaff
	w.assets = append(w.assets,
		Asset{Name: w.backupDomain, Kind: "offsite backup service (sanctioned)", Owner: it[w.g.intn(len(it))].Login, Priority: "high"},
		Asset{Name: w.vendorDomain, Kind: "software vendor download site (sanctioned)", Owner: it[w.g.intn(len(it))].Login, Priority: "medium"},
	)
}

// makeIntel builds the threat intel list: 3 to 5 of the attacker's
// indicators, some of the smaller attacks', some that match harmless
// traffic, and the rest found nowhere, in random order with notes that
// say nothing about which is which.
func (w *world) makeIntel(events []byte) {
	g, in := w.g, w.in
	seen := map[string]bool{}
	var list []Indicator
	add := func(kind, value string) {
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		list = append(list, Indicator{Kind: kind, Value: value})
	}
	// The attacker's: one of the C2 pair always, then others.
	var cands []Indicator
	if g.chance(0.5) {
		add("domain", in.c2Domain)
		cands = append(cands, Indicator{Kind: "ip", Value: in.c2IP})
	} else {
		add("ip", in.c2IP)
		cands = append(cands, Indicator{Kind: "domain", Value: in.c2Domain})
	}
	cands = append(cands, Indicator{Kind: "sha256", Value: in.implantHash})
	if in.atkIP != "" {
		cands = append(cands, Indicator{Kind: "ip", Value: in.atkIP})
	}
	if in.stageDomain != "" {
		cands = append(cands, Indicator{Kind: "domain", Value: in.stageDomain})
	}
	if in.exfilDomain != "" && in.exfilDomain != in.c2Domain {
		cands = append(cands, Indicator{Kind: "domain", Value: in.exfilDomain})
	}
	if in.exfilIP != "" && in.exfilIP != in.c2IP {
		cands = append(cands, Indicator{Kind: "ip", Value: in.exfilIP})
	}
	want := min(g.between(3, 5), len(cands)+1)
	for _, c := range shuffled(g, cands) {
		if len(list) >= want {
			break
		}
		add(c.Kind, c.Value)
	}
	w.attackerIntel = len(list)
	// The smaller attacks'.
	for _, s := range w.others {
		switch s.id {
		case "miner", "phish":
			if g.chance(0.7) {
				add("domain", s.domain)
			}
		case "sshspray", "lockout":
			if g.chance(0.6) {
				add("ip", s.ip)
			}
		}
	}
	// Harmless traffic that a feed flagged anyway.
	for _, d := range shuffled(g, w.benignDomains)[:g.between(2, 4)] {
		if g.chance(0.5) {
			add("ip", w.benignIPs[d])
		} else {
			add("domain", d)
		}
	}
	if g.chance(0.5) {
		add("domain", w.backupDomain)
	}
	// The rest appear nowhere.
	for len(list) < numIntel {
		switch g.intn(3) {
		case 0:
			add("ip", w.takeIP())
		case 1:
			add("domain", w.takeDomain())
		default:
			add("sha256", g.hex(64))
		}
	}
	for i := range list {
		switch list[i].Kind {
		case "ip":
			list[i].Note = pick(g, ipNotes)
		case "domain":
			list[i].Note = pick(g, domainNotes)
		default:
			list[i].Note = pick(g, hashNotes)
		}
	}
	w.intel = shuffled(g, list)
	low := bytes.ToLower(events)
	for _, ind := range w.intel {
		if appears(low, ind.Value) {
			w.intelPresent = append(w.intelPresent, ind)
		}
	}
}

// isAttackerIntel reports whether an indicator is one of the attacker's.
func (w *world) isAttackerIntel(v string) bool {
	in := w.in
	switch v {
	case in.c2Domain, in.c2IP, in.implantHash, in.atkIP, in.stageDomain, in.exfilDomain, in.exfilIP:
		return v != ""
	}
	return false
}

// appears reports whether value is in the events as a whole token: not
// part of a longer address, name or hash (198.51.100.1 is not in
// 198.51.100.12; a.example is not in data.example). low is the events in
// lower case: case is ignored, as a search would.
func appears(low []byte, value string) bool {
	if value == "" {
		return false
	}
	v := []byte(strings.ToLower(value))
	for i := 0; ; {
		j := bytes.Index(low[i:], v)
		if j < 0 {
			return false
		}
		at := i + j
		end := at + len(v)
		if (at == 0 || !tokenByte(low[at-1])) && (end == len(low) || !tokenByte(low[end])) {
			return true
		}
		i = at + 1
	}
}

func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
}

// rules are the answer format rules the page shows before Start.
func (w *world) rules() []string {
	return []string{
		fmt.Sprintf("Every event is between %s and %s UTC. Set your search's time range to cover it.", w.start.Format(timeFormat), w.end.Format(timeFormat)),
		"Questions about \"the attacker\" mean the intrusion: one attacker got in, ran an implant, took credentials and moved to other hosts. Other suspicious activity in the data may be harmless, or a smaller attack of its own.",
		"Times: UTC, to the minute, as YYYY-MM-DD HH:MM (for example 2026-12-08 14:05). Seconds are ignored, not rounded. A time in RFC 3339 with an offset is converted to UTC.",
		"Accounts: the account name as the events show it, such as first.last or svc-name. A DOMAIN\\ prefix or an @domain suffix is ignored.",
		"Hosts: the host name as the asset list shows it, such as ws-fin-07; a domain suffix is ignored. The host's IP address is accepted too.",
		"IP addresses: the address alone; a port is ignored.",
		"Domains: the domain name alone, without https:// or a path.",
		"ATT&CK techniques: the technique ID, such as T1059.001, with the sub-technique whenever one fits.",
		"Counts: a whole number.",
		"Choices: one item from the list, as written. Case does not matter in any answer.",
		"Every answer can be found from the events and this briefing. No question needs a finding ID or a detection ID.",
	}
}
