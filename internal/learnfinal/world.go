// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// The world of one scenario: a fictional company, its people and hosts,
// and the outside addresses and domains its stories draw on. Every name is
// made up. Outside addresses come only from the documentation ranges of
// RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); outside
// domains only under the names RFC 2606 reserves (example, example.com,
// example.net, example.org); the company's own name ends in .test.

// Pool sizes, as the design asks.
const (
	numPeople  = 300
	numHosts   = 120
	numOutside = 400
	numDomains = 200
	numITStaff = 10 // the first numAdmins of them hold an admin account
	numAdmins  = 6
)

var (
	companyWords = []string{"Arvale", "Brackwell", "Corvane", "Dunmere", "Eskdale", "Fennick", "Garrowby", "Haldane",
		"Ivelmoor", "Jessop", "Kestrow", "Larchmere", "Marrick", "Northope", "Orrin", "Pellow", "Quenby", "Rowmarsh",
		"Selwick", "Tarrant", "Ulvasby", "Vennick", "Wexcombe", "Yarrowby"}
	companyTrades = []string{"Logistics", "Freight", "Foods", "Engineering", "Health", "Insurance", "Textiles",
		"Instruments", "Energy", "Packaging", "Pharma", "Marine"}

	firstNames = []string{"aisha", "bruno", "carmen", "dmitri", "elena", "farid", "greta", "hiro", "ines", "jonas",
		"kemal", "lena", "mateo", "nadia", "oskar", "priya", "quentin", "rosa", "sven", "tanvi", "umar", "vera",
		"wei", "ximena", "yusuf", "zora", "anders", "bianca", "cyrus", "dalia", "emeka", "freya", "gustav",
		"hana", "ivan", "jada", "kofi", "lucia", "milan", "noor", "olga", "pavel", "rania", "samir", "tomas",
		"ulla", "viktor", "wanda", "yara", "zeno", "amara", "basil", "chiara", "darius", "esme", "felix",
		"gloria", "hector", "isla", "joel"}
	lastNames = []string{"abara", "bergstrom", "castillo", "dimitrov", "eriksen", "fontaine", "gallo", "haddad",
		"ishikawa", "jovanovic", "kaminski", "lindqvist", "moreau", "novak", "okafor", "petrov", "quiroga",
		"ramos", "sato", "takacs", "urquhart", "varga", "whitlock", "xu", "yilmaz", "zielinski", "achebe",
		"brandt", "cohen", "delacroix", "esposito", "farrow", "grummet", "holloway", "ivanova", "kowalczyk",
		"lund", "mwangi", "nakamura", "oyelaran", "pereira", "rasmussen", "sandoval", "tamura", "ulrich",
		"vasquez", "weber", "yamada", "zhou", "albescu", "bakshi", "corrigan", "duval", "ekwueme", "fischer",
		"gutierrez", "hartmann", "iqbal", "janssen", "keller"}

	depts = []string{"fin", "hr", "eng", "ops", "sales", "mkt", "legal", "it"}

	domainWordsA = []string{"amber", "apex", "arc", "birch", "blue", "bright", "cedar", "clear", "cobalt", "coral",
		"crest", "delta", "drift", "ember", "fern", "flint", "frost", "glade", "granite", "harbor", "haze", "iron",
		"jade", "kite", "lumen", "maple", "mesa", "mist", "nova", "oak", "onyx", "orbit", "pine", "quartz", "raven",
		"ridge", "sable", "slate", "sol", "spruce", "tide", "vale", "willow", "zephyr"}
	domainWordsB = []string{"cloud", "cdn", "data", "sync", "link", "hub", "grid", "works", "stack", "net", "box",
		"path", "port", "sys", "soft", "labs", "media", "mail", "files", "update", "api", "edge", "host", "store",
		"share", "stat", "node", "wave", "cast", "gate"}
	domainTLDs = []string{".example", ".example.com", ".example.net", ".example.org"}
)

// person is someone at the company. Login is their account ("first.last").
type person struct {
	First, Last, Login, Dept string
	// AdminLogin is the separate admin account of an IT admin, else "".
	AdminLogin string
	SID        string
	WS         *host // their workstation, if they have one
}

// host is a computer at the company.
type host struct {
	Name, IP string
	Role     string // dc, fs, sql, app, iis, rds, mgmt, ca, jump, sftp, git, ci, mon, bkp, scan, log, nsm, aw, ws
	Kind     string // as the asset list names it
	Priority string
	Owner    *person
	Windows  bool
}

func (h *host) server() bool { return h.Role != "ws" && h.Role != "aw" }

// serverRole is one kind of server: how many, what it may be called,
// and how the asset list describes it.
type serverRole struct {
	role     string
	n        int
	names    []string
	kind     string
	priority []string // one is chosen per host
	windows  bool
}

var serverRoles = []serverRole{
	{"dc", 2, []string{"dc", "addc", "ad"}, "domain controller", []string{"critical"}, true},
	{"fs", 2, []string{"fs", "file", "share"}, "file server", []string{"high"}, true},
	{"sql", 2, []string{"sql", "db", "mssql"}, "database server", []string{"high", "critical"}, true},
	{"app", 3, []string{"erp", "crm", "app", "portal", "billing"}, "application server", []string{"medium", "high"}, true},
	{"iis", 2, []string{"web", "iis", "extweb"}, "web server (internet-facing)", []string{"high"}, true},
	{"rds", 1, []string{"rds", "ts", "rdgw"}, "remote desktop server (internet-facing)", []string{"high"}, true},
	{"mgmt", 1, []string{"mgmt", "deploy", "swdist"}, "software management server", []string{"high"}, true},
	{"ca", 1, []string{"ca", "pki"}, "certificate authority", []string{"critical"}, true},
	{"jump", 1, []string{"jump", "bastion"}, "jump host (internet-facing)", []string{"high"}, false},
	{"sftp", 1, []string{"sftp", "xfer"}, "file transfer server (internet-facing)", []string{"medium"}, false},
	{"git", 1, []string{"git", "scm"}, "source code server", []string{"medium", "high"}, false},
	{"ci", 1, []string{"ci", "build"}, "build server", []string{"medium"}, false},
	{"mon", 1, []string{"mon", "nms"}, "monitoring server", []string{"low", "medium"}, false},
	{"bkp", 1, []string{"bkp", "backup"}, "backup server", []string{"high"}, false},
	{"scan", 1, []string{"scan", "vscan", "vuln"}, "vulnerability scanner (authorised scans)", []string{"medium"}, false},
	{"log", 1, []string{"log", "syslog"}, "log server", []string{"medium"}, false},
	{"nsm", 1, []string{"nsm", "sensor", "zeek"}, "network sensor", []string{"medium"}, false},
}

// numServerSlots is how many servers serverRoles makes, and
// numPersonWS how many workstations, so the hosts come to numHosts.
var (
	numServerSlots = func() int {
		n := 0
		for _, r := range serverRoles {
			n += r.n
		}
		return n
	}()
	numPersonWS = numHosts - numServerSlots - numAdmins
)

// company is the scenario's organisation.
type company struct {
	Name    string
	NetBIOS string // the Windows domain's short name
	DNS     string // the Windows domain's DNS name
	Net     int    // second octet of the internal 10.x.0.0/16
	Sensor  string // the network sensor's name
}

// world holds one scenario as it is built. Maps are used only to look
// things up, never iterated.
type world struct {
	g          *rng
	start, end time.Time
	co         company
	people     []*person
	byLogin    map[string]*person
	hosts      []*host
	byName     map[string]*host
	admins     []*person // IT admins, with an AdminLogin
	itStaff    []*person
	outside    []string
	nextOut    int
	domains    []string
	nextDom    int
	usedPeople map[string]bool // people a story already uses
	usedHosts  map[string]bool // hosts a story already uses as a main actor
	recs       []record
	err        error

	// What the stories did, for the questions and the briefing.
	in     *intrusion
	others []*sideStory
	intel  []Indicator
	assets []Asset
	// extra external services (name, kind) for the asset list
	services [][2]string
	// benign names the background traffic uses, some of which the intel
	// lists as decoys.
	benignDomains []string
	benignIPs     map[string]string // domain -> address
	// task names that legitimately appear (for choice lists)
	legitTasks []string
	// The sanctioned outside services the asset list names.
	backupDomain, vendorDomain string
	mgmtAgent                  string
	// attackerIntel is how many intel indicators are the attacker's;
	// intelPresent the indicators found in the events.
	attackerIntel int
	intelPresent  []Indicator
}

func newWorld(seed uint64, end time.Time) *world {
	w := &world{
		g:          newRNG(seed),
		end:        end,
		start:      end.Add(-Window),
		byLogin:    map[string]*person{},
		byName:     map[string]*host{},
		usedPeople: map[string]bool{},
		usedHosts:  map[string]bool{},
		benignIPs:  map[string]string{},
	}
	g := w.g
	word := pick(g, companyWords)
	w.co = company{
		Name:    word + " " + pick(g, companyTrades),
		NetBIOS: strings.ToUpper(word),
		DNS:     strings.ToLower(word) + ".test",
		Net:     g.between(16, 250),
	}
	w.makePeople()
	w.makeHosts()
	w.makeOutside()
	w.makeDomains()
	return w
}

func (w *world) makePeople() {
	g := w.g
	combos := make([][2]int, 0, len(firstNames)*len(lastNames))
	for i := range firstNames {
		for j := range lastNames {
			combos = append(combos, [2]int{i, j})
		}
	}
	combos = shuffled(g, combos)[:numPeople]
	ridBase := g.between(1100, 4000)
	domSID := fmt.Sprintf("S-1-5-21-%d-%d-%d", g.between(1e8, 4e9), g.between(1e8, 4e9), g.between(1e8, 4e9))
	for i, c := range combos {
		p := &person{First: firstNames[c[0]], Last: lastNames[c[1]]}
		p.Login = p.First + "." + p.Last
		p.SID = fmt.Sprintf("%s-%d", domSID, ridBase+i)
		if i < numITStaff {
			p.Dept = "it"
			w.itStaff = append(w.itStaff, p)
			if i < numAdmins {
				p.AdminLogin = "adm-" + p.First[:1] + p.Last
				w.admins = append(w.admins, p)
			}
		} else {
			p.Dept = depts[g.intn(len(depts)-1)] // everyone else outside IT
		}
		w.people = append(w.people, p)
		w.byLogin[p.Login] = p
		if p.AdminLogin != "" {
			w.byLogin[p.AdminLogin] = p
		}
	}
}

func (w *world) makeHosts() {
	g := w.g
	ip := func(subnet, n int) string { return fmt.Sprintf("10.%d.%d.%d", w.co.Net, subnet, n) }
	srvN, lxN := shuffled(g, seq(10, 250)), shuffled(g, seq(10, 250))
	for _, r := range serverRoles {
		name := pick(g, r.names)
		nums := shuffled(g, seq(1, 9))
		for i := 0; i < r.n; i++ {
			h := &host{
				Name:     fmt.Sprintf("%s-%02d", name, nums[i]),
				Role:     r.role,
				Kind:     r.kind,
				Priority: pick(g, r.priority),
				Owner:    pick(g, w.itStaff),
				Windows:  r.windows,
			}
			if r.windows {
				h.IP, srvN = ip(10, srvN[0]), srvN[1:]
			} else {
				h.IP, lxN = ip(11, lxN[0]), lxN[1:]
			}
			w.addHost(h)
		}
	}
	if w.byRole("nsm") != nil {
		w.co.Sensor = w.byRole("nsm")[0].Name
	}
	// Admin workstations, one for each IT admin.
	awN := shuffled(g, seq(10, 250))
	nums := shuffled(g, seq(1, 40))
	for i, a := range w.admins {
		h := &host{Name: fmt.Sprintf("aw-%02d", nums[i]), Role: "aw", Kind: "admin workstation", Priority: "high",
			Owner: a, Windows: true, IP: ip(15, awN[i])}
		a.WS = h
		w.addHost(h)
	}
	// Workstations: the IT staff without admin accounts, then others.
	owners := append([]*person(nil), w.itStaff[numAdmins:]...)
	owners = append(owners, shuffled(g, w.people[numITStaff:])[:numPersonWS-len(owners)]...)
	wsN := shuffled(g, seq(10, 1000))
	perDept := map[string][]int{}
	for _, d := range depts {
		perDept[d] = shuffled(g, seq(1, 60))
	}
	for i, p := range owners {
		n := perDept[p.Dept][0]
		perDept[p.Dept] = perDept[p.Dept][1:]
		prio := "low"
		if p.Dept == "fin" || p.Dept == "hr" || p.Dept == "legal" {
			prio = "medium"
		}
		v := wsN[i]
		h := &host{Name: fmt.Sprintf("ws-%s-%02d", p.Dept, n), Role: "ws", Kind: "workstation", Priority: prio,
			Owner: p, Windows: true, IP: ip(20+v/250, 2+v%250)}
		p.WS = h
		w.addHost(h)
	}
}

func (w *world) addHost(h *host) {
	w.hosts = append(w.hosts, h)
	w.byName[h.Name] = h
}

func seq(lo, hi int) []int {
	out := make([]int, 0, hi-lo+1)
	for i := lo; i <= hi; i++ {
		out = append(out, i)
	}
	return out
}

func (w *world) makeOutside() {
	var all []string
	for _, net := range []string{"192.0.2.", "198.51.100.", "203.0.113."} {
		for i := 1; i <= 254; i++ {
			all = append(all, fmt.Sprintf("%s%d", net, i))
		}
	}
	w.outside = shuffled(w.g, all)[:numOutside]
}

func (w *world) makeDomains() {
	var all []string
	for _, a := range domainWordsA {
		for _, b := range domainWordsB {
			for _, t := range domainTLDs {
				all = append(all, a+b+t, a+"-"+b+t)
			}
		}
	}
	w.domains = shuffled(w.g, all)[:numDomains]
}

// takeIP is an outside address no story has used.
func (w *world) takeIP() string {
	ip := w.outside[w.nextOut%len(w.outside)]
	w.nextOut++
	return ip
}

// takeDomain is an outside domain no story has used.
func (w *world) takeDomain() string {
	d := w.domains[w.nextDom%len(w.domains)]
	w.nextDom++
	return d
}

func (w *world) byRole(role string) []*host {
	var out []*host
	for _, h := range w.hosts {
		if h.Role == role {
			out = append(out, h)
		}
	}
	return out
}

// takeHost is a host of one of the roles that no story uses yet, chosen
// at random, now marked as used.
func (w *world) takeHost(roles ...string) *host {
	var free []*host
	for _, h := range w.hosts {
		if slices.Contains(roles, h.Role) && !w.usedHosts[h.Name] {
			free = append(free, h)
		}
	}
	if len(free) == 0 {
		w.fail("no free host of roles %v", roles)
		return w.byRole(roles[0])[0]
	}
	h := pick(w.g, free)
	w.usedHosts[h.Name] = true
	return h
}

// takeUser is a person with a workstation that no story uses yet,
// outside IT, now marked as used.
func (w *world) takeUser() *person {
	var free []*person
	for _, p := range w.people {
		if p.WS != nil && p.WS.Role == "ws" && p.Dept != "it" && !w.usedPeople[p.Login] && !w.usedHosts[p.WS.Name] {
			free = append(free, p)
		}
	}
	p := pick(w.g, free)
	w.usedPeople[p.Login] = true
	w.usedHosts[p.WS.Name] = true
	return p
}

// takeAdmin is an IT admin no story uses yet.
func (w *world) takeAdmin() *person {
	var free []*person
	for _, p := range w.admins {
		if !w.usedPeople[p.Login] {
			free = append(free, p)
		}
	}
	if len(free) == 0 {
		w.fail("no free admin")
		return w.admins[0]
	}
	p := pick(w.g, free)
	w.usedPeople[p.Login] = true
	w.usedHosts[p.WS.Name] = true
	return p
}

// hostByIP finds a host by its address.
func (w *world) hostByIP(ip string) *host {
	for _, h := range w.hosts {
		if h.IP == ip {
			return h
		}
	}
	return nil
}

func (w *world) fail(format string, args ...any) {
	if w.err == nil {
		w.err = fmt.Errorf("learnfinal: "+format, args...)
	}
}

// at is a time in the window: a fraction of the way from a minute after
// the start to nine minutes before the end, so what a story writes just
// before or after it still falls inside, plus a random millisecond offset.
func (w *world) at(frac float64) time.Time {
	span := Window - 10*time.Minute
	return w.start.Add(time.Minute + time.Duration(frac*float64(span))).Add(w.g.dur(0, 999*time.Millisecond))
}
