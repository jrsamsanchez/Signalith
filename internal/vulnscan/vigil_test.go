// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package vulnscan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/endpoint"
	"github.com/jrsamsanchez/signalith/internal/ingest"
)

// vigilEvents reads the sample Vigil scan (internal/ingest/testdata/vigil)
// as the HEC intake files it, dated at, with scan scanID.
func vigilEvents(t *testing.T, at time.Time, scanID string) []ingest.Event {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "ingest", "testdata", "vigil", "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out []ingest.Event
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		d := json.NewDecoder(strings.NewReader(line))
		d.UseNumber()
		var hec struct {
			Event map[string]any `json:"event"`
		}
		if err := d.Decode(&hec); err != nil {
			t.Fatal(err)
		}
		hec.Event["scan_id"] = scanID
		ev, ok := ingest.ParseVigil(hec.Event)
		if !ok {
			t.Fatalf("not a Vigil event: %s", line)
		}
		ev.Time = at
		out = append(out, ev)
	}
	return out
}

func vigilHosts(t *testing.T, st *Store) map[string]*Host {
	t.Helper()
	hs, err := st.Hosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*Host{}
	for _, h := range hs {
		out[h.Address] = h
	}
	return out
}

func TestImportVigil(t *testing.T) {
	ctx := context.Background()
	st := NewStore(endpoint.NewMemoryDocs(), "sig")
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	evs := vigilEvents(t, at, "scan1")
	// One scan's results, in two batches.
	if err := st.ImportVigil(ctx, evs[:2], nil); err != nil {
		t.Fatal(err)
	}
	if err := st.ImportVigil(ctx, evs[2:], nil); err != nil {
		t.Fatal(err)
	}
	hs := vigilHosts(t, st)
	web, app := hs["192.0.2.15"], hs["192.0.2.20"]
	if len(hs) != 2 || web == nil || app == nil {
		t.Fatalf("hosts %v", hs)
	}
	target := VigilTarget("Office LAN")
	if !IsVigilTarget(target) || web.TargetID != target || web.TargetName != "Office LAN" || web.Hostname != "web-01.corp.example" ||
		web.ScanID != "scan1" || !web.LastSeen.Equal(at) {
		t.Errorf("web %+v", web)
	}
	if len(web.Services) != 1 || web.Services[0].Port != 22 || web.Services[0].Product != "OpenSSH" || len(web.Services[0].Vulns) != 1 {
		t.Fatalf("web services %+v", web.Services)
	}
	v := web.Services[0].Vulns[0]
	if v.CVE != "CVE-2023-38408" || v.Source != "vigil" || v.Distro != "Ubuntu" || v.CVSS != 9.8 || v.Severity != "critical" ||
		v.EPSS != 0.32 || v.KEV || v.Key() != "CVE-2023-38408" {
		t.Errorf("version_only %+v", v)
	}
	if app.Counts.KEV != 1 || app.Counts.High != 2 || app.Counts.Services != 2 || app.MaxCVSS != 7.5 {
		t.Errorf("app counts %+v %v", app.Counts, app.MaxCVSS)
	}
	var check *Vuln
	for _, s := range app.Services {
		for i := range s.Vulns {
			if s.Vulns[i].CVE == "" {
				check = &s.Vulns[i]
			}
		}
	}
	if check == nil || check.Check != "192.0.2.20:23:vigil-telnet" || check.Name != "Telnet service exposed" || check.Solution == "" {
		t.Errorf("check %+v", check)
	}
	// The worst host first: the known exploited CVE.
	all, _ := st.Hosts(ctx)
	if all[0].Address != "192.0.2.20" {
		t.Errorf("order %s", all[0].Address)
	}

	// The same batch again changes nothing.
	if err := st.ImportVigil(ctx, evs[2:], nil); err != nil {
		t.Fatal(err)
	}
	if h := vigilHosts(t, st)["192.0.2.20"]; h.Counts.Total() != 2 {
		t.Errorf("resent %+v", h.Counts)
	}

	// A newer scan that finds only one host replaces the older one's.
	later := vigilEvents(t, at.Add(time.Hour), "scan2")[2:]
	if err := st.ImportVigil(ctx, later, nil); err != nil {
		t.Fatal(err)
	}
	hs = vigilHosts(t, st)
	if len(hs) != 1 || hs["192.0.2.20"].ScanID != "scan2" || !hs["192.0.2.20"].FirstSeen.Equal(at) {
		t.Errorf("after the newer scan %v", hs)
	}
	// An older scan arriving late is left out.
	if err := st.ImportVigil(ctx, vigilEvents(t, at, "scan1"), nil); err != nil {
		t.Fatal(err)
	}
	if hs = vigilHosts(t, st); len(hs) != 1 {
		t.Errorf("older scan kept: %v", hs)
	}

	// Removing Signalith's own networks leaves Vigil's.
	if err := st.DropHosts(ctx, map[string]bool{}); err != nil || len(vigilHosts(t, st)) != 1 {
		t.Errorf("drop hosts %v", err)
	}
	// No scan setting can take a Vigil network's ID.
	bad := Target{ID: target, Name: "x", Networks: []string{"192.0.2.0/24"}}
	if err := bad.Validate(); err == nil {
		t.Error("a network took a Vigil ID")
	}
	if _, err := st.DropVigilNetwork(ctx, "abc"); !errors.Is(err, ErrNotFound) {
		t.Errorf("drop not vigil %v", err)
	}
	if n, err := st.DropVigilNetwork(ctx, target); err != nil || n != 1 || len(vigilHosts(t, st)) != 0 {
		t.Errorf("drop vigil %d %v", n, err)
	}
	if _, err := st.DropVigilNetwork(ctx, target); !errors.Is(err, ErrNotFound) {
		t.Errorf("drop again %v", err)
	}
}

// Results of scans with no network name, and of other networks, are kept
// apart; events that are not Vigil's are left out.
func TestImportVigilNetworks(t *testing.T) {
	ctx := context.Background()
	st := NewStore(endpoint.NewMemoryDocs(), "sig")
	at := time.Now().UTC().Truncate(time.Second)
	a := vigilEvents(t, at, "s1")
	b := vigilEvents(t, at, "s2")
	for i := range b {
		b[i].Fields["scan_network"] = ""
	}
	other := ingest.Event{Model: "Vulnerabilities", Fields: map[string]any{"sourcetype": Sourcetype, "dest": "x", "category": "open_port"}}
	if err := st.ImportVigil(ctx, append(append(a, b...), other), nil); err != nil {
		t.Fatal(err)
	}
	hs, _ := st.Hosts(ctx)
	nets := map[string]int{}
	for _, h := range hs {
		nets[h.TargetName]++
	}
	if len(hs) != 4 || nets["Office LAN"] != 2 || nets[VigilNoNetwork] != 2 || VigilTarget("office lan ") != VigilTarget("Office LAN") {
		t.Errorf("%v", nets)
	}
	// With Signalith's own KEV and EPSS copies (empty here) too.
	x := &Exploits{}
	if err := st.ImportVigil(ctx, a, x); err != nil {
		t.Fatal(err)
	}
}

// vigilCopy is ev with the given fields changed.
func vigilCopy(ev ingest.Event, set map[string]any) ingest.Event {
	f := make(map[string]any, len(ev.Fields))
	for k, v := range ev.Fields {
		f[k] = v
	}
	for k, v := range set {
		f[k] = v
	}
	ev.Fields = f
	return ev
}

func setLimit(t *testing.T, p *int, v int) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestImportVigilLimits(t *testing.T) {
	ctx := context.Background()
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	finding := vigilEvents(t, at, "s1")[3] // no CVE: its key is signature_id
	hostCount := func(st *Store, network string) int {
		n := 0
		hs, _ := st.Hosts(ctx)
		for _, h := range hs {
			if network == "" || h.TargetName == network {
				n++
			}
		}
		return n
	}
	hosts := func(network string, n int) []ingest.Event {
		var out []ingest.Event
		for i := range n {
			out = append(out, vigilCopy(finding, map[string]any{"scan_network": network, "dest_ip": "192.0.2." + strconv.Itoa(i+1), "dest": "192.0.2." + strconv.Itoa(i+1)}))
		}
		return out
	}

	t.Run("hosts in a network", func(t *testing.T) {
		setLimit(t, &maxVigilNetworkHosts, 3)
		st := NewStore(endpoint.NewMemoryDocs(), "sig")
		evs := hosts("A", 5)
		// Over two batches of the same scan, as a big scan comes.
		if err := st.ImportVigil(ctx, evs[:2], nil); err != nil {
			t.Fatal(err)
		}
		err := st.ImportVigil(ctx, evs[2:], nil)
		if err == nil || !strings.Contains(err.Error(), "2 hosts") {
			t.Errorf("err %v", err)
		}
		if n := hostCount(st, "A"); n != 3 {
			t.Errorf("%d hosts kept", n)
		}
	})

	t.Run("hosts in all", func(t *testing.T) {
		setLimit(t, &maxVigilHosts, 4)
		st := NewStore(endpoint.NewMemoryDocs(), "sig")
		if err := st.ImportVigil(ctx, hosts("A", 3), nil); err != nil {
			t.Fatal(err)
		}
		if err := st.ImportVigil(ctx, hosts("B", 3), nil); err == nil {
			t.Error("no error past the limit")
		}
		if a, b := hostCount(st, "A"), hostCount(st, "B"); a != 3 || b != 1 {
			t.Errorf("kept %d and %d hosts", a, b)
		}
		// A newer scan of A replaces its hosts, so it may keep as many.
		if err := st.ImportVigil(ctx, vigilScan(hosts("A", 3), at.Add(time.Minute)), nil); err != nil {
			t.Error(err)
		}
	})

	t.Run("ports and findings", func(t *testing.T) {
		setLimit(t, &maxVigilServices, 2)
		setLimit(t, &maxVigilVulnsPerPort, 3)
		setLimit(t, &maxVigilVulnsPerHost, 4)
		st := NewStore(endpoint.NewMemoryDocs(), "sig")
		var evs []ingest.Event
		for port := 1; port <= 3; port++ {
			for i := range 4 {
				evs = append(evs, vigilCopy(finding, map[string]any{"dest_port": int64(port), "signature_id": "check-" + strconv.Itoa(port) + "-" + strconv.Itoa(i)}))
			}
		}
		err := st.ImportVigil(ctx, evs, nil)
		// Port 1 keeps 3 (its limit) and port 2 the 1 left of the host's
		// 4; port 3, past the ports limit, leaves out its 4 events.
		if err == nil || !strings.Contains(err.Error(), "4 open ports") || !strings.Contains(err.Error(), "4 findings") {
			t.Errorf("err %v", err)
		}
		h := vigilHosts(t, st)["192.0.2.20"]
		if h == nil || len(h.Services) != 2 || len(h.Services[0].Vulns) != 3 || len(h.Services[1].Vulns) != 1 {
			t.Fatalf("%+v", h)
		}
		// Seeing a kept finding again replaces it, past the limit or not.
		if err := st.ImportVigil(ctx, evs[:1], nil); err != nil {
			t.Error(err)
		}
	})
}

// vigilScan is evs as a later scan, at.
func vigilScan(evs []ingest.Event, at time.Time) []ingest.Event {
	out := make([]ingest.Event, len(evs))
	for i, ev := range evs {
		ev = vigilCopy(ev, map[string]any{"scan_id": "later"})
		ev.Time = at
		out[i] = ev
	}
	return out
}

func TestImportVigilFutureScan(t *testing.T) {
	ctx := context.Background()
	st := NewStore(endpoint.NewMemoryDocs(), "sig")
	now := time.Now().UTC().Truncate(time.Second)
	st.Now = func() time.Time { return now }
	// A scan stamped years ahead, from a wrong clock, counts as now ...
	if err := st.ImportVigil(ctx, vigilEvents(t, now.AddDate(4, 0, 0), "future"), nil); err != nil {
		t.Fatal(err)
	}
	for _, h := range vigilHosts(t, st) {
		if !h.LastSeen.Equal(now) {
			t.Fatalf("kept the time %v, not now", h.LastSeen)
		}
	}
	// ... so a real scan after it replaces it.
	now = now.Add(time.Minute)
	later := vigilEvents(t, now.Add(-time.Second), "real")
	later = later[2:] // only 192.0.2.20
	if err := st.ImportVigil(ctx, later, nil); err != nil {
		t.Fatal(err)
	}
	hs := vigilHosts(t, st)
	if len(hs) != 1 || hs["192.0.2.20"] == nil || hs["192.0.2.20"].ScanID != "real" {
		t.Errorf("hosts after the real scan: %v", hs)
	}
}
