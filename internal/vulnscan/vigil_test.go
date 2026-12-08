// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package vulnscan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
