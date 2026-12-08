// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package vulnscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// Vigil (github.com/jrsamsanchez/vigil) scans on its own and sends its
// results to the HEC intake (see ingest.ParseVigil). They are events of
// the Vulnerabilities data model, so the searches, dashboards and
// detections read them as they read Signalith's own scans; ImportVigil
// also keeps them as hosts, so the Vulnerabilities page lists them next
// to the hosts of Signalith's networks. Each network Vigil names
// (--network, scan_network) is one network on the page, under
// VigilTarget, which no scan setting can use.

// VigilTargetPrefix starts the ID of a network Vigil scanned.
const VigilTargetPrefix = "vigil-"

// IsVigilTarget reports whether a network ID is one Vigil scanned.
func IsVigilTarget(id string) bool { return strings.HasPrefix(id, VigilTargetPrefix) }

// VigilTarget is the ID of the network Vigil names network.
func VigilTarget(network string) string {
	return VigilTargetPrefix + hashID("vigil", strings.ToLower(strings.TrimSpace(network)))[:16]
}

// VigilNoNetwork names the results of Vigil scans run without --network.
const VigilNoNetwork = "Vigil scans"

// Limits of what ImportVigil keeps, so a scanner's token cannot fill the
// index: networks, open ports and findings on one host.
const (
	maxVigilNetworks     = 200
	maxVigilServices     = 2000
	maxVigilVulnsPerPort = 1000
	vigilRetries         = 3
)

// ImportVigil keeps Vigil's results, from one HEC batch, as hosts. A
// scan's results may come in many batches: each carries the scan's time,
// and a batch from a newer scan of a network replaces the hosts the older
// one found there, while one from an older scan is left out. exploits,
// when not nil, ranks the CVEs by Signalith's own KEV and EPSS copies,
// as the hosts of its own scans are.
func (s *Store) ImportVigil(ctx context.Context, events []ingest.Event, exploits *Exploits) error {
	byNet := map[string][]ingest.Event{}
	var order []string
	for _, ev := range events {
		if !ingest.IsVigilEvent(&ev) {
			continue
		}
		n, _ := ev.Fields["scan_network"].(string)
		if n == "" {
			n = VigilNoNetwork
		}
		if _, ok := byNet[n]; !ok {
			order = append(order, n)
		}
		byNet[n] = append(byNet[n], ev)
	}
	var errs []error
	for _, n := range order {
		var err error
		for range vigilRetries {
			if err = s.importVigilNetwork(ctx, n, byNet[n], exploits); !errors.Is(err, store.ErrConflict) {
				break
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("network %q: %w", n, err))
		}
	}
	return errors.Join(errs...)
}

// errVigilNetworks is returned for a network past maxVigilNetworks.
var errVigilNetworks = fmt.Errorf("Vigil has sent results for %d networks already; remove some on the Vulnerabilities page", maxVigilNetworks)

func (s *Store) importVigilNetwork(ctx context.Context, network string, events []ingest.Event, exploits *Exploits) error {
	target := VigilTarget(network)
	docs, err := s.hostDocs(ctx, target)
	if err != nil {
		return err
	}
	if len(docs) == 0 {
		n, err := s.vigilNetworks(ctx)
		if err != nil {
			return err
		}
		if n >= maxVigilNetworks {
			return errVigilNetworks
		}
	}
	var at time.Time
	for _, ev := range events {
		if ev.Time.After(at) {
			at = ev.Time
		}
	}
	at = at.UTC()
	type kept struct {
		doc  store.Doc
		host Host
	}
	old := map[string]kept{}
	var latest time.Time
	for _, d := range docs {
		var h Host
		if json.Unmarshal(d.Source, &h) == nil && h.ID != "" {
			old[h.ID] = kept{d, h}
			if h.LastSeen.After(latest) {
				latest = h.LastSeen
			}
		}
	}
	if at.Before(latest) {
		// From a scan older than the one already kept.
		return nil
	}
	hosts := map[string]*Host{}
	var ids []string
	for _, ev := range events {
		f := ev.Fields
		addr, _ := f["dest_ip"].(string)
		dest, _ := f["dest"].(string)
		if addr == "" {
			addr = dest
		}
		if addr == "" {
			continue
		}
		scanID, _ := f["scan_id"].(string)
		id := HostID(target, addr)
		h := hosts[id]
		if h == nil {
			h = &Host{ID: id, TargetID: target, TargetName: network, Address: addr, ScanID: scanID, FirstSeen: at, LastSeen: at, Services: []HostService{}}
			if dest != addr {
				h.Hostname = dest
			}
			if k, ok := old[id]; ok {
				if !k.host.FirstSeen.IsZero() {
					h.FirstSeen = k.host.FirstSeen
				}
				if k.host.ScanID == scanID && k.host.LastSeen.Equal(at) {
					// More of the same scan: add to what came before.
					h.Services = k.host.Services
				}
			}
			hosts[id] = h
			ids = append(ids, id)
		}
		addVigilEvent(h, f)
	}
	list := make([]*Host, 0, len(ids))
	for _, id := range ids {
		list = append(list, hosts[id])
	}
	if exploits != nil {
		exploits.Apply(list)
	} else {
		for _, h := range list {
			for i := range h.Services {
				SortVulns(h.Services[i].Vulns)
			}
		}
		Recount(list)
	}
	for _, h := range list {
		doc := hostDoc{kindHost, h}
		if k, ok := old[h.ID]; ok {
			if _, err := s.Docs.PutIf(ctx, s.Index, k.doc.ID, doc, k.doc.Version, false); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			delete(old, h.ID)
			continue
		}
		if _, err := s.Docs.Create(ctx, s.Index, hostDocID(h.ID), doc, false); err != nil {
			if errors.Is(err, store.ErrExists) {
				// Another batch of the scan saved it first: read again.
				return store.ErrConflict
			}
			return err
		}
	}
	// Hosts an older scan found that this one has not (yet) are gone.
	for _, k := range old {
		if k.host.LastSeen.Before(at) {
			if err := s.Docs.DeleteIf(ctx, s.Index, k.doc.ID, k.doc.Version, false); err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrConflict) {
				return err
			}
		}
	}
	return nil
}

// vigilNetworks counts the networks Vigil's results are kept under.
func (s *Store) vigilNetworks(ctx context.Context) (int, error) {
	docs, err := s.hostDocs(ctx, "")
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, d := range docs {
		var h struct {
			TargetID string `json:"target_id"`
		}
		if json.Unmarshal(d.Source, &h) == nil && IsVigilTarget(h.TargetID) {
			seen[h.TargetID] = true
		}
	}
	return len(seen), nil
}

// addVigilEvent adds one Vigil event's open port or finding to its host.
func addVigilEvent(h *Host, f map[string]any) {
	port := 0
	if p, ok := f["dest_port"].(int64); ok {
		port = int(p)
	}
	transport, _ := f["transport"].(string)
	if transport == "" && port > 0 {
		transport = "tcp"
	}
	svc := -1
	for i := range h.Services {
		if h.Services[i].Port == port && h.Services[i].Transport == transport {
			svc = i
			break
		}
	}
	if svc < 0 {
		if len(h.Services) >= maxVigilServices {
			return
		}
		h.Services = append(h.Services, HostService{Service: Service{Port: port, Transport: transport}})
		svc = len(h.Services) - 1
	}
	hs := &h.Services[svc]
	product, _ := f["product"].(string)
	version, _ := f["product_version"].(string)
	cpe, _ := f["cpe"].(string)
	if hs.Product == "" && product != "" {
		hs.Product, hs.Version = product, version
	}
	if cpe != "" && len(hs.CPEs) == 0 {
		hs.CPEs = []string{cpe}
	}
	if f["category"] != "vulnerability" || len(hs.Vulns) >= maxVigilVulnsPerPort {
		return
	}
	v := Vuln{Source: ingest.VigilSource, CPE: cpe}
	v.CVE, _ = f["cve"].(string)
	v.Name, _ = f["signature"].(string)
	v.Solution, _ = f["solution"].(string)
	v.CVSS, _ = f["cvss"].(float64)
	v.Severity, _ = f["severity"].(string)
	switch v.Severity {
	case "critical", "high", "medium", "low":
	default:
		v.Severity = "low"
	}
	v.KEV = f["known_exploited"] == "true"
	if v.KEV {
		v.Ransomware = f["known_ransomware"] == "true"
		v.KEVDue, _ = f["kev_due"].(string)
	}
	v.EPSS, _ = f["epss"].(float64)
	v.EPSSPercentile, _ = f["epss_percentile"].(float64)
	if f["vuln_confidence"] == ConfidenceVersionOnly {
		v.Distro, _ = f["vuln_distro"].(string)
		if v.Distro == "" {
			v.Distro = "a distribution"
		}
	}
	if v.CVE == "" {
		v.Check, _ = f["signature_id"].(string)
		if v.Check == "" {
			v.Check = "vigil:" + hashID(v.Name)[:12]
		}
	}
	for i := range hs.Vulns {
		if hs.Vulns[i].Key() == v.Key() {
			hs.Vulns[i] = v
			return
		}
	}
	hs.Vulns = append(hs.Vulns, v)
}

// DropVigilNetwork deletes the hosts of a network Vigil scanned, and
// returns how many there were. Their events stay, as events do.
func (s *Store) DropVigilNetwork(ctx context.Context, id string) (int, error) {
	if !IsVigilTarget(id) {
		return 0, ErrNotFound
	}
	docs, err := s.hostDocs(ctx, id)
	if err != nil {
		return 0, err
	}
	if len(docs) == 0 {
		return 0, ErrNotFound
	}
	n := 0
	for _, d := range docs {
		if err := s.Docs.DeleteIf(ctx, s.Index, d.ID, d.Version, false); err != nil && !errors.Is(err, store.ErrNotFound) {
			return n, err
		}
		n++
	}
	return n, nil
}
