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
// index or make the page's host documents huge: networks, hosts in one
// network and in all, and open ports and findings on one host. Events
// past a limit are still stored and searchable; only the page leaves them
// out.
var (
	maxVigilNetworks     = 200
	maxVigilHosts        = 20000
	maxVigilNetworkHosts = 4096
	maxVigilServices     = 1000
	maxVigilVulnsPerPort = 1000
	maxVigilVulnsPerHost = 5000
)

const vigilRetries = 3

// vigilLimits counts what one batch left out for a limit.
type vigilLimits struct{ hosts, services, vulns int }

func (l vigilLimits) err() error {
	if l == (vigilLimits{}) {
		return nil
	}
	return fmt.Errorf("Vigil sent more than the Vulnerabilities page keeps, so %d hosts, %d open ports and %d findings were left off it (they are stored as events)", l.hosts, l.services, l.vulns)
}

// ImportVigil keeps Vigil's results, from one HEC batch, as hosts. A
// scan's results may come in many batches: each carries the scan's time,
// and a batch from a newer scan of a network replaces the hosts the older
// one found there, while one from an older scan is left out. exploits,
// when not nil, ranks the CVEs by Signalith's own KEV and EPSS copies,
// as the hosts of its own scans are.
func (s *Store) ImportVigil(ctx context.Context, events []ingest.Event, exploits *Exploits) error {
	byNet := map[string][]ingest.Event{}
	var order []string
	now := s.now().UTC()
	for _, ev := range events {
		if !ingest.IsVigilEvent(&ev) {
			continue
		}
		// A scan's time decides which scan of a network is the newest, so
		// one from the future (a wrong clock) would hide every real scan
		// after it: such a scan counts as received now.
		if ev.Time.IsZero() || ev.Time.After(now) {
			ev.Time = now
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
	var left vigilLimits
	for _, n := range order {
		var err error
		var l vigilLimits
		for range vigilRetries {
			if l, err = s.importVigilNetwork(ctx, n, byNet[n], exploits); !errors.Is(err, store.ErrConflict) {
				break
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("network %q: %w", n, err))
		}
		left.hosts += l.hosts
		left.services += l.services
		left.vulns += l.vulns
	}
	return errors.Join(append(errs, left.err())...)
}

// errVigilNetworks is returned for a network past maxVigilNetworks.
var errVigilNetworks = fmt.Errorf("Vigil has sent results for %d networks already; remove some on the Vulnerabilities page", maxVigilNetworks)

func (s *Store) importVigilNetwork(ctx context.Context, network string, events []ingest.Event, exploits *Exploits) (vigilLimits, error) {
	var left vigilLimits
	target := VigilTarget(network)
	docs, err := s.hostDocs(ctx, target)
	if err != nil {
		return left, err
	}
	// Hosts kept under the other networks Vigil scanned, read when this
	// batch first adds a host: -1 until then.
	others := -1
	if len(docs) == 0 {
		nets, hosts, err := s.vigilNetworks(ctx, target)
		if err != nil {
			return left, err
		}
		if nets >= maxVigilNetworks {
			return left, errVigilNetworks
		}
		others = hosts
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
		return left, nil
	}
	// The hosts of this scan kept by earlier batches stay: they count
	// toward the network's limit with the ones this batch brings.
	same := 0
	for _, k := range old {
		if !k.host.LastSeen.Before(at) {
			same++
		}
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
			k, known := old[id]
			if !known || k.host.LastSeen.Before(at) {
				// A host not yet counted for this scan.
				if others < 0 {
					if _, others, err = s.vigilNetworks(ctx, target); err != nil {
						return left, err
					}
				}
				if same >= maxVigilNetworkHosts || others+same >= maxVigilHosts {
					left.hosts++
					continue
				}
				same++
			}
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
		addVigilEvent(h, f, &left)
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
				return left, err
			}
			delete(old, h.ID)
			continue
		}
		if _, err := s.Docs.Create(ctx, s.Index, hostDocID(h.ID), doc, false); err != nil {
			if errors.Is(err, store.ErrExists) {
				// Another batch of the scan saved it first: read again.
				return left, store.ErrConflict
			}
			return left, err
		}
	}
	// Hosts an older scan found that this one has not (yet) are gone.
	for _, k := range old {
		if k.host.LastSeen.Before(at) {
			if err := s.Docs.DeleteIf(ctx, s.Index, k.doc.ID, k.doc.Version, false); err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrConflict) {
				return left, err
			}
		}
	}
	return left, nil
}

// vigilNetworks counts the networks Vigil's results are kept under, other
// than except, and the hosts kept under them.
func (s *Store) vigilNetworks(ctx context.Context, except string) (nets, hosts int, err error) {
	docs, err := s.hostDocs(ctx, "")
	if err != nil {
		return 0, 0, err
	}
	seen := map[string]bool{}
	for _, d := range docs {
		var h struct {
			TargetID string `json:"target_id"`
		}
		if json.Unmarshal(d.Source, &h) == nil && IsVigilTarget(h.TargetID) && h.TargetID != except {
			seen[h.TargetID] = true
			hosts++
		}
	}
	return len(seen), hosts, nil
}

// addVigilEvent adds one Vigil event's open port or finding to its host.
// What a limit leaves out is counted in left.
func addVigilEvent(h *Host, f map[string]any, left *vigilLimits) {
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
			left.services++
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
	if f["category"] != "vulnerability" {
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
	if len(hs.Vulns) >= maxVigilVulnsPerPort || hostVulns(h) >= maxVigilVulnsPerHost {
		left.vulns++
		return
	}
	hs.Vulns = append(hs.Vulns, v)
}

// hostVulns counts the findings on all of a host's ports.
func hostVulns(h *Host) int {
	n := 0
	for i := range h.Services {
		n += len(h.Services[i].Vulns)
	}
	return n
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
