// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package vulnscan

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
)

// Model is the data model scan results are written under.
const Model = "Vulnerabilities"

// Sourcetype marks events from Signalith's own scans.
const Sourcetype = "signalith:vulnscan"

// Event categories.
const (
	CategoryOpenPort      = "open_port"
	CategoryVulnerability = "vulnerability"
)

// Events turns a scan's hosts into events: one per open port, and one per
// CVE that applies to the software on it.
func Events(sc *Scan, scanner string, hosts []*Host, at time.Time) []ingest.Event {
	var out []ingest.Event
	product := "Signalith Nmap scan"
	if sc.Engine == EngineVigil {
		product = "Signalith Vigil scan"
	}
	for _, h := range hosts {
		dest := h.Hostname
		if dest == "" {
			dest = h.Address
		}
		for _, svc := range h.Services {
			base := map[string]any{
				"host": scanner, "sourcetype": Sourcetype, "vendor_product": product,
				"dest": dest, "dest_ip": h.Address, "dest_port": svc.Port, "transport": svc.Transport,
				"scan_id": sc.ID, "scan_network": sc.TargetName,
			}
			if svc.Name != "" {
				base["app"] = svc.Name
			}
			if p := strings.TrimSpace(svc.Product + " " + svc.Version); p != "" {
				base["product"] = svc.Product
				if svc.Version != "" {
					base["product_version"] = svc.Version
				}
			}
			if len(svc.CPEs) > 0 {
				base["cpe"] = svc.CPEs[0]
			}
			if svc.Port > 0 {
				port := copyFields(base)
				port["category"] = CategoryOpenPort
				port["severity"] = "informational"
				port["signature"] = openPortSignature(svc.Service)
				port["signature_id"] = svc.Transport + "/" + strconv.Itoa(svc.Port)
				out = append(out, ingest.Event{Time: at, Model: Model, Fields: port})
			} else {
				// A weakness of the host itself, not of one port.
				delete(base, "dest_port")
			}
			for _, v := range svc.Vulns {
				out = append(out, ingest.Event{Time: at, Model: Model, Fields: vulnFields(base, v)})
			}
		}
	}
	return out
}

// vulnFields are the fields of one vulnerability's event, on top of its
// host's and service's.
func vulnFields(base map[string]any, v Vuln) map[string]any {
	f := copyFields(base)
	f["category"] = CategoryVulnerability
	f["signature_id"] = v.Key()
	f["signature"] = vulnSignature(v)
	f["severity"] = v.Severity
	f["cvss"] = v.CVSS
	f["known_exploited"] = strconv.FormatBool(v.KEV)
	if v.KEV {
		f["known_ransomware"] = strconv.FormatBool(v.Ransomware)
		if v.KEVDue != "" {
			f["kev_due"] = v.KEVDue
		}
	}
	if v.EPSS > 0 || v.EPSSPercentile > 0 {
		f["epss"] = v.EPSS
		f["epss_percentile"] = v.EPSSPercentile
	}
	if v.CVE != "" {
		f["cve"] = v.CVE
		f["url"] = "https://nvd.nist.gov/vuln/detail/" + v.CVE
	}
	if v.CPE != "" {
		f["cpe"] = v.CPE
	}
	if v.Distro != "" {
		// Matched by version only, on a build the
		// distribution may have fixed (ASI-02).
		f["vuln_confidence"] = ConfidenceVersionOnly
		f["vuln_distro"] = v.Distro
	}
	switch v.Source {
	case SourceOpenVAS:
		f["vendor_product"] = "Signalith OpenVAS scan"
		f["vuln_source"] = SourceOpenVAS
		f["openvas_oid"] = v.OID
		if v.Solution != "" {
			f["solution"] = truncate(v.Solution, 500)
		}
	case SourceVigil:
		// A weakness one of Vigil's checks found, with no CVE.
		f["vuln_source"] = SourceVigil
		if v.Solution != "" {
			f["solution"] = truncate(v.Solution, 500)
		}
	case SourcePackage:
		// The installed version is older than the one the
		// distribution fixed it in (ASI-19).
		f["vendor_product"] = PackageVendorProduct
		f["vuln_source"] = SourcePackage
		f["vuln_confidence"] = ConfidencePackage
		f["vuln_distro"] = v.Ecosystem
		sol := "Upgrade " + fmt.Sprint(base["product"]) + " to " + v.Fixed + " or later"
		if v.Advisory != "" {
			sol += " (" + v.Advisory + ")"
		}
		f["solution"] = truncate(sol, 500)
	}
	return f
}

// PackageVendorProduct is the vendor_product of the events of CVEs found
// in installed packages.
const PackageVendorProduct = "Signalith package check"

// PackageEvents turns hosts' installed packages with CVEs (PackageCheck)
// into events, one per CVE, shaped as a scan's are. A package has no port:
// dest_port and transport are left out, and product and product_version
// are the source package and its installed version.
func PackageEvents(server string, hosts []*Host, at time.Time) []ingest.Event {
	var out []ingest.Event
	for _, h := range hosts {
		dest := h.Hostname
		if dest == "" {
			dest = h.Address
		}
		for _, svc := range h.Services {
			base := map[string]any{
				"host": server, "sourcetype": Sourcetype, "vendor_product": PackageVendorProduct,
				"dest": dest, "product": svc.Product, "product_version": svc.Version,
				"scan_id": h.ScanID, "scan_network": h.TargetName,
			}
			if h.Address != "" && h.Address != h.Hostname {
				base["dest_ip"] = h.Address
			}
			if h.EndpointID != "" {
				base["endpoint_id"] = h.EndpointID
			}
			for _, v := range svc.Vulns {
				out = append(out, ingest.Event{Time: at, Model: Model, Fields: vulnFields(base, v)})
			}
		}
	}
	return out
}

func openPortSignature(svc Service) string {
	what := svc.Name
	if svc.Product != "" {
		what = strings.TrimSpace(svc.Product + " " + svc.Version)
	}
	if what == "" {
		what = "unknown service"
	}
	return "Open port " + strconv.Itoa(svc.Port) + "/" + svc.Transport + ": " + what
}

func vulnSignature(v Vuln) string {
	if v.Source == SourceVigil && v.CVE == "" && v.Name != "" {
		return truncate(v.Name, 200)
	}
	if v.Source == SourceOpenVAS && v.Name != "" {
		if v.CVE != "" {
			return truncate(v.CVE+": "+v.Name, 200)
		}
		return truncate(v.Name, 200)
	}
	d := v.Description
	// The first sentence: a period inside a version number (2.4.49) does
	// not end it.
	if i := strings.Index(d, ". "); i > 0 && i < 160 {
		d = d[:i]
	}
	if i := strings.IndexByte(d, '\n'); i > 0 {
		d = d[:i]
	}
	d = strings.TrimSuffix(d, ".")
	d = truncate(d, 160)
	if d == "" {
		return v.CVE
	}
	return v.CVE + ": " + d
}

func copyFields(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+8)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// writeEvents writes a scan's events in batches.
func (s *Scanner) writeEvents(ctx context.Context, sc *Scan, hosts []*Host, at time.Time) error {
	evs := Events(sc, s.Server, hosts, at)
	if len(evs) > maxScanEvents {
		s.log().Warn("vulnerability scan found more than can be written as events; the Vulnerabilities page has them all", "scan", sc.ID, "events", len(evs), "written", maxScanEvents)
		evs = evs[:maxScanEvents]
	}
	ctx = ingest.WithOrigin(ctx, ingest.Origin{Intake: ingest.IntakeScanner})
	for i := 0; i < len(evs); i += eventBatch {
		res, err := s.Events.IngestEvents(ctx, evs[i:min(i+eventBatch, len(evs))])
		if err == nil {
			// Refused for now (a full disk, a full write queue): said, as
			// any other failed write is.
			err = res.RefusedForNow()
		}
		if err != nil {
			return err
		}
	}
	return nil
}
