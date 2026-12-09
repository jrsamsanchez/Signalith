// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Vigil (github.com/jrsamsanchez/vigil), an open source vulnerability
// scanner, sends its results to the HEC intake as JSON events of
// sourcetype vigil:scan, one per open port and one per finding, with the
// field names of the Vulnerabilities data model.
//
// A Vulnerabilities event raises the vulnerability detections and fills
// the Vulnerabilities page, so it is believed only from a token made for
// Vigil (purpose vigil): an ordinary HEC token is given to all kinds of
// senders, and any of them could otherwise plant findings. vigil:scan
// events from any other token are Other events, as unknown sourcetypes
// are. Only the fields below are kept, each checked; anything else the
// event holds is left out.

// vigilImportTimeout bounds how long one HEC batch's Vigil results may
// take to keep, once the sender is no longer waiting for them.
const vigilImportTimeout = time.Minute

const (
	// VigilSourcetype is the sourcetype of Vigil's events.
	VigilSourcetype = "vigil:scan"
	// VigilVendorProduct is their vendor_product.
	VigilVendorProduct = "Vigil scan"
	// VigilSource is their vuln_source.
	VigilSource = "vigil"
	// PurposeVigil is the agent token purpose whose Vigil events are
	// filed under Vulnerabilities (agenttokens.PurposeVigil).
	PurposeVigil = "vigil"
	// VulnerabilitiesModel is the data model of scan results.
	VulnerabilitiesModel = "Vulnerabilities"
)

// Limits of a Vigil event's values, in bytes.
const (
	vigilShort = 256 // names, versions, IDs
	vigilLong  = 500 // signature, solution, evidence
)

var (
	vigilCVE  = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)
	vigilDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	// vigilID is a scan or signature ID: printable, no spaces.
	vigilID = regexp.MustCompile(`^[A-Za-z0-9._:/@-]{1,256}$`)
)

// vigilSeverity maps Vigil's severities to the data model's.
var vigilSeverity = map[string]string{
	"critical": "critical", "high": "high", "medium": "medium", "low": "low",
	"info": "informational", "informational": "informational",
}

// IsVigilEvent reports whether an event is a Vigil result filed under
// Vulnerabilities.
func IsVigilEvent(ev *Event) bool {
	if ev.Model != VulnerabilitiesModel {
		return false
	}
	st, _ := ev.Fields["sourcetype"].(string)
	return st == VigilSourcetype
}

// ParseVigil reads one Vigil event (the event object of a HEC event). ok
// is false when it is not one (no category Signalith knows, or no host):
// it is then an Other event.
func ParseVigil(r map[string]any) (ev Event, ok bool) {
	cat := str(r, "category")
	if cat != "open_port" && cat != "vulnerability" {
		return Event{}, false
	}
	dest := vigilText(r, "dest", maxHostLen)
	ip := ""
	if a, err := netip.ParseAddr(strings.TrimSpace(str(r, "dest_ip"))); err == nil {
		ip = a.Unmap().String()
	}
	if dest == "" {
		dest = ip
	}
	if dest == "" {
		return Event{}, false
	}
	f := map[string]any{
		"sourcetype": VigilSourcetype, "vendor_product": VigilVendorProduct, "vuln_source": VigilSource,
		"category": cat, "dest": dest,
	}
	if ip != "" {
		f["dest_ip"] = ip
	}
	if p, ok := intOf(r["dest_port"]); ok && p > 0 && p <= 65535 {
		f["dest_port"] = p
	}
	switch t := strings.ToLower(str(r, "transport")); t {
	case "tcp", "udp":
		f["transport"] = t
	}
	for _, k := range []string{"product", "product_version", "scan_network", "vuln_distro", "scanner"} {
		if v := vigilText(r, k, vigilShort); v != "" {
			f[k] = v
		}
	}
	if c := vigilText(r, "cpe", vigilShort); strings.HasPrefix(c, "cpe:2.3:") || strings.HasPrefix(c, "cpe:/") {
		f["cpe"] = c
	}
	for _, k := range []string{"scan_id", "signature_id"} {
		if v := str(r, k); vigilID.MatchString(v) {
			f[k] = v
		}
	}
	for _, k := range []string{"signature", "solution", "evidence"} {
		if v := vigilText(r, k, vigilLong); v != "" {
			f[k] = v
		}
	}
	sev := vigilSeverity[strings.ToLower(str(r, "severity"))]
	if cat == "open_port" {
		sev = "informational"
	} else if sev == "" || sev == "informational" {
		// A finding with no severity Signalith knows counts as low, so it
		// is not taken for an open port.
		sev = "low"
	}
	f["severity"] = sev
	if cat == "vulnerability" {
		if c := strings.ToUpper(strings.TrimSpace(str(r, "cve"))); vigilCVE.MatchString(c) {
			f["cve"] = c
			// Built here, never taken from the event: the page links it.
			f["url"] = "https://nvd.nist.gov/vuln/detail/" + c
		}
		if v, ok := vigilRange(r, "cvss", 10); ok && v > 0 {
			f["cvss"] = v
		}
		kev := vigilBool(r, "known_exploited")
		f["known_exploited"] = strconv.FormatBool(kev)
		if kev {
			f["known_ransomware"] = strconv.FormatBool(vigilBool(r, "known_ransomware"))
			if d := str(r, "kev_due"); vigilDate.MatchString(d) {
				f["kev_due"] = d
			}
		}
		if v, ok := vigilRange(r, "epss", 1); ok && v > 0 {
			f["epss"] = v
			if p, ok := vigilRange(r, "epss_percentile", 1); ok {
				f["epss_percentile"] = p
			}
		}
		switch c := str(r, "vuln_confidence"); c {
		case "version_only", "package":
			f["vuln_confidence"] = c
		}
		if v, ok := vigilRange(r, "risk_score", 100); ok {
			f["risk_score"] = v
		}
	}
	if _, ok := f["vuln_confidence"]; !ok {
		delete(f, "vuln_distro")
	}
	if s, _ := f["signature"].(string); s != "" {
		f["message"] = s
	} else if cat == "open_port" {
		f["message"] = "Open port"
	} else if c, _ := f["cve"].(string); c != "" {
		f["message"] = c
	} else {
		f["message"] = "Vigil finding"
	}
	return Event{Model: VulnerabilitiesModel, Fields: f}, true
}

// vigilText is a string value, trimmed and cut to n bytes.
func vigilText(r map[string]any, k string, n int) string {
	v, ok := r[k].(string)
	if !ok {
		return ""
	}
	return truncateUTF8(CapValue(v), n)
}

// vigilRange is a number from 0 to max.
func vigilRange(r map[string]any, k string, max float64) (float64, bool) {
	v, ok := floatOf(r[k])
	if !ok || math.IsNaN(v) || v < 0 || v > max {
		return 0, false
	}
	return v, true
}

// vigilBool reads true and false, as Vigil's strings or as JSON's.
func vigilBool(r map[string]any, k string) bool {
	switch v := r[k].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return false
}
