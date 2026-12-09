// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// vigilScan is a scan's results as Vigil sends them (testdata/vigil),
// dated at.
func vigilScan(t *testing.T, at time.Time) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "vigil", "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(b), `"time":1765000000.5`, `"time":`+itoa(at.Unix())))
}

func vigilCtx(purpose string) context.Context {
	return WithOrigin(context.Background(), Origin{Intake: IntakeHEC, TokenID: "tok1", TokenName: "Vigil", Purpose: purpose})
}

func TestIngestVigil(t *testing.T) {
	b := &countingBulk{keep: true}
	var got []Event
	p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now },
		VigilResults: func(_ context.Context, evs []Event) { got = append(got, evs...) }}
	at := now.Add(-time.Hour).Truncate(time.Second)
	res, err := p.IngestHEC(vigilCtx(PurposeVigil), vigilScan(t, at))
	if err != nil || res.Indexed != 4 || len(b.docs) != 4 {
		t.Fatalf("%+v %v %d", res, err, len(b.docs))
	}
	port, kevless, kev, check := b.docs[0].Doc, b.docs[1].Doc, b.docs[2].Doc, b.docs[3].Doc
	for i, d := range b.docs {
		if d.Doc["datamodel"] != "Vulnerabilities" || d.Doc["sourcetype"] != VigilSourcetype || d.Doc["vuln_source"] != "vigil" ||
			d.Doc["vendor_product"] != VigilVendorProduct || d.Doc["scan_network"] != "Office LAN" || d.Doc["host"] != "vigil-box" ||
			d.Doc[TokenPurposeField] != PurposeVigil {
			t.Errorf("event %d: %v", i, d.Doc)
		}
		if ts, _ := d.Doc["@timestamp"].(string); !strings.HasPrefix(ts, at.UTC().Format("2006-01-02T15:04:05")) {
			t.Errorf("event %d time %v, want %v", i, d.Doc["@timestamp"], at)
		}
	}
	if port["category"] != "open_port" || port["severity"] != "informational" || port["dest"] != "web-01.corp.example" ||
		port["dest_ip"] != "192.0.2.15" || num(port["dest_port"]) != 22 || port["cpe"] == nil || port["cve"] != nil {
		t.Errorf("port %v", port)
	}
	// The fields the vulnerability detections and the page rank by.
	if kevless["category"] != "vulnerability" || kevless["cve"] != "CVE-2023-38408" || num(kevless["cvss"]) != 9.8 ||
		kevless["known_exploited"] != "false" || num(kevless["epss"]) != 0.32 || kevless["vuln_confidence"] != "version_only" ||
		kevless["vuln_distro"] != "Ubuntu" || kevless["severity"] != "critical" || num(kevless["risk_score"]) != 72.5 {
		t.Errorf("version_only %v", kevless)
	}
	if kev["known_exploited"] != "true" || kev["known_ransomware"] != "true" || kev["kev_due"] != "2021-11-17" ||
		kev["url"] != "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" || kev["vuln_confidence"] != nil {
		t.Errorf("kev %v", kev)
	}
	if check["cve"] != nil || check["signature_id"] != "192.0.2.20:23:vigil-telnet" || check["message"] != "Telnet service exposed" {
		t.Errorf("check %v", check)
	}
	if len(got) != 4 || !IsVigilEvent(&got[0]) {
		t.Errorf("results for the page: %d", len(got))
	}
}

// From any other token, Vigil's events are Other events: they neither
// fill the Vulnerabilities page nor raise its detections.
func TestIngestVigilOtherToken(t *testing.T) {
	for _, purpose := range []string{"", "otel"} {
		b := &countingBulk{keep: true}
		called := false
		p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now },
			VigilResults: func(context.Context, []Event) { called = true }}
		if _, err := p.IngestHEC(vigilCtx(purpose), vigilScan(t, now.Add(-time.Hour))); err != nil {
			t.Fatal(err)
		}
		for _, d := range b.docs {
			if d.Doc["datamodel"] != "Other" || d.Doc["sourcetype"] != VigilSourcetype {
				t.Errorf("purpose %q: %v", purpose, d.Doc)
			}
		}
		if called {
			t.Errorf("purpose %q: results went to the page", purpose)
		}
	}
	// A Vigil token's events of another sourcetype are not Vigil's either.
	b := &countingBulk{keep: true}
	p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now }}
	body := `{"sourcetype":"myapp","event":{"category":"vulnerability","dest":"h","cve":"CVE-2024-0001","cvss":10}}`
	if _, err := p.IngestHEC(vigilCtx(PurposeVigil), []byte(body)); err != nil || b.docs[0].Doc["datamodel"] != "Other" {
		t.Errorf("%v %v", err, b.docs)
	}
}

// Only the checked fields are kept: values out of range, links the
// sender chose and fields Vigil does not send are left out.
func TestParseVigilChecks(t *testing.T) {
	dec := func(s string) map[string]any {
		d := json.NewDecoder(strings.NewReader(s))
		d.UseNumber()
		var m map[string]any
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	ev, ok := ParseVigil(dec(`{"category":"vulnerability","dest":"h1","dest_ip":"not an ip","dest_port":70000,
		"transport":"icmp","cve":"CVE-2024-1; drop","cvss":11,"epss":-1,"epss_percentile":2,"risk_score":101,
		"url":"https://evil.example/","known_exploited":"yes","kev_due":"soon","vuln_confidence":"certain",
		"vuln_distro":"Ubuntu","severity":"catastrophic","cpe":"javascript:alert(1)","scan_id":"a b",
		"datamodel":"Risk","signalith_intake":"scanner","vendor_product":"Signalith Nmap scan","vuln_source":"nmap",
		"signature":"` + strings.Repeat("x", 900) + `"}`))
	if !ok {
		t.Fatal("not read")
	}
	f := ev.Fields
	for _, k := range []string{"dest_ip", "dest_port", "transport", "cve", "url", "cvss", "epss", "epss_percentile", "risk_score",
		"kev_due", "vuln_confidence", "vuln_distro", "cpe", "scan_id", "datamodel", "signalith_intake"} {
		if v, has := f[k]; has {
			t.Errorf("%s = %v kept", k, v)
		}
	}
	if f["known_exploited"] != "false" || f["severity"] != "low" || f["vendor_product"] != VigilVendorProduct || f["vuln_source"] != "vigil" ||
		len(f["signature"].(string)) != vigilLong || ev.Model != "Vulnerabilities" {
		t.Errorf("%v", f)
	}
	// An IPv6 address, mapped IPv4 and a CPE are kept.
	ev, _ = ParseVigil(dec(`{"category":"open_port","dest_ip":"::ffff:192.0.2.9","dest_port":"8080","transport":"TCP","cpe":"cpe:/a:x:y:1"}`))
	if ev.Fields["dest"] != "192.0.2.9" || ev.Fields["dest_ip"] != "192.0.2.9" || num(ev.Fields["dest_port"]) != 8080 || ev.Fields["transport"] != "tcp" || ev.Fields["cpe"] != "cpe:/a:x:y:1" {
		t.Errorf("%v", ev.Fields)
	}
	// Not a Vigil result: no category Signalith knows, or no host.
	for _, s := range []string{`{"category":"other","dest":"h"}`, `{"category":"open_port"}`, `{"dest":"h"}`} {
		if _, ok := ParseVigil(dec(s)); ok {
			t.Errorf("%s read", s)
		}
	}
}

func num(v any) float64 {
	f, _ := floatOf(v)
	return f
}

func FuzzVigil(f *testing.F) {
	b, err := os.ReadFile(filepath.Join("testdata", "vigil", "scan.json"))
	if err != nil {
		f.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line != "" {
			f.Add([]byte(line))
		}
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		p := &Pipeline{Store: &countingBulk{keep: true}, Prefix: "sig", Now: func() time.Time { return now },
			VigilResults: func(_ context.Context, evs []Event) {
				for _, ev := range evs {
					if ev.Fields["vuln_source"] != "vigil" || ev.Fields["vendor_product"] != VigilVendorProduct {
						t.Fatalf("%v", ev.Fields)
					}
					if c, ok := ev.Fields["cvss"].(float64); ok && (c < 0 || c > 10) {
						t.Fatalf("cvss %v", c)
					}
				}
			}}
		_, _ = p.IngestHEC(vigilCtx(PurposeVigil), body)
	})
}
