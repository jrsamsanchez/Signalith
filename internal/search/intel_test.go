// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/intel"
	"github.com/jrsamsanchez/signalith/internal/query"
)

func intelStore(t *testing.T) *intel.Store {
	t.Helper()
	s := intel.NewStore(intel.NewMemory())
	err := s.Add(context.Background(), []intel.Indicator{
		{Type: intel.TypeIP, Value: "203.0.113.9", Source: "feodo", Weight: 2, Description: "Emotet C2"},
		{Type: intel.TypeIP, Value: "203.0.113.9", Source: intel.ManualSource, Weight: 1},
		{Type: intel.TypeCIDR, Value: "198.51.100.0/24", Source: "drop", Weight: 1},
		{Type: intel.TypeDomain, Value: "evil.example", Source: "urlhaus", Weight: 1},
		{Type: intel.TypeSHA256, Value: strings.Repeat("c", 64), Source: intel.ManualSource, Weight: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestThreatMatchCompilesToTermsFilters(t *testing.T) {
	e := &Engine{Opt: Options{DefaultEarliest: "-24h"}, Intel: intelStore(t)}
	q, _ := query.Parse(`datamodel=Network_Traffic | threatmatch src, dest, process_sha256 | head 5`)
	p, err := e.Compile(q)
	if err != nil {
		t.Fatal(err)
	}
	body := asJSON(p.Body)
	for _, want := range []string{
		`{"terms":{"src":["203.0.113.9"]}}`,
		`{"prefix":{"src":{"value":"198.51.100."}}}`,
		`{"terms":{"dest":["evil.example","evil.example.","EVIL.EXAMPLE","EVIL.EXAMPLE."]}}`,
		`{"regexp":{"dest":{"case_insensitive":true,"value":"evil\\.example"}}}`,
		`{"terms":{"process_sha256":["` + strings.Repeat("c", 64) + `","` + strings.Repeat("C", 64) + `"]}}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s:\n%s", want, body)
		}
	}
	if strings.Contains(body, `"src":["evil.example"]`) {
		t.Error("domains must not be matched against src")
	}
	if p.Body["size"] != 5 {
		t.Errorf("head after threatmatch should set size, got %v", p.Body["size"])
	}
	// threatmatch must come first: it is a filter.
	q, _ = query.Parse(`* | stats count by src | threatmatch`)
	if _, err := e.Compile(q); err == nil || !strings.Contains(err.Error(), "right after the search") {
		t.Errorf("late threatmatch = %v", err)
	}
	// No indicators: nothing matches, cheaply.
	empty := &Engine{Intel: intel.NewStore(intel.NewMemory())}
	q, _ = query.Parse(`* | threatmatch`)
	p, _ = empty.Compile(q)
	if !strings.Contains(asJSON(p.Body), `"must_not":[{"match_all":{}}]`) {
		t.Errorf("empty intel body = %s", asJSON(p.Body))
	}
	if _, err := (&Engine{}).Compile(q); err == nil {
		t.Error("threatmatch without intel should explain it is not available")
	}
}

func TestThreatMatchTermsAreBatched(t *testing.T) {
	s := intel.NewStore(intel.NewMemory())
	var inds []intel.Indicator
	for i := 0; i < 25000; i++ {
		inds = append(inds, intel.Indicator{Type: intel.TypeIP, Value: fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256), Source: "big"})
	}
	if err := s.Add(context.Background(), inds); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Intel: s}
	q, _ := query.Parse(`* | threatmatch src`)
	p, err := e.Compile(q)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(asJSON(p.Body), `{"terms":{"src":[`); n != 3 {
		t.Errorf("25000 values should be 3 terms clauses, got %d", n)
	}
}

func TestThreatMatchAnnotatesEvents(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":3},"hits":[
		{"_source":{"@timestamp":"2026-10-11T10:00:00Z","src":"203.0.113.9","dest":"web1","user":"oracle"}},
		{"_source":{"@timestamp":"2026-10-11T09:00:00Z","src":"10.0.0.5","dest":"198.51.100.20","host":"WS1","process_sha256":"` + strings.Repeat("C", 64) + `"}},
		{"_source":{"@timestamp":"2026-10-11T08:00:00Z","src":"10.0.0.6","dest":"10.0.0.7"}}]}}`}}
	e := &Engine{Store: fs, Intel: intelStore(t)}
	res, err := e.Run(context.Background(), `* | threatmatch`)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 2 {
		t.Fatalf("an unconfirmed row should be dropped: %v", res.Rows)
	}
	r := res.Rows[0]
	if r["threat_match_field"] != "src" || r["threat_match_value"] != "203.0.113.9" || r["threat_source"] != "feodo, manual" ||
		r["threat_weight"] != int64(2) || r["threat_target"] != "web1" || r["threat_description"] != "Emotet C2" {
		t.Errorf("row 0 = %v", r)
	}
	// The hash (weight 3) beats the network (weight 1); the target is the
	// source of the connection.
	r = res.Rows[1]
	if r["threat_match_field"] != "process_sha256" || r["threat_type"] != "sha256" || r["threat_source"] != "manual" || r["threat_target"] != "10.0.0.5" {
		t.Errorf("row 1 = %v", r)
	}
	if res.Columns[0] != "_time" || res.Columns[1] != "threat_match_field" {
		t.Errorf("columns = %v", res.Columns)
	}
}

func TestIntelCommandAddsColumns(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":0}},"aggregations":{"groups":{"buckets":[
		{"key":{"k0":"203.0.113.9"},"doc_count":12},{"key":{"k0":"10.1.1.1"},"doc_count":3}]}}}`}}
	e := &Engine{Store: fs, Intel: intelStore(t)}
	res, err := e.Run(context.Background(), `* | stats count by src | intel src`)
	if err != nil {
		t.Fatal(err)
	}
	if r := res.Rows[0]; r["src_intel_source"] != "feodo, manual" || r["src_intel_type"] != "ip" || r["src_intel_weight"] != int64(2) || r["src_intel_description"] != "Emotet C2" {
		t.Errorf("row = %v", r)
	}
	if _, ok := res.Rows[1]["src_intel_source"]; ok {
		t.Errorf("no match should add nothing: %v", res.Rows[1])
	}
	if strings.Join(res.Columns, ",") != "src,src_intel_source,src_intel_type,src_intel_weight,src_intel_description,count" {
		t.Errorf("columns = %v", res.Columns)
	}
	if _, err := (&Engine{Store: fs}).Run(context.Background(), `* | intel`); err == nil {
		t.Error("intel without a store should fail")
	}
}

func TestThreatMatchFileHash(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":1},"hits":[
		{"_source":{"@timestamp":"2026-10-11T10:00:00Z","datamodel":"Malware","src":"10.0.0.9","dest":"ws-fin-07","host":"ws-fin-07","file_sha256":"` + strings.Repeat("c", 64) + `"}}]}}`}}
	e := &Engine{Store: fs, Intel: intelStore(t)}
	res, err := e.Run(context.Background(), `datamodel=Malware | threatmatch`)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 {
		t.Fatalf("rows = %v", res.Rows)
	}
	if r := res.Rows[0]; r["threat_match_field"] != "file_sha256" || r["threat_type"] != "sha256" || r["threat_target"] != "ws-fin-07" {
		t.Errorf("row = %v", r)
	}
	if body := asJSON(fs.bodies[0]); !strings.Contains(body, `{"terms":{"file_sha256":["`+strings.Repeat("c", 64)) {
		t.Errorf("no file_sha256 filter in %s", body)
	}
}

// Indicators match the other ways events write them: any letter case,
// FQDNs with a trailing dot, IPv6 written out in full, URLs with an
// upper-case host (DET3-03).
func TestThreatMatchVariantsAndCase(t *testing.T) {
	s := intel.NewStore(intel.NewMemory())
	if err := s.Add(context.Background(), []intel.Indicator{
		{Type: intel.TypeDomain, Value: "Evil-Audit.Example", Source: "x"},
		{Type: intel.TypeEmail, Value: "Bad@Evil-Audit.example", Source: "x"},
		{Type: intel.TypeIP, Value: "2001:DB8::BAD", Source: "x"},
		{Type: intel.TypeURL, Value: "http://evil-audit.example/payload", Source: "x"},
	}); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Intel: s}
	q, _ := query.Parse(`* | threatmatch`)
	p, err := e.Compile(q)
	if err != nil {
		t.Fatal(err)
	}
	body := asJSON(p.Body)
	for _, want := range []string{
		`{"regexp":{"query":{"case_insensitive":true,"value":"evil-audit\\.example"}}}`,
		`{"regexp":{"sender":{"case_insensitive":true,"value":"bad\\@evil-audit\\.example"}}}`,
		`"evil-audit.example."`, `"EVIL-AUDIT.EXAMPLE."`,
		`"2001:db8::bad"`, `"2001:DB8::BAD"`, `"2001:0db8:0000:0000:0000:0000:0000:0bad"`, `"2001:0DB8:0000:0000:0000:0000:0000:0BAD"`,
		`"http://EVIL-AUDIT.EXAMPLE/payload"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s in %s", want, body)
		}
	}
	if strings.Contains(body, `{"term":{"url":`) {
		t.Error("URLs are matched whole, not as domains")
	}
}

// Case-insensitive clauses stop before OpenSearch's clause limit.
func TestThreatMatchCaseClausesAreCapped(t *testing.T) {
	s := intel.NewStore(intel.NewMemory())
	var inds []intel.Indicator
	for i := range 2000 {
		inds = append(inds, intel.Indicator{Type: intel.TypeDomain, Value: fmt.Sprintf("d%d.example", i), Source: "big"})
	}
	if err := s.Add(context.Background(), inds); err != nil {
		t.Fatal(err)
	}
	q, _ := query.Parse(`* | threatmatch`)
	p, err := (&Engine{Intel: s}).Compile(q)
	if err != nil {
		t.Fatal(err)
	}
	body := asJSON(p.Body)
	if n := strings.Count(body, `{"term":`) + strings.Count(body, `{"terms":`) + strings.Count(body, `{"regexp":`); n > maxIntelClauses {
		t.Errorf("%d clauses, over %d", n, maxIntelClauses)
	}
}

// Mixed case matches for every value of a large feed: the values share
// regexp clauses, each up to OpenSearch's regexp length (review of
// DET3-03).
func TestThreatMatchMixedCaseCoversLargeFeeds(t *testing.T) {
	s := intel.NewStore(intel.NewMemory())
	var inds []intel.Indicator
	for i := range 20000 {
		inds = append(inds, intel.Indicator{Type: intel.TypeDomain, Value: fmt.Sprintf("host-%d.evil.example", i), Source: "big"})
	}
	inds = append(inds, intel.Indicator{Type: intel.TypeDomain, Value: "a+b.(x).example", Source: "big"})
	if err := s.Add(context.Background(), inds); err != nil {
		t.Fatal(err)
	}
	filter, limited, err := (&Engine{Intel: s}).threatFilter(&query.ThreatMatch{Fields: []string{"query"}})
	if err != nil || len(limited) != 0 {
		t.Fatal(err, limited)
	}
	if n := strings.Count(asJSON(filter), `{"regexp":`); n == 0 || n > maxIntelClauses {
		t.Fatalf("%d regexp clauses", n)
	}
	for doc, want := range map[string]bool{
		"Host-19999.Evil.Example": true,
		"hOST-0.eVIL.eXAMPLE":     true,
		"A+B.(X).Example":         true,
		"host-20000.evil.example": false,
		"host-1x.evil.example":    false,
		"ab.(x).example":          false,
	} {
		// The terms clauses hold the lower and upper case forms; the
		// regexp clauses the rest.
		ok := strings.ToLower(doc) == doc && slices.Contains(intelVariants(intel.TypeDomain, []string{doc}), doc) && strings.Contains(asJSON(filter), `"`+doc+`"`)
		for _, c := range filter["bool"].(map[string]any)["should"].([]any) {
			if m := c.(map[string]any); m["regexp"] != nil {
				hit, err := evalDSL(m, map[string]any{"query": doc})
				if err != nil {
					t.Fatal(err)
				}
				ok = ok || hit
			}
		}
		if ok != want {
			t.Errorf("%s: matched %v", doc, ok)
		}
	}
}

// Domains and emails also match the fields' lowercased copies, in terms
// clauses of any size, so mixed case is matched past the regexp clauses'
// limit (re-check 4a).
func TestThreatMatchUsesLowercasedCopies(t *testing.T) {
	s := intel.NewStore(intel.NewMemory())
	if err := s.Add(context.Background(), []intel.Indicator{
		{Type: intel.TypeDomain, Value: "Evil-Audit.Example", Source: "x"},
		{Type: intel.TypeEmail, Value: "Bad@Evil-Audit.example", Source: "x"},
	}); err != nil {
		t.Fatal(err)
	}
	filter, _, err := (&Engine{Intel: s}).threatFilter(&query.ThreatMatch{})
	if err != nil {
		t.Fatal(err)
	}
	body := asJSON(filter)
	for _, want := range []string{
		`{"terms":{"query.lc":["evil-audit.example","evil-audit.example."]}}`,
		`{"terms":{"sender.lc":["bad@evil-audit.example"]}}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks %s", want)
		}
	}
	if strings.Contains(body, `"url.lc"`) || strings.Contains(body, `"src.lc"`) {
		t.Error("a field without a lowercased copy is asked for one")
	}
}

// Past the clause limit, a search says on which fields some indicators
// match only in lower or upper case: always on a field without a
// lowercased copy, and on one with it only in older data (re-check
// round 2, 3).
func TestThreatMatchSaysWhereCaseIsLimited(t *testing.T) {
	s := intel.NewStore(intel.NewMemory())
	var inds []intel.Indicator
	for i := range 120000 {
		inds = append(inds, intel.Indicator{Type: intel.TypeDomain, Value: fmt.Sprintf("very-long-host-name-%d.evil.example", i), Source: "big"})
	}
	if err := s.Add(context.Background(), inds); err != nil {
		t.Fatal(err)
	}
	_, limited, err := (&Engine{Intel: s}).threatFilter(&query.ThreatMatch{Fields: []string{"query", "my_domain"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(limited, []string{"my_domain", "query" + OlderDataNote}) {
		t.Errorf("limited = %q", limited)
	}
}
