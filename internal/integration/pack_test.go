// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/lookuptables"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/search"
	"github.com/jrsamsanchez/signalith/internal/sigmacheck"
	"github.com/jrsamsanchez/signalith/internal/splcheck"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// TestPackRulesAgainstOpenSearch repeats the content pack check against a
// real OpenSearch: every test event of every shipped rule goes through the
// ingest pipeline into real indices, then every rule's own query runs, and
// it must return exactly its positive events. The unit test
// (detect.TestPackRulesFireOnTheirTests) evaluates the same queries in
// memory; this one proves OpenSearch agrees, including case folding,
// wildcards and escaping.
func TestPackRulesAgainstOpenSearch(t *testing.T) {
	cl, eng, prefix := setup(t)
	ctx := context.Background()
	packs, dets, err := detect.Packs()
	if err != nil {
		t.Fatal(err)
	}
	// The splunk pack's lookup stages read the tables it ships, which
	// every lookup store has.
	var lookups map[string]*splcheck.Lookup
	for _, p := range packs {
		if p.Name == "splunk" {
			lookups = p.Lookups()
		}
	}
	eng.Lookups, _ = lookuptables.Open("")
	// The splunk pack's iplocation rules read the GeoIP database their
	// test events were made with.
	eng.GeoIP = splcheck.TestGeoIP()
	byID := map[string]*detect.Detection{}
	for _, d := range dets {
		byID[d.ID] = d
	}

	// Each case's event gets its own host name, so a rule's search can be
	// limited to its own events and the hosts it returns compared.
	type ruleCases struct {
		det       *detect.Detection
		hosts     []string
		positives map[string]bool
		// later is set for a Splunk rule whose later stages run after
		// its filter: its whole query runs for each event's host.
		later bool
		// whole are the hosts of a threshold rule's counted cases, whose
		// whole query (the count and its limit) runs for each host.
		whole []string
	}
	var rules []ruleCases
	records := map[string][]map[string]any{}
	var osqueryEvents []ingest.Event
	// On a 10-minute boundary, so a repeated case's events fall in one
	// bucket of any span a rule counts over (bucket span=2m _time).
	at := time.Now().Add(-15 * time.Minute).Truncate(10 * time.Minute)
	i := 0
	for _, name := range []string{"sigmahq", "splunk"} {
		dir := filepath.Join("..", "detect", "packs", name)
		data, err := os.ReadFile(filepath.Join(dir, "pack.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var manifest detect.Pack
		if err := yaml.Unmarshal(data, &manifest); err != nil {
			t.Fatal(err)
		}
		macros := map[string]*splcheck.Macro{}
		files, _ := filepath.Glob(filepath.Join(dir, "macros", "*.yml"))
		for _, f := range files {
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			m, err := splcheck.ParseMacro(src)
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			macros[m.Name] = m
		}
		for _, r := range manifest.Rules {
			i++
			d := byID[r.ID]
			if d == nil {
				t.Fatalf("%s is in the manifest but not loaded", r.ID)
			}
			later := false
			var threshold *splcheck.Threshold
			var filter query.Expr
			if name == "splunk" {
				src, err := os.ReadFile(filepath.Join(dir, "rules", r.File))
				if err != nil {
					t.Fatal(err)
				}
				rule, err := splcheck.ParseWith(src, macros, splcheck.ParseOptions{Network: detect.SplunkNetworkRule(r.Path), Lookups: lookups})
				if err != nil {
					t.Fatalf("%s: %v", r.ID, err)
				}
				later = rule.Post != ""
				threshold = rule.Threshold
				if pq, err := query.Parse(d.Query); err == nil {
					filter = pq.Search
				}
			}
			raw, err := os.ReadFile(filepath.Join(dir, "tests", strings.TrimSuffix(r.File, ".yml")+".json"))
			if err != nil {
				t.Fatal(err)
			}
			tf, err := sigmacheck.DecodeTestFile(raw)
			if err != nil {
				t.Fatal(err)
			}
			rc := ruleCases{det: d, positives: map[string]bool{}, later: later}
			for j, c := range tf.Cases {
				host := fmt.Sprintf("case-%d-%d", i, j)
				rc.hosts = append(rc.hosts, host)
				if c.Expect {
					rc.positives[host] = true
				}
				copies, offsets := c.Copies()
				for k, cp := range copies {
					if cp.Channel == sigmacheck.MacOSChannel {
						// osquery's results come through its remote API,
						// parsed as the API parses them.
						osqueryEvents = append(osqueryEvents, cp.Stored(host, at.Add(offsets[k])))
						continue
					}
					tag, rec := cp.Record(host, at.Add(offsets[k]))
					records[tag] = append(records[tag], rec)
				}
				// The events a join's subsearch reads, on the same host.
				for _, w := range c.With {
					tag, rec := w.Record(host, at)
					records[tag] = append(records[tag], rec)
				}
				// Other groups' events at the same time, the baseline an
				// outlier rule compares the case's count with.
				for _, b := range c.Baseline {
					copies, offsets := b.Copies()
					for k, cp := range copies {
						tag, rec := cp.Record(host, at.Add(offsets[k]))
						records[tag] = append(records[tag], rec)
					}
				}
				// The events that follow the case: a transaction's end,
				// after its start.
				for _, th := range c.Then {
					tag, rec := th.Record(host, at.Add(time.Duration(th.Later)*time.Second))
					records[tag] = append(records[tag], rec)
				}
				// A threshold rule's case happens as often as its count
				// needs, with each distinct-count field different each
				// time, on one host; and once fewer, on another, which
				// must not be found (DET3-07).
				if threshold != nil && c.Expect && !later && c.Repeat <= 1 && len(c.With) == 0 && len(c.Baseline) == 0 && len(c.Then) == 0 {
					// Only a case whose event has every field the count
					// groups by and reads can be counted, in Splunk too.
					if n := thresholdNeeds(threshold); n > 0 && countable(c, threshold, host, at) {
						for _, k := range []struct {
							suffix string
							n      int
							hit    bool
						}{{"-count", n, true}, {"-under", n - 1, false}} {
							if k.n <= 0 {
								continue
							}
							h := host + k.suffix
							evs := thresholdEvents(c, threshold, filter, h, at, k.n)
							if evs == nil {
								continue
							}
							rc.whole = append(rc.whole, h)
							if k.hit {
								rc.positives[h] = true
							}
							osqueryEvents = append(osqueryEvents, evs...)
						}
					}
				}
				// A Linux program start, as auditd records it too.
				// (Not for a case with events a join reads, which are
				// Sysmon's.)
				if recs, ok := c.AuditdProcessRecords(host+"-auditd", at); ok && c.Repeat <= 1 && len(c.With) == 0 && len(c.Baseline) == 0 && len(c.Then) == 0 {
					rc.hosts = append(rc.hosts, host+"-auditd")
					if c.Expect {
						rc.positives[host+"-auditd"] = true
					}
					records["linux.audit"] = append(records["linux.audit"], recs...)
				}
			}
			rules = append(rules, rc)
		}
	}
	p := &ingest.Pipeline{Store: cl, Prefix: prefix}
	total := 0
	for tag, recs := range records {
		total += len(recs)
		for start := 0; start < len(recs); start += 500 {
			end := min(start+500, len(recs))
			res, err := p.Ingest(ctx, tag, recs[start:end])
			if err != nil || len(res.Errors) > 0 {
				t.Fatalf("ingest: %v %+v", err, res)
			}
		}
	}
	if len(osqueryEvents) > 0 {
		total += len(osqueryEvents)
		res, err := p.IngestEvents(ctx, osqueryEvents)
		if err != nil || len(res.Errors) > 0 {
			t.Fatalf("ingest osquery events: %v %+v", err, res)
		}
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d rules, %d test events", len(rules), total)
	counted := 0
	for _, rc := range rules {
		if len(rc.whole) > 0 {
			counted++
		}
	}
	t.Logf("%d threshold rules run whole on counted cases", counted)
	// Every threshold rule of the pack has a case that can be counted;
	// fewer means the cases stopped being made, which must not pass
	// unnoticed.
	if counted < 50 {
		t.Errorf("only %d threshold rules ran whole", counted)
	}

	failed := 0
	for _, rc := range rules {
		if rc.later {
			var wrong []string
			for _, h := range rc.hosts {
				q, err := query.Parse(rc.det.Query)
				if err != nil {
					t.Fatal(err)
				}
				q.Search = &query.And{Children: []query.Expr{q.Search, &query.Compare{Field: "host", Op: "=", Value: h}}}
				for _, c := range q.Commands {
					// A join's subsearch reads the case's own events, not
					// another case's that share its values.
					if j, ok := c.(*query.Join); ok {
						j.Sub.Search = &query.And{Children: []query.Expr{j.Sub.Search, &query.Compare{Field: "host", Op: "=", Value: h}}}
					}
				}
				q.Earliest = "-1h"
				res, err := eng.Execute(ctx, q)
				if err != nil {
					wrong = append(wrong, fmt.Sprintf("%s (%v)", h, err))
					continue
				}
				if got := len(res.Rows) > 0; got != rc.positives[h] {
					wrong = append(wrong, fmt.Sprintf("%s (want %v)", h, rc.positives[h]))
				}
			}
			if len(wrong) > 0 {
				t.Errorf("%s: OpenSearch disagrees on %s\nquery: %s", rc.det.ID, strings.Join(wrong, ", "), rc.det.Query)
				failed++
			}
			continue
		}
		if len(rc.whole) > 0 {
			var wrong []string
			for _, h := range rc.whole {
				q, err := query.Parse(rc.det.Query)
				if err != nil {
					t.Fatal(err)
				}
				q.Search = &query.And{Children: []query.Expr{q.Search, &query.Compare{Field: packCaseField, Op: "=", Value: h}}}
				q.Earliest = "-1h"
				res, err := eng.Execute(ctx, q)
				for wait := 2 * time.Second; tooBusy(err) && wait <= 8*time.Second; wait *= 2 {
					time.Sleep(wait)
					res, err = eng.Execute(ctx, q)
				}
				if err != nil {
					wrong = append(wrong, fmt.Sprintf("%s (%v)", h, err))
					continue
				}
				if got := len(res.Rows) > 0; got != rc.positives[h] {
					wrong = append(wrong, fmt.Sprintf("%s (want %v)", h, rc.positives[h]))
				}
			}
			if len(wrong) > 0 {
				sort.Strings(wrong)
				t.Errorf("%s: the count disagrees on %s\nquery: %s", rc.det.ID, strings.Join(wrong, ", "), rc.det.Query)
				failed++
			}
		}
		q, err := query.Parse(rc.det.Query)
		if err != nil {
			t.Fatal(err)
		}
		q.Search = &query.And{Children: []query.Expr{q.Search, &query.In{Field: "host", Values: rc.hosts}}}
		q.Earliest = "-1h"
		// The regex stages a detection runs right after its filter (a
		// Splunk regular expression with word boundaries) stay.
		var cmds []query.Command
		for _, c := range q.Commands {
			if _, ok := c.(*query.Regex); !ok {
				break
			}
			cmds = append(cmds, c)
		}
		q.Commands = append(cmds, &query.Stats{Aggs: []query.Agg{{Func: "count"}}, By: []string{"host"}})
		res, err := eng.Execute(ctx, q)
		// A 1 GB test node can trip OpenSearch's parent circuit breaker
		// (429) while it collects garbage after the bulk loads; that is
		// the node, not the rule, so give it a moment and ask again.
		for wait := 2 * time.Second; tooBusy(err) && wait <= 8*time.Second; wait *= 2 {
			time.Sleep(wait)
			res, err = eng.Execute(ctx, q)
		}
		if err != nil {
			t.Errorf("%s: %v", rc.det.ID, err)
			failed++
			continue
		}
		got := map[string]bool{}
		for _, row := range res.Rows {
			got[fmt.Sprint(row["host"])] = true
		}
		var wrong []string
		for _, h := range rc.hosts {
			if got[h] != rc.positives[h] {
				wrong = append(wrong, fmt.Sprintf("%s (want %v)", h, rc.positives[h]))
			}
		}
		if len(wrong) > 0 {
			sort.Strings(wrong)
			t.Errorf("%s: OpenSearch disagrees on %s\nquery: %s", rc.det.ID, strings.Join(wrong, ", "), rc.det.Query)
			failed++
		}
		if failed > 25 {
			t.Fatal("too many failures")
		}
	}
}

// thresholdNeeds is how many times an event must happen for a threshold
// rule to find its group: the most any of its limits needs. Zero when a
// limit is not a lower bound or needs more than a test makes.
func thresholdNeeds(t *splcheck.Threshold) int {
	n := 0
	for _, l := range t.Limits {
		need := l.Value
		switch l.Op {
		case ">":
			need++
		case ">=":
		default:
			return 0
		}
		n = max(n, need)
	}
	if n > 500 {
		return 0
	}
	return max(n, 1)
}

// countable says whether a case's event, as stored, has every field a
// threshold's count groups by and reads.
func countable(c sigmacheck.Case, t *splcheck.Threshold, host string, at time.Time) bool {
	ev := c.Stored(host, at)
	for _, f := range t.Fields() {
		if f == "host" {
			continue
		}
		if v, ok := ev.Fields[f]; !ok || fmt.Sprint(v) == "" {
			return false
		}
	}
	return true
}

// thresholdEvents are n copies of a case's event, as the parser stores
// it, marked with the test host h in packCaseField and a second apart
// from at, with each field a distinct count reads different each time
// and still matched by the rule's filter. Nil when no n such values are
// found.
func thresholdEvents(c sigmacheck.Case, t *splcheck.Threshold, filter query.Expr, h string, at time.Time, n int) []ingest.Event {
	out := make([]ingest.Event, 0, n)
	used := map[string]map[string]bool{}
	for k := range n {
		ev := c.Stored(h, at.Add(time.Duration(k)*time.Second))
		ev.Fields = maps.Clone(ev.Fields)
		ev.Fields[packCaseField] = h
		for _, a := range t.Aggs {
			if a.Func != "dc" {
				continue
			}
			if used[a.Field] == nil {
				used[a.Field] = map[string]bool{}
			}
			orig := fmt.Sprint(ev.Fields[a.Field])
			found := false
			for _, v := range variants(orig, k, filter, a.Field) {
				if used[a.Field][v] {
					continue
				}
				ev.Fields[a.Field] = v
				if ok, err := search.MatchDoc(filter, ev.Fields); err == nil && ok {
					used[a.Field][v], found = true, true
					break
				}
			}
			if !found {
				return nil
			}
		}
		out = append(out, ev)
	}
	return out
}

// packCaseField marks the events of one threshold case, which the rule's
// search is limited to (its host may be a field the count varies).
const packCaseField = "pack_case"

// variants are values to try for the k-th copy of a field whose distinct
// values a rule counts: the value itself first, then numbered forms of
// it, then the values the filter names for the field.
func variants(v string, k int, filter query.Expr, field string) []string {
	out := []string{v}
	if num, err := strconv.Atoi(v); err == nil {
		out = append(out, strconv.Itoa(num+k))
	}
	if i := strings.LastIndex(v, "."); i > 0 {
		out = append(out, fmt.Sprintf("%s%d%s", v[:i], k, v[i:]))
	}
	out = append(out, fmt.Sprintf("%s%d", v, k), fmt.Sprintf("%d%s", k, v))
	var walk func(query.Expr)
	walk = func(e query.Expr) {
		switch e := e.(type) {
		case *query.And:
			for _, c := range e.Children {
				walk(c)
			}
		case *query.Or:
			for _, c := range e.Children {
				walk(c)
			}
		case *query.In:
			if e.Field == field {
				for _, w := range e.Values {
					if !strings.ContainsAny(w, "*?") {
						out = append(out, w)
					}
				}
			}
		case *query.Compare:
			if e.Field == field && e.Op == "=" && !strings.ContainsAny(e.Value, "*?") {
				out = append(out, e.Value)
			}
		}
	}
	walk(filter)
	return out
}

// tooBusy says whether OpenSearch refused a search for lack of memory (a
// circuit breaker's 429) rather than for anything in the search.
func tooBusy(err error) bool {
	var se *store.Error
	return errors.As(err, &se) && se.Status == http.StatusTooManyRequests
}
