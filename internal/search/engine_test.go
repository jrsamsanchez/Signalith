// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/assets"
	"github.com/jrsamsanchez/signalith/internal/query"
)

// fakeStore returns canned responses in order and records requests.
type fakeStore struct {
	responses []string
	indexes   []string
	bodies    []map[string]any
}

func (f *fakeStore) Search(_ context.Context, index string, body map[string]any) (map[string]any, error) {
	f.indexes = append(f.indexes, index)
	f.bodies = append(f.bodies, body)
	raw := f.responses[0]
	if len(f.responses) > 1 {
		f.responses = f.responses[1:]
	}
	var out map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		panic(err)
	}
	return out, nil
}

func compile(t *testing.T, src string) *Plan {
	t.Helper()
	q, err := query.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Opt: Options{DefaultEarliest: "-24h"}}
	p, err := e.Compile(q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func asJSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSpace(buf.String())
}

func TestCompileSearch(t *testing.T) {
	p := compile(t, `datamodel=Authentication action=failure user=adm* NOT src=10.0.0.1 dest_port>=1024 "failed password" earliest=-7d@d`)
	if !namesDays(p.Index, "signalith-authentication-") {
		t.Errorf("index = %s", p.Index)
	}
	got := asJSON(p.Body["query"])
	for _, want := range []string{
		`{"term":{"action":{"case_insensitive":true,"value":"failure"}}}`,
		`{"wildcard":{"user":{"case_insensitive":true,"value":"adm*"}}}`,
		`{"bool":{"must_not":[{"term":{"src":{"case_insensitive":true,"value":"10.0.0.1"}}}]}}`,
		`{"range":{"dest_port":{"gte":1024}}}`,
		`{"match_phrase":{"message":"failed password"}}`,
		`{"range":{"@timestamp":{"gte":"now-7d/d"}}}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("query missing %s\nin %s", want, got)
		}
	}
	if p.Mode != "events" || p.Body["size"] != 100 {
		t.Errorf("mode=%s size=%v", p.Mode, p.Body["size"])
	}
}

func TestWildcardEscapesBackslash(t *testing.T) {
	p := compile(t, `process_path="*\\powershell.exe"`)
	got := asJSON(p.Body["query"])
	if !strings.Contains(got, `"value":"*\\\\powershell.exe"`) {
		t.Errorf("backslash not escaped: %s", got)
	}
}

func TestCompilePushesLeadingWhereIntoOpenSearch(t *testing.T) {
	p := compile(t, `* | where bytes > 100 | stats sum(bytes) by src`)
	got := asJSON(p.Body["query"])
	if !strings.Contains(got, `{"range":{"bytes":{"gt":100}}}`) {
		t.Errorf("where not pushed down: %s", got)
	}
	if len(p.post) != 0 {
		t.Errorf("post = %v", p.post)
	}
}

func TestToDateMath(t *testing.T) {
	cases := map[string]string{
		"-24h":                 "now-24h",
		"-7d@d":                "now-7d/d",
		"now":                  "now",
		"-1mon":                "now-1M",
		"-15minutes":           "now-15m",
		"2026-10-01T00:00:00Z": "2026-10-01T00:00:00Z",
		"1700000000000":        "1700000000000",
		"1700000000":           "1700000000000", // epoch seconds (SL-06)
		"10/01/2026:08:00:00":  "1790841600000",
	}
	for in, want := range cases {
		if got := toDateMath(in); got != want {
			t.Errorf("toDateMath(%q) = %q, want %q", in, got, want)
		}
	}
	// OpenSearch's weeks start on Monday, so Signalith works out @w
	// (Sunday, SL-05), and chained modifiers and quarters, itself.
	for _, in := range []string{"@w", "-1w@w1", "@d-1h", "-1d@d+8h", "-1q@q"} {
		got := toDateMath(in)
		ms, err := strconv.ParseInt(got, 10, 64)
		if err != nil {
			t.Errorf("toDateMath(%q) = %q, want epoch milliseconds", in, got)
			continue
		}
		if in == "@w" && time.UnixMilli(ms).UTC().Weekday() != time.Sunday {
			t.Errorf("@w = %v, want a Sunday", time.UnixMilli(ms).UTC())
		}
	}
}

// stats by _time gives _time as events carry it, RFC 3339 text, not the
// milliseconds OpenSearch keys a date with (SRCH-211).
func TestStatsByTimeGivesTimeText(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	fs := &fakeStore{responses: []string{fmt.Sprintf(`{"hits":{"total":{"value":3}},"aggregations":{"groups":{"buckets":[
		{"key":{"k0":%d,"k1":"web1"},"doc_count":2},{"key":{"k0":null,"k1":"web2"},"doc_count":1}]}}}`, at.UnixMilli()),
		`{"hits":{"total":{"value":3}},"aggregations":{"groups":{"buckets":[]}}}`}}
	res, err := (&Engine{Store: fs}).Run(context.Background(), `* | stats count by _time, host | eval d=strftime(_time, "%F")`)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 2 || res.Rows[0]["_time"] != at.Format(time.RFC3339Nano) || res.Rows[0]["d"] != at.Format("2006-01-02") {
		t.Errorf("rows = %v, want _time %s", res.Rows, at.Format(time.RFC3339Nano))
	}
	if res.Rows[1]["_time"] != nil {
		t.Errorf("an event without a time = %v", res.Rows[1])
	}
}

func TestStatsByRunsCompositeAndPages(t *testing.T) {
	fs := &fakeStore{responses: []string{
		`{"hits":{"total":{"value":40}},"aggregations":{"groups":{"after_key":{"k0":"b"},"buckets":[
			{"key":{"k0":"a"},"doc_count":30,"m1":{"value":3}},
			{"key":{"k0":"b"},"doc_count":5,"m1":{"value":1}}]}}}`,
		`{"hits":{"total":{"value":40}},"aggregations":{"groups":{"after_key":{"k0":"c"},"buckets":[
			{"key":{"k0":"c"},"doc_count":5,"m1":{"value":2}}]}}}`,
		`{"hits":{"total":{"value":40}},"aggregations":{"groups":{"buckets":[]}}}`,
	}}
	e := &Engine{Store: fs}
	res, err := e.Run(context.Background(), `datamodel=Authentication | stats count, dc(user) as users by src | where count > 4 | sort -users | head 2`)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.bodies) != 3 {
		t.Fatalf("pages fetched = %d", len(fs.bodies))
	}
	comp := fs.bodies[1]["aggs"].(map[string]any)["groups"].(map[string]any)["composite"].(map[string]any)
	if !reflect.DeepEqual(comp["after"], map[string]any{"k0": "b"}) {
		t.Errorf("second page after = %v", comp["after"])
	}
	if !reflect.DeepEqual(res.Columns, []string{"src", "count", "users"}) {
		t.Errorf("columns = %v", res.Columns)
	}
	want := []Row{
		{"src": "a", "count": int64(30), "users": int64(3)},
		{"src": "c", "count": int64(5), "users": int64(2)},
	}
	if !reflect.DeepEqual(res.Rows, want) {
		t.Errorf("rows = %v", res.Rows)
	}
	if res.Matched != 40 {
		t.Errorf("matched = %d", res.Matched)
	}
}

// A caller may read more stats rows than an analyst's search, up to
// MaxRowsLimit.
func TestStatsMaxRows(t *testing.T) {
	pages := func() *fakeStore {
		return &fakeStore{responses: []string{
			`{"hits":{"total":{"value":3}},"aggregations":{"groups":{"after_key":{"k0":"b"},"buckets":[
				{"key":{"k0":"a"},"doc_count":1},{"key":{"k0":"b"},"doc_count":1}]}}}`,
			`{"hits":{"total":{"value":3}},"aggregations":{"groups":{"after_key":{"k0":"c"},"buckets":[
				{"key":{"k0":"c"},"doc_count":1}]}}}`,
			`{"hits":{"total":{"value":3}},"aggregations":{"groups":{"buckets":[]}}}`,
		}}
	}
	run := func(maxRows int) *Result {
		t.Helper()
		e := &Engine{Store: pages(), Opt: Options{MaxBuckets: 2}}
		q, err := query.Parse(`datamodel=Authentication | stats count by src`)
		if err != nil {
			t.Fatal(err)
		}
		q.MaxRows = maxRows
		res, err := e.Execute(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// A truncated stats search is re-ranked by a further search, so only
	// the truncation is checked here.
	if res := run(0); len(res.Rows) > 2 || !res.Truncated {
		t.Errorf("default: %d rows, truncated %v", len(res.Rows), res.Truncated)
	}
	if res := run(10); len(res.Rows) != 3 || res.Truncated {
		t.Errorf("MaxRows 10: %d rows, truncated %v", len(res.Rows), res.Truncated)
	}
	q, _ := query.Parse(`datamodel=Authentication | stats count by src`)
	q.MaxRows = 10 * MaxRowsLimit
	if p, err := (&Engine{Store: pages()}).Compile(q); err != nil || p.maxRows != MaxRowsLimit {
		t.Errorf("over the limit: %v %v", p, err)
	}
}

func TestStatsWithoutBy(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":12}},"aggregations":{"m1":{"value":2048.5}}}`}}
	e := &Engine{Store: fs}
	res, err := e.Run(context.Background(), `* | stats count, avg(bytes)`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Row{{"count": int64(12), "avg(bytes)": 2048.5}}
	if !reflect.DeepEqual(res.Rows, want) {
		t.Errorf("rows = %v", res.Rows)
	}
}

func TestEventsFlattenAndPostProcess(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":3},"hits":[
		{"_source":{"@timestamp":"2026-10-11T10:00:00Z","user":"bob","src":{"ip":"1.1.1.1"},"bytes":10,"message":"x"}},
		{"_source":{"@timestamp":"2026-10-11T09:00:00Z","user":"amy","src":{"ip":"2.2.2.2"},"bytes":300,"message":"y"}},
		{"_source":{"@timestamp":"2026-10-11T08:00:00Z","user":"cat","src":{"ip":"3.3.3.3"},"bytes":50,"message":"z"}}]}}`}}
	e := &Engine{Store: fs}
	res, err := e.Run(context.Background(), `* | where bytes >= 50 | sort user | table user, src.ip`)
	if err != nil {
		t.Fatal(err)
	}
	// where before the first transform runs in OpenSearch, so the fake
	// returns all three; only the in-memory sort and table apply here.
	if fs.bodies[0]["size"] != 10000 {
		t.Errorf("size = %v, want MaxEvents for a sort", fs.bodies[0]["size"])
	}
	want := []Row{{"user": "amy", "src.ip": "2.2.2.2"}, {"user": "bob", "src.ip": "1.1.1.1"}, {"user": "cat", "src.ip": "3.3.3.3"}}
	if !reflect.DeepEqual(res.Rows, want) || res.Kind != "table" {
		t.Errorf("rows = %v kind=%s", res.Rows, res.Kind)
	}
}

func TestEventColumnsOrder(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":1},"hits":[
		{"_source":{"@timestamp":"t","zeta":1,"alpha":2,"message":"r"}}]}}`}}
	res, err := (&Engine{Store: fs}).Run(context.Background(), `*`)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Columns, []string{"_time", "alpha", "zeta", "_raw"}) {
		t.Errorf("columns = %v", res.Columns)
	}
}

func TestTimechartByPivotsColumns(t *testing.T) {
	// First the series over the whole range, then each hour's count of
	// each series, the other values and events without the field
	// (SL-04).
	fs := &fakeStore{responses: []string{
		`{"hits":{"total":{"value":12}},"aggregations":{"series":{"sum_other_doc_count":2,"buckets":[{"key":"success","doc_count":6},{"key":"failure","doc_count":3}]}}}`,
		`{"aggregations":{"time":{"buckets":[
		{"key_as_string":"2026-10-11T00:00:00.000Z","doc_count":5,"by":{"buckets":{"s0":{"doc_count":1},"s1":{"doc_count":3},"OTHER":{"doc_count":1},"NULL":{"doc_count":0}}}},
		{"key_as_string":"2026-10-11T01:00:00.000Z","doc_count":7,"by":{"buckets":{"s0":{"doc_count":5},"s1":{"doc_count":0},"OTHER":{"doc_count":1},"NULL":{"doc_count":1}}}}]}}}`,
	}}
	e := &Engine{Store: fs}
	res, err := e.Run(context.Background(), `* earliest=-24h | timechart span=1h count by action`)
	if err != nil {
		t.Fatal(err)
	}
	series := fs.bodies[0]["aggs"].(map[string]any)["series"].(map[string]any)["terms"].(map[string]any)
	if series["field"] != "action" || series["size"] != 10 {
		t.Errorf("series = %v", series)
	}
	split, _ := json.Marshal(fs.bodies[1])
	for _, want := range []string{`"fixed_interval":"1h"`, `"s0":{"term":{"action":"success"}}`, `"OTHER":{"bool":{"filter":[{"exists":{"field":"action"}}],"must_not":[{"terms":{"action":["success","failure"]}}]}}`, `"NULL":{"bool":{"must_not":[{"exists":{"field":"action"}}]}}`} {
		if !strings.Contains(string(split), want) {
			t.Errorf("split request lacks %s: %s", want, split)
		}
	}
	if !reflect.DeepEqual(res.Columns, []string{"_time", "success", "failure", "OTHER", "NULL"}) {
		t.Errorf("columns = %v", res.Columns)
	}
	if res.Rows[1]["failure"] != int64(0) || res.Rows[0]["NULL"] != int64(0) || res.Rows[1]["OTHER"] != int64(1) {
		t.Errorf("rows = %v", res.Rows)
	}

	// useother=f usenull=f ask for neither.
	fs = &fakeStore{responses: []string{
		`{"aggregations":{"series":{"sum_other_doc_count":2,"buckets":[{"key":"success","doc_count":6}]}}}`,
		`{"aggregations":{"time":{"buckets":[]}}}`,
	}}
	if _, err := (&Engine{Store: fs}).Run(context.Background(), `* | timechart count by action useother=f usenull=f`); err != nil {
		t.Fatal(err)
	}
	if split, _ := json.Marshal(fs.bodies[1]); strings.Contains(string(split), "OTHER") || strings.Contains(string(split), "NULL") {
		t.Errorf("split request = %s", split)
	}
}

func TestTopComputesPercent(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":10}},"aggregations":{"groups":{"buckets":[
		{"key":{"k0":"a"},"doc_count":2},{"key":{"k0":"b"},"doc_count":6},{"key":{"k0":"c"},"doc_count":2}]}}}`}}
	res, err := (&Engine{Store: fs}).Run(context.Background(), `* | top limit=2 user`)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 2 || res.Rows[0]["user"] != "b" || res.Rows[0]["percent"] != 60.0 {
		t.Errorf("rows = %v", res.Rows)
	}
}

func TestGoStatsAfterStats(t *testing.T) {
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":10}},"aggregations":{"groups":{"buckets":[
		{"key":{"k0":"a","k1":"x"},"doc_count":2},{"key":{"k0":"a","k1":"y"},"doc_count":6},{"key":{"k0":"b","k1":"x"},"doc_count":2}]}}}`}}
	res, err := (&Engine{Store: fs}).Run(context.Background(), `* | stats count by src, dest | stats dc(dest) as dests, sum(count) as total by src`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Row{{"src": "a", "dests": int64(2), "total": int64(8)}, {"src": "b", "dests": int64(1), "total": int64(2)}}
	if !reflect.DeepEqual(res.Rows, want) {
		t.Errorf("rows = %v", res.Rows)
	}
}

func TestAutoSpan(t *testing.T) {
	if autoSpan("-24h") != "30m" || autoSpan("-7d") != "3h" || autoSpan("-60m") != "1m" || autoSpan("") != "1h" {
		t.Error("autoSpan mismatch")
	}
}

func TestWhereWildcardAndIn(t *testing.T) {
	r := Row{"user": "Administrator", "path": "/usr/bin/sudo", "n": int64(5)}
	for src, want := range map[string]bool{
		`* | where user=admin*`:            true,
		`* | where path=*bin*`:             true,
		`* | where n IN (1, 5)`:            true,
		`* | where n > 10 OR user!=bob`:    true,
		`* | where NOT (n > 1 AND n < 10)`: false,
		`* | where missing=1`:              false,
	} {
		q, err := query.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		if got := (&matcher{}).eval(q.Commands[0].(*query.Where).Expr, r); got != want {
			t.Errorf("%s = %v, want %v", src, got, want)
		}
	}
}

func TestEnrichAddsAssetAndIdentityContext(t *testing.T) {
	a, _ := assets.NewStore("")
	if _, err := a.SetAssets([]byte("host,owner,priority,category\nDC01,it-ops,critical,dc|pci\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetIdentities([]byte("identity,name,priority,watchlist\nbob,Bob Smith,high,true\n")); err != nil {
		t.Fatal(err)
	}
	fs := &fakeStore{responses: []string{`{"hits":{"total":{"value":3},"hits":[
		{"_source":{"@timestamp":"2026-10-11T10:00:00Z","user":"bob","dest":"DC01","message":"x"}},
		{"_source":{"@timestamp":"2026-10-11T09:00:00Z","user":"bob","dest":"WS9","message":"y"}},
		{"_source":{"@timestamp":"2026-10-11T08:00:00Z","user":"amy","dest":"dc01.corp.local","message":"z"}}]}}`}}
	e := &Engine{Store: fs, Assets: a}
	res, err := e.Run(context.Background(), `* | enrich | where dest_priority="critical" | stats count, dc(user) as users by dest_owner`)
	if err != nil {
		t.Fatal(err)
	}
	// DC01 and dc01.corp.local are the same asset; WS9 is unknown.
	if len(res.Rows) != 1 || res.Rows[0]["dest_owner"] != "it-ops" || res.Rows[0]["count"] != int64(2) || res.Rows[0]["users"] != int64(2) {
		t.Errorf("rows = %v", res.Rows)
	}
	if fs.bodies[0]["size"] != 10000 {
		t.Errorf("enrich before stats must fetch all events, size = %v", fs.bodies[0]["size"])
	}

	fs = &fakeStore{responses: []string{`{"hits":{"total":{"value":1},"hits":[{"_source":{"@timestamp":"2026-10-11T10:00:00Z","user":"bob","dest":"DC01","message":"x"}}]}}`}}
	e = &Engine{Store: fs, Assets: a}
	res, err = e.Run(context.Background(), `* | enrich user | table user, user_watchlist, dest_owner`)
	if err != nil || res.Rows[0]["user_watchlist"] != "true" || res.Rows[0]["dest_owner"] != nil {
		t.Errorf("enrich user = %v %v", res.Rows, err)
	}
	if _, err := (&Engine{Store: fs}).Run(context.Background(), `* | enrich`); err == nil {
		t.Error("enrich without lists should explain it is not configured")
	}
}

func TestDefaultPatternExcludesRisk(t *testing.T) {
	e := &Engine{Opt: Options{IndexPrefix: "sig"}}
	if got, err := e.IndexPattern(&query.Query{}); got != "sig-*,-sig-risk-*" || err != nil {
		t.Errorf("pattern = %s %v", got, err)
	}
	if got, err := e.IndexPattern(&query.Query{Datamodel: "Risk"}); got != "sig-risk-*" || err != nil {
		t.Errorf("risk pattern = %s %v", got, err)
	}
}

func TestCIDRValues(t *testing.T) {
	cases := map[string]string{
		"src=10.0.0.0/8":     `{"prefix":{"src":{"value":"10."}}}`,
		"src=203.0.113.0/24": `{"prefix":{"src":{"value":"203.0.113."}}}`,
		"src=192.168.4.0/23": `{"regexp":{"src":{"value":"192\\.168\\.(4|5)\\..*"}}}`,
		"src=10.0.0.9/31":    `{"regexp":{"src":{"value":"10\\.0\\.0\\.(8|9)"}}}`,
		"src=172.16.0.0/12":  `{"regexp":{"src":{"value":"172\\.(16|17|18|19|20|21|22|23|24|25|26|27|28|29|30|31)\\..*"}}}`,
		"src=10.1.2.3/32":    `{"term":{"src":{"value":"10.1.2.3"}}}`,
	}
	for in, want := range cases {
		c := &query.Compare{Field: "src", Op: "=", Value: strings.TrimPrefix(in, "src=")}
		got, err := compareQuery(c)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(got)
		if string(b) != want {
			t.Errorf("%s\n got %s\nwant %s", in, b, want)
		}
	}
}

// "All time" on the Search page sends earliest 0, which no default time
// range replaces; only a search sent without one gets the default.
func TestAllTimeIsNotTheDefault(t *testing.T) {
	e := &Engine{Opt: Options{DefaultEarliest: "-15m"}}
	for earliest, want := range map[string]bool{"0": false, "": true, "-1h": true} {
		q, err := query.Parse("*")
		if err != nil {
			t.Fatal(err)
		}
		q.Earliest = earliest
		p, err := e.Compile(q)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(asJSON(p.Body["query"]), `"@timestamp"`); got != want {
			t.Errorf("earliest %q: time range %v, want %v: %s", earliest, got, want, asJSON(p.Body["query"]))
		}
	}
}

type panicStore struct{}

func (panicStore) Search(context.Context, string, map[string]any) (map[string]any, error) {
	panic("a bug in a command")
}

// A panic while a search runs fails that search only: the detection
// scheduler calls Execute outside any HTTP handler.
func TestExecuteRecoversPanic(t *testing.T) {
	res, err := (&Engine{Store: panicStore{}}).Run(context.Background(), `*`)
	if !errors.Is(err, ErrInternal) || res != nil {
		t.Fatalf("Run = %v, %v", res, err)
	}
}

// The time range is half-open, as in Splunk: an event stamped at one
// detection window's end is read by the next window only (DET3-05).
func TestLatestIsExclusive(t *testing.T) {
	p := compile(t, `* earliest=2026-01-01T00:00:00Z latest=2026-01-01T00:05:00Z`)
	got := asJSON(p.Body["query"])
	if !strings.Contains(got, `"gte":"2026-01-01T00:00:00Z"`) || !strings.Contains(got, `"lt":"2026-01-01T00:05:00Z"`) || strings.Contains(got, `"lte"`) {
		t.Errorf("time range %s", got)
	}
}

// latest= is exclusive, and times Signalith works out go as epoch
// milliseconds with no time zone (SRCH3-01, SRCH3-02).
func TestSearchRange(t *testing.T) {
	ny, _ := time.LoadLocation("America/New_York")
	got, _ := json.Marshal(searchRange("-1d@d", "@d", ny))
	if want := `[{"range":{"@timestamp":{"gte":"now-1d/d","lt":"now/d","time_zone":"America/New_York"}}}]`; string(got) != want {
		t.Errorf("snaps: %s", got)
	}
	got, _ = json.Marshal(searchRange("1793404800", "10/31/2026:20:00:00", ny))
	if want := `[{"range":{"@timestamp":{"format":"epoch_millis","gte":1793404800000}}},{"range":{"@timestamp":{"format":"epoch_millis","lt":1793491200000}}}]`; string(got) != want {
		t.Errorf("epoch: %s", got)
	}
	if r := searchRange("0", "", time.UTC); len(r) != 0 {
		t.Errorf("all time: %v", r)
	}
}
