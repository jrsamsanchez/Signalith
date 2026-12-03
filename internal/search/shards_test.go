// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// A failed search says why, but never repeats the query OpenSearch
// quotes, which holds the filters Signalith adds, and stays short.
func TestFailedSearchReason(t *testing.T) {
	quoted := `failed to create query: {"bool":{"filter":[{"term":{"tenant":"acme"}},{"range":{"@timestamp":{"gte":1}}}]}}`
	resp := map[string]any{"_shards": map[string]any{"total": 8, "failed": 1, "failures": []any{
		map[string]any{"reason": map[string]any{"type": "query_shard_exception", "reason": quoted,
			"caused_by": map[string]any{"type": "number_format_exception", "reason": `For input string: "abc"`}}},
	}}}
	err := failedSearch(resp)
	var qe *QueryError
	if !errors.As(err, &qe) || strings.Contains(err.Error(), "tenant") || !strings.Contains(err.Error(), `For input string: "abc"`) || !strings.Contains(err.Error(), "1 of 8 shards") {
		t.Errorf("err = %v", err)
	}
	// Only the quoting reason: nothing of it is passed on.
	resp["_shards"].(map[string]any)["failures"] = []any{map[string]any{"reason": map[string]any{"type": "query_shard_exception", "reason": quoted}}}
	if err := failedSearch(resp); err == nil || strings.Contains(err.Error(), "tenant") || strings.Contains(err.Error(), "@timestamp") {
		t.Errorf("err = %v", err)
	}
	// A long reason is cut, on either branch.
	resp["_shards"].(map[string]any)["failures"] = []any{map[string]any{"reason": map[string]any{"type": "circuit_breaking_exception", "reason": strings.Repeat("x", 5000)}}}
	if err := failedSearch(resp); err == nil || len(err.Error()) > 600 {
		t.Errorf("long reason: %d bytes", len(err.Error()))
	}
	if err := failedSearch(map[string]any{"_shards": map[string]any{"total": 2, "failed": 0}}); err != nil {
		t.Errorf("complete search: %v", err)
	}
	if err := failedSearch(map[string]any{"timed_out": true}); err == nil {
		t.Error("a search that timed out passed")
	}
}

// Text comparisons on a field some indices store as a number are limited
// to the indices that store it as text; others are left alone.
func TestGuardDSL(t *testing.T) {
	q := map[string]any{"bool": map[string]any{"filter": []any{
		map[string]any{"term": map[string]any{"mixf": map[string]any{"value": "abc", "case_insensitive": true}}},
		map[string]any{"term": map[string]any{"mixf": map[string]any{"value": "5"}}},
		map[string]any{"bool": map[string]any{"must_not": []any{
			map[string]any{"wildcard": map[string]any{"mixf": map[string]any{"value": "a*"}}},
		}}},
		map[string]any{"range": map[string]any{"bytes": map[string]any{"gt": "abc"}}},
		map[string]any{"term": map[string]any{"user": map[string]any{"value": "bob", "case_insensitive": true}}},
	}, "minimum_should_match": 1}}
	var fields []string
	walkTextComparisons(q, func(f string) { fields = append(fields, f) })
	if strings.Join(fields, ",") != "mixf,mixf,bytes,user" {
		t.Errorf("fields %v", fields)
	}
	guarded := map[string]bool{}
	got := asJSONString(guardDSL(q, map[string]fieldTypes{"mixf": {text: []string{"day-1"}, numeric: true, kinds: 2}, "bytes": {numeric: true, kinds: 1}, "user": {text: []string{"day-1", "day-2"}, kinds: 1}}, guarded))
	want := `{"bool":{"filter":[{"bool":{"filter":[{"terms":{"_index":["day-1"]}},{"term":{"mixf":{"case_insensitive":true,"value":"abc"}}}]}},{"term":{"mixf":{"value":"5"}}},{"bool":{"must_not":[{"bool":{"filter":[{"terms":{"_index":["day-1"]}},{"wildcard":{"mixf":{"value":"a*"}}}]}}]}},{"match_none":{}},{"term":{"user":{"case_insensitive":true,"value":"bob"}}}],"minimum_should_match":1}}`
	if len(guarded) != 2 || !guarded["mixf"] || !guarded["bytes"] || got != want {
		t.Errorf("guarded:\n%s\nwant\n%s", got, want)
	}
}

func asJSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// The in-memory matcher splits words where the raw text's analyzer does.
func TestTextWords(t *testing.T) {
	got := strings.Join(textWords("ws1.corp mimikatz.exe 10.0.1.5 a.1 user_x seq=A17 end.", false), " ")
	if got != "ws1 corp mimikatz.exe 10.0.1.5 a 1 user_x seq a17 end" {
		t.Errorf("words %q", got)
	}
	m := &matcher{}
	for term, want := range map[string]bool{"corp": true, "ws1": true, "ws1.corp": true, "mimikatz": true, "10.0.1": true, "10.0.1.50": false, "rp": false} {
		if got := m.textMatch("ws1.corp ran mimikatz.exe from 10.0.1.5", term); got != want {
			t.Errorf("%s: %v", term, got)
		}
	}
}

// capsStore is a fakeStore that also answers _field_caps, or fails it.
type capsStore struct {
	fakeStore
	caps string
	err  error
}

func (c *capsStore) Do(_ context.Context, _, _ string, _ any, out any) error {
	if c.err != nil {
		return c.err
	}
	return json.Unmarshal([]byte(c.caps), out)
}

const partialFailure = `{"_shards":{"total":3,"failed":1,"failures":[{"index":"day-3","reason":{"type":"illegal_argument_exception","reason":"Field [mixs] of type [keyword] is not supported for aggregation [sum]"}}]},"hits":{"total":{"value":0},"hits":[]}}`

// A search is a query error only when the search caused every failure;
// one shard down makes it an error a detection retries.
func TestShardFailureKinds(t *testing.T) {
	user := shardFailure{kind: "illegal_argument_exception", reason: "bad", index: "day-1"}
	down := shardFailure{kind: "node_not_connected_exception", reason: "gone", index: "day-2"}
	var qe *QueryError
	if err := shardError([]shardFailure{user, down}, 2, 3); errors.As(err, &qe) {
		t.Errorf("a shard down too: %v, want a plain error", err)
	}
	if err := shardError([]shardFailure{down, user}, 2, 3); errors.As(err, &qe) {
		t.Errorf("a shard down first: %v, want a plain error", err)
	}
	err := shardError([]shardFailure{user}, 1, 3)
	if !errors.As(err, &qe) || !qe.data || !qe.partial || fmt.Sprint(qe.indices) != "[day-1]" {
		t.Errorf("one shard the search failed on: %#v", err)
	}
	if err := shardError([]shardFailure{user}, 3, 3); !errors.As(err, &qe) || qe.partial {
		t.Errorf("every shard: %#v", err)
	}
	// OpenSearch could not merge a field's groups across types.
	reduce := &store.Error{Status: 500, Body: `{"error":{"root_cause":[],"type":"search_phase_execution_exception","failed_shards":[],"caused_by":{"type":"aggregation_execution_exception","reason":"the field existed as two different types"}}}`}
	if err := storeSearchError(reduce); !errors.As(err, &qe) || !qe.data {
		t.Errorf("a merge failure: %#v", err)
	}
	// A search that fails everywhere on what it asks stays a query error.
	bad := &store.Error{Status: 400, Body: `{"error":{"root_cause":[{"type":"query_shard_exception","reason":"bad regexp"}],"type":"search_phase_execution_exception","failed_shards":[{"index":"a","reason":{"type":"query_shard_exception","reason":"bad regexp"}},{"index":"b","reason":{"type":"query_shard_exception","reason":"bad regexp"}}]}}`}
	if err := storeSearchError(bad); !errors.As(err, &qe) || qe.partial {
		t.Errorf("a bad regexp: %#v", err)
	}
}

// When the field types cannot be read after a search failed on some
// indices, the error is one a detection retries, not a query error that
// skips its slot.
func TestFieldCapsFailureIsRetried(t *testing.T) {
	fs := &capsStore{fakeStore: fakeStore{responses: []string{partialFailure}}, err: errors.New("connection reset")}
	_, err := (&Engine{Store: fs}).Run(context.Background(), `mixs=abc | stats count`)
	var qe *QueryError
	if err == nil || errors.As(err, &qe) {
		t.Errorf("field types unreadable: %v, want a plain error", err)
	}
	// With the types read, the search runs without the index and says so.
	ok := `{"hits":{"total":{"value":2},"hits":[]},"aggregations":{"m0":{"value":30}}}`
	fs = &capsStore{fakeStore: fakeStore{responses: []string{partialFailure, ok}}, caps: `{"indices":["day-1","day-3"],"fields":{}}`}
	res, err := (&Engine{Store: fs}).Run(context.Background(), `* | stats sum(mixs)`)
	if err != nil || fmt.Sprint(res.SkippedIndices) != "[day-3]" || !strings.HasSuffix(fs.indexes[1], ",-day-3") {
		t.Errorf("skipped %v, indexes %v, %v", res, fs.indexes, err)
	}
}

// A name with no wildcard is dropped when it failed or is missing, since
// OpenSearch's security plugin refuses a missing name next to "-name".
func TestWithoutIndices(t *testing.T) {
	e := &Engine{Store: &capsStore{caps: `{"indices":["p-a-2026.11.30","p-a-2026.12.01","p-a-2026.12"]}`}}
	cases := map[string]string{
		"p-a-2026.11.30*,p-a-2026.11,p-a-2026.12.01*": "p-a-2026.11.30*,p-a-2026.12.01*,-p-a-2026.11.30",
		"p-a-2026.11.30*,p-a-2026.12,p-a-2026.12.01*": "p-a-2026.11.30*,p-a-2026.12,p-a-2026.12.01*,-p-a-2026.11.30",
		"p-a-2026.11.30,p-a-2026.12.01":               "p-a-2026.12.01",
		"p-a-2026.11.30":                              "",
		"p-a-2026.11.30,p-a-2026.11,-p-x":             "",
	}
	for in, want := range cases {
		if got, err := e.withoutIndices(context.Background(), in, []string{"p-a-2026.11.30"}); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	// Nothing left: the search fails as it did, never runs on every index.
	fs := &capsStore{fakeStore: fakeStore{responses: []string{partialFailure}}, caps: `{"indices":["day-3"],"fields":{}}`}
	if _, err := (&Engine{Store: fs}).searchStore(context.Background(), "day-3", map[string]any{}); err == nil || len(fs.indexes) != 1 {
		t.Errorf("only the failed index: %v, searched %v", err, fs.indexes)
	}
	if _, err := (&Engine{}).searchOnce(context.Background(), "-day-3", nil); err == nil {
		t.Error("searched a list that starts with an exclusion")
	}
	if _, err := (&Engine{Store: &capsStore{err: errors.New("down")}}).withoutIndices(context.Background(), "p-*", []string{"p-1"}); err == nil {
		t.Error("indices unreadable: no error")
	}
}

// true and false run on boolean indices; other text runs only on text
// ones. Groups by a field stored as more than one kind of type group its
// values as text.
func TestGuardBooleansAndGroups(t *testing.T) {
	types := map[string]fieldTypes{"flag": {text: []string{"d3"}, boolean: []string{"d1", "d2"}, kinds: 2}, "grp": {text: []string{"d3"}, numeric: true, kinds: 2}}
	g := map[string]bool{}
	yes := map[string]any{"term": map[string]any{"flag": map[string]any{"value": "yes", "case_insensitive": true}}}
	if got := asJSONString(guardDSL(yes, types, g)); got != `{"bool":{"filter":[{"terms":{"_index":["d3"]}},{"term":{"flag":{"case_insensitive":true,"value":"yes"}}}]}}` || !g["flag"] {
		t.Errorf("flag=yes: %s", got)
	}
	g = map[string]bool{}
	tr := map[string]any{"term": map[string]any{"flag": map[string]any{"value": "true", "case_insensitive": true}}}
	if got := asJSONString(guardDSL(tr, types, g)); got != asJSONString(tr) || len(g) != 0 {
		t.Errorf("flag=true: %s", got)
	}
	aggs := map[string]any{"groups": map[string]any{"composite": map[string]any{"sources": []any{
		map[string]any{"grp": map[string]any{"terms": map[string]any{"field": "grp", "missing_bucket": true}}},
		map[string]any{"user": map[string]any{"terms": map[string]any{"field": "user"}}},
	}}}}
	g = map[string]bool{}
	got := asJSONString(textGroups(aggs, types, g))
	if !strings.Contains(got, `"params":{"f":"grp"}`) || !strings.Contains(got, `"missing_bucket":true`) || !strings.Contains(got, `{"terms":{"field":"user"}}`) || g["grp"] {
		t.Errorf("groups: %s", got)
	}
	if lossy, ok := g["grp"]; !ok || lossy {
		t.Errorf("grp noted %v %v, want a rewrite that loses nothing", ok, lossy)
	}
}

// A sum, average or percentile on a field some index stores as text
// reads its numbers through a script, so no index is left out; a field
// stored as a number everywhere, or as full text, is left as it is.
func TestNumberAggs(t *testing.T) {
	types := map[string]fieldTypes{
		"mixs":  {text: []string{"d1"}, numeric: true, kinds: 2},
		"txt":   {text: []string{"d1"}, kinds: 1},
		"bytes": {numeric: true, kinds: 1},
		"msg":   {text: []string{"d1"}, kinds: 1, analyzed: true},
	}
	aggs := map[string]any{
		"m0": map[string]any{"sum": map[string]any{"field": "mixs"}},
		"m1": map[string]any{"percentiles": map[string]any{"field": "txt", "percents": []any{50}}},
		"m2": map[string]any{"avg": map[string]any{"field": "bytes"}},
		"m3": map[string]any{"max": map[string]any{"field": "msg"}},
		"by": map[string]any{"terms": map[string]any{"field": "user"}, "aggs": map[string]any{
			"m4": map[string]any{"extended_stats": map[string]any{"field": "mixs"}},
		}},
	}
	var seen []string
	walkNumberFields(aggs, func(f string) { seen = append(seen, f) })
	if len(seen) != 5 {
		t.Errorf("number fields %v", seen)
	}
	g := map[string]bool{}
	got := numberAggs(aggs, types, g)
	js := func(k string) string { return asJSONString(got[k]) }
	if !strings.Contains(js("m0"), `"params":{"f":"mixs"}`) || strings.Contains(js("m0"), `"field"`) {
		t.Errorf("sum on mixed field: %s", js("m0"))
	}
	if !strings.Contains(js("m1"), `"params":{"f":"txt"}`) || !strings.Contains(js("m1"), `"percents":[50]`) {
		t.Errorf("percentile on text field: %s", js("m1"))
	}
	if js("m2") != `{"avg":{"field":"bytes"}}` || js("m3") != `{"max":{"field":"msg"}}` {
		t.Errorf("left as they are: %s %s", js("m2"), js("m3"))
	}
	if !strings.Contains(js("by"), `"params":{"f":"mixs"}`) || !strings.Contains(js("by"), `"terms":{"field":"user"}`) {
		t.Errorf("sub-aggregation: %s", js("by"))
	}
	if lossy, ok := g["mixs"]; !ok || lossy || len(g) != 2 {
		t.Errorf("noted %v", g)
	}
}

// index= in OR form names Signalith's indices as a leading index= must,
// and reads risk events when it names them.
func TestIndexTermsPattern(t *testing.T) {
	e := &Engine{Opt: Options{IndexPrefix: "signalith"}}
	for src, want := range map[string]string{
		"index=signalith-a-* OR index=signalith-b-*":          "signalith-*,-signalith-risk-*",
		"index=signalith-risk-* OR index=signalith-b-*":       "signalith-*",
		"index=signalith-ri* OR index=signalith-b-*":          "signalith-*",
		"index=signalith-a-* NOT index=signalith-risk-*":      "signalith-a-*",
		"index=signalith-a-* OR index=other-*":                "error",
		"user=bob OR index=signalith.t.acme-authentication-*": "error",
	} {
		q, err := query.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.IndexPattern(q)
		var qe *QueryError
		if errors.As(err, &qe) {
			got = "error"
		}
		if got != want {
			t.Errorf("%s: %q, %v, want %q", src, got, err, want)
		}
	}
}
