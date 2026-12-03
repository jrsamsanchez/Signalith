// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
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
	got := asJSONString(guardDSL(q, map[string][]string{"mixf": {"day-1"}, "bytes": nil}, guarded))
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
