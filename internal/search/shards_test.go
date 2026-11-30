// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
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
