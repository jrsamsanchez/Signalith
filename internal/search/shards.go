// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// A search answers for all the data it names or not at all: OpenSearch
// answers 200 when only some shards failed, with the rest's results, and
// those are never passed on as the whole answer (SRCH3-04). A failure the
// search itself caused, such as text compared with a field stored as a
// number, is the user's to fix: a *QueryError with OpenSearch's reason
// (SRCH3-08). Anything else (a shard down, a timeout, a circuit breaker)
// is an error of its own.

// userFailures are the OpenSearch error types a search causes by what it
// asks, rather than by the state of the cluster.
var userFailures = map[string]bool{
	"query_shard_exception": true, "illegal_argument_exception": true, "number_format_exception": true,
	"parse_exception": true, "x_content_parse_exception": true, "parsing_exception": true,
	"class_cast_exception": true, "search_parse_exception": true, "aggregation_execution_exception": true,
}

// shardFailure is one failure OpenSearch reports, its type and reason
// with the deepest cause.
type shardFailure struct{ kind, reason string }

func failureOf(v any) shardFailure {
	m, _ := v.(map[string]any)
	f := shardFailure{}
	f.kind, _ = m["type"].(string)
	f.reason, _ = m["reason"].(string)
	// The cause holds the reason a user can act on.
	for c, ok := m["caused_by"].(map[string]any); ok; c, ok = c["caused_by"].(map[string]any) {
		t, _ := c["type"].(string)
		r, _ := c["reason"].(string)
		if r != "" && cleanReason(r) != "" {
			f.kind, f.reason = t, r
		}
	}
	return f
}

// failedSearch turns failed shards, and a search that timed out, into an
// error; it is nil for a complete answer.
func failedSearch(resp map[string]any) error {
	if t, _ := resp["timed_out"].(bool); t {
		return errors.New("the search timed out in OpenSearch before every shard answered; narrow the time range or the search and try again")
	}
	sh, _ := resp["_shards"].(map[string]any)
	failed, _ := asFloat(fmt.Sprint(sh["failed"]))
	if failed <= 0 {
		return nil
	}
	total, _ := asFloat(fmt.Sprint(sh["total"]))
	list, _ := sh["failures"].([]any)
	var f shardFailure
	for _, x := range list {
		m, _ := x.(map[string]any)
		if f = failureOf(m["reason"]); f.reason != "" {
			break
		}
	}
	return shardError(f, int(failed), int(total))
}

// maxReason bounds the OpenSearch reason a search error passes on.
const maxReason = 300

// cleanReason is the part of an OpenSearch reason a user may see: never
// the query it quotes after "failed to create query:", which holds the
// filters Signalith adds (scope, time bounds, fencing), and at most
// maxReason characters.
func cleanReason(r string) string {
	if i := strings.Index(r, "failed to create query"); i >= 0 {
		r = strings.TrimRight(strings.TrimSpace(r[:i]), ":;,")
	}
	if rs := []rune(r); len(rs) > maxReason {
		r = string(rs[:maxReason]) + "…"
	}
	return r
}

func shardError(f shardFailure, failed, total int) error {
	where := "part of the data"
	if total > 0 {
		where = fmt.Sprintf("%d of %d shards", failed, total)
	}
	reason := cleanReason(f.reason)
	if reason == "" {
		reason = "no reason given"
	}
	if userFailures[f.kind] || strings.Contains(reason, "does not support case insensitive") {
		return &QueryError{Msg: fmt.Sprintf("the search could not run on %s: %s. A field may hold numbers on some days or in some data models and text in others; compare it the way it is stored, or filter it after a pipe with where", where, reason)}
	}
	return fmt.Errorf("the search failed on %s, so its results would be incomplete: %s", where, reason)
}

// searchStore runs a search request, failing it when any shard failed.
// A search that failed because it compares a field with text where some
// indices store the field as a number runs once more with those
// comparisons limited to the indices that store it as text: on the
// others it matches nothing, as in Splunk, rather than failing the whole
// search, and a scheduled detection over such days keeps running.
func (e *Engine) searchStore(ctx context.Context, index string, body map[string]any) (map[string]any, error) {
	resp, err := e.searchOnce(ctx, index, body)
	var qe *QueryError
	if !errors.As(err, &qe) {
		return resp, err
	}
	q, _ := body["query"].(map[string]any)
	guarded, fields := e.guardTextComparisons(ctx, index, q)
	if len(fields) == 0 {
		return resp, err
	}
	// In place, so the later pages of the same search use it too.
	body["query"] = guarded
	slog.Info("search compared text with fields some indices store as numbers; those indices were skipped for them", "index", index, "fields", fields)
	resp, err = e.searchOnce(ctx, index, body)
	if resp != nil {
		resp[mixedFieldsKey] = fields
	}
	return resp, err
}

// mixedFieldsKey is where searchStore puts, in a response, the fields
// whose text comparisons it skipped on the indices that store them as
// numbers. OpenSearch never uses the key.
const mixedFieldsKey = "signalith_mixed_fields"

func (e *Engine) searchOnce(ctx context.Context, index string, body map[string]any) (map[string]any, error) {
	resp, err := e.Store.Search(ctx, index, body)
	if err != nil {
		return nil, storeSearchError(err)
	}
	if err := failedSearch(resp); err != nil {
		// The whole failure, query and all, only in the server's log.
		sh, _ := resp["_shards"].(map[string]any)
		slog.Warn("search failed on some shards", "index", index, "timed_out", resp["timed_out"], "failures", sh["failures"])
		return nil, err
	}
	return resp, nil
}

// storeSearchError makes OpenSearch's refusal of a search the search
// caused (400, or every shard failing on the query) a *QueryError.
func storeSearchError(err error) error {
	var se *store.Error
	if !errors.As(err, &se) || se.Status < 400 || se.Status >= 600 {
		return err
	}
	var body struct {
		Error struct {
			Type      string           `json:"type"`
			Reason    string           `json:"reason"`
			RootCause []map[string]any `json:"root_cause"`
			Failed    []map[string]any `json:"failed_shards"`
			CausedBy  map[string]any   `json:"caused_by"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(se.Body), &body) != nil {
		return err
	}
	var f shardFailure
	for _, s := range body.Error.Failed {
		if f = failureOf(s["reason"]); f.reason != "" {
			break
		}
	}
	if f.reason == "" && len(body.Error.RootCause) > 0 {
		f = failureOf(body.Error.RootCause[0])
	}
	if f.reason == "" && body.Error.CausedBy != nil {
		f = failureOf(body.Error.CausedBy)
	}
	if f.reason == "" || !(userFailures[f.kind] || strings.Contains(f.reason, "does not support case insensitive")) {
		return err
	}
	reason := cleanReason(f.reason)
	if reason == "" {
		return err
	}
	return &QueryError{Msg: fmt.Sprintf("OpenSearch could not run the search: %s", reason), Err: err}
}
