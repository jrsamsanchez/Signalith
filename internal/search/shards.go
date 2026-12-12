// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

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
// with the deepest cause, and the index it failed on when it names one.
type shardFailure struct{ kind, reason, index string }

// user reports whether the search caused the failure by what it asks.
func (f shardFailure) user() bool {
	return userFailures[f.kind] || strings.Contains(f.reason, "does not support case insensitive")
}

// shardFailures reads a list of failed shards.
func shardFailures(list []any) []shardFailure {
	var out []shardFailure
	for _, x := range list {
		m, _ := x.(map[string]any)
		f := failureOf(m["reason"])
		f.index, _ = m["index"].(string)
		out = append(out, f)
	}
	return out
}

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
	return shardError(shardFailures(list), int(failed), int(total))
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

// shardError is the error for failed shards: a *QueryError when the
// search caused every failure, which names the indices that failed, and
// a plain error, which a detection retries, when any shard failed for
// another reason (down, a timeout, a circuit breaker).
func shardError(fs []shardFailure, failed, total int) error {
	where := "part of the data"
	if total > 0 {
		where = fmt.Sprintf("%d of %d shards", failed, total)
	}
	user := len(fs) > 0
	var indices []string
	for _, x := range fs {
		user = user && x.user()
		if x.index != "" && !slices.Contains(indices, x.index) {
			indices = append(indices, x.index)
		}
	}
	// The reason shown is the first that explains the outcome.
	var f shardFailure
	for _, x := range fs {
		if (user || !x.user()) && x.reason != "" {
			f = x
			break
		}
	}
	reason := cleanReason(f.reason)
	if reason == "" {
		reason = "no reason given"
	}
	if user {
		sort.Strings(indices)
		return &QueryError{
			Msg:  fmt.Sprintf("the search could not run on %s: %s. A field may hold numbers on some days or in some data models and text in others; compare it the way it is stored, or filter it after a pipe with where", where, reason),
			data: true, partial: total > failed, indices: indices,
		}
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
	if errors.Is(err, errAnswersTooLarge) || !errors.As(err, &qe) || !qe.data {
		return resp, err
	}
	guarded, rewrote, cerr := e.guardTypes(ctx, index, body)
	if cerr != nil {
		// Not the search's fault until the types say so: a detection
		// retries the slot.
		slog.Warn("could not read field types after a search failed on some indices", "index", index, "err", cerr)
		return nil, fmt.Errorf("the search failed on part of the data, and the field types that would say why could not be read: %w", cerr)
	}
	if len(rewrote) > 0 {
		fields := slices.Sorted(maps.Keys(rewrote))
		// In place, so the later pages of the same search use it too.
		for _, k := range []string{"query", "aggs"} {
			if v, ok := guarded[k]; ok && v != nil {
				body[k] = v
			}
		}
		notesFrom(ctx).addMixed(rewrote)
		slog.Info("search ran around fields some indices store as numbers or booleans and others as text", "index", index, "fields", fields)
		resp, err = e.searchOnce(ctx, index, body)
		if !errors.As(err, &qe) || !qe.data {
			return resp, err
		}
	}
	// It still fails on some indices while others answer: what they
	// hold, not what it asks, is the cause. It runs without them and
	// says so, rather than failing for good.
	if !qe.partial || len(qe.indices) == 0 {
		return nil, err
	}
	// Out of the index list, not by a filter: a shard checks an
	// aggregation's field before it matches anything.
	without, werr := e.withoutIndices(ctx, index, qe.indices)
	if werr != nil {
		return nil, werr
	}
	if without == "" {
		// Nothing left to search: it fails as it did.
		return nil, err
	}
	notesFrom(ctx).addSkipped(qe.indices)
	slog.Warn("search left out indices it failed on", "index", index, "skipped", qe.indices, "reason", qe.Msg)
	return e.searchOnce(ctx, without, body)
}

// MaxStoreAnswer caps one answer OpenSearch sends a search. 10,000
// events of several KB each fit.
const MaxStoreAnswer = 128 << 20

// maxStoreAnswer is MaxStoreAnswer, lower in tests.
var maxStoreAnswer int64 = MaxStoreAnswer

// errAnswersTooLarge is a search whose answers from OpenSearch come to
// more than its budgets allow. An event search meeting it reads fewer
// events instead (fetchFewer). What the indices hold caused it, not the
// query, so it is a data error: a detection retries the slot.
var errAnswersTooLarge = &QueryError{Msg: fmt.Sprintf("the events or groups this search reads come to more than the %d MB one search may read; narrow it with a shorter time range or more search terms, or count with stats right after the search", MaxRequestAnswers>>20), data: true}

func (e *Engine) searchOnce(ctx context.Context, index string, body map[string]any) (map[string]any, error) {
	// An empty list, or one that starts with an exclusion, means every
	// index the login can read.
	if index == "" || strings.HasPrefix(index, "-") {
		return nil, fmt.Errorf("search: no index to search in %q", index)
	}
	// Each answer draws from the request's and the server's budgets of
	// answer bytes (answerbudget.go), and is capped at what is left of
	// them and at maxStoreAnswer, for every search, background ones
	// included (DATA-05).
	b := requestBudgetFrom(ctx)
	if b == nil {
		var done func()
		ctx, done = WithRequestBudget(ctx)
		defer done()
		b = requestBudgetFrom(ctx)
	}
	want := min(maxStoreAnswer, b.left.Load())
	if want <= 0 {
		return nil, errAnswersTooLarge
	}
	bg, _ := ctx.Value(backgroundKey{}).(bool)
	gate := &fetchGate{ctx: ctx, wait: e.opts().QueueWait, background: bg, budget: b}
	var read atomic.Int64
	var resp map[string]any
	var err error
	func() {
		// What was taken and not kept goes back, to the request and to
		// the server, even if the store panics (execute recovers).
		defer func() {
			kept := min(read.Load(), gate.taken)
			answersInFlight.release(gate.taken - kept)
			b.left.Add(gate.taken - kept)
			b.held.Add(kept)
		}()
		sctx := store.WithReadGate(store.WithReadMeter(store.WithMaxResponse(ctx, want), &read), gate)
		resp, err = e.Store.Search(sctx, index, body)
	}()
	if errors.Is(err, store.ErrResponseTooLarge) || errors.Is(err, errRequestFull) {
		return nil, errAnswersTooLarge
	}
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
	if len(body.Error.Failed) > 0 {
		list := make([]any, len(body.Error.Failed))
		for i, f := range body.Error.Failed {
			list[i] = f
		}
		fs := shardFailures(list)
		qerr := shardError(fs, len(fs), len(fs))
		var qe *QueryError
		if !errors.As(qerr, &qe) {
			return err
		}
		qe.Err = err
		return qe
	}
	var f shardFailure
	if len(body.Error.RootCause) > 0 {
		f = failureOf(body.Error.RootCause[0])
	}
	if f.reason == "" && body.Error.CausedBy != nil {
		f = failureOf(body.Error.CausedBy)
	}
	if f.reason == "" || !f.user() {
		return err
	}
	reason := cleanReason(f.reason)
	if reason == "" {
		return err
	}
	if se.Status >= 500 {
		// OpenSearch could not merge what the shards gave, as when a
		// field is a number in one index and text in another.
		return &QueryError{Msg: fmt.Sprintf("OpenSearch could not combine the search's results: %s", reason), Err: err, data: true}
	}
	return &QueryError{Msg: fmt.Sprintf("OpenSearch could not run the search: %s", reason), Err: err}
}

// withoutIndices is the index list with failed left out. A name in the
// list without a wildcard is dropped when it is one of failed, or when
// no index of that name exists: OpenSearch's security plugin refuses a
// list that names a missing index and excludes one with "-name".
// failed matched by a wildcard are excluded with ",-name".
func (e *Engine) withoutIndices(ctx context.Context, index string, failed []string) (string, error) {
	exists, err := e.concreteIndices(ctx, index)
	if err != nil {
		return "", err
	}
	drop := map[string]bool{}
	for _, n := range failed {
		drop[n] = true
	}
	var keep []string
	wild := false
	for _, it := range strings.Split(index, ",") {
		if strings.ContainsAny(it, "*?") || strings.HasPrefix(it, "-") {
			wild = wild || !strings.HasPrefix(it, "-")
			keep = append(keep, it)
			continue
		}
		if drop[it] || (exists != nil && !exists[it]) {
			continue
		}
		keep = append(keep, it)
	}
	if !wild {
		// Without a positive wildcard, only names count; a list of
		// exclusions alone would mean every other index.
		positive := slices.DeleteFunc(keep, func(it string) bool { return strings.HasPrefix(it, "-") })
		return strings.Join(positive, ","), nil
	}
	for _, n := range failed {
		keep = append(keep, "-"+n)
	}
	return strings.Join(keep, ","), nil
}

// concreteIndices reads which indices the list matches, or nil when the
// store cannot tell.
func (e *Engine) concreteIndices(ctx context.Context, index string) (map[string]bool, error) {
	raw, isRaw := e.Store.(rawStore)
	if !isRaw {
		return nil, nil
	}
	var caps struct {
		Indices []string `json:"indices"`
	}
	path := "/" + url.PathEscape(index) + "/_field_caps?ignore_unavailable=true&allow_no_indices=true&fields=_index"
	if err := raw.Do(ctx, http.MethodGet, path, nil, &caps); err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(caps.Indices))
	for _, n := range caps.Indices {
		out[n] = true
	}
	return out, nil
}
