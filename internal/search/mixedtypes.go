// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// A field a sender adds is mapped by the first value each day's index
// sees, so it can be a keyword on one day and a number on another.
// OpenSearch refuses a text comparison (case-insensitive term, wildcard,
// prefix, regexp, or a range with a text bound) on a number field, and
// fails those shards. guardTextComparisons limits each such comparison
// to the indices that store its field as something other than a number,
// so on the rest it matches nothing (and NOT of it matches), as text
// compared with a number does in Splunk and in memory (SRCH3-08).
// OpenSearch rewrites a terms query on _index that leaves a shard out to
// match_none before it builds the comparison, so that shard never sees
// the comparison.

// rawStore is a store that takes any request, as store.Client does.
type rawStore interface {
	Do(ctx context.Context, method, path string, body any, out any) error
}

// guardTextComparisons returns q with its text comparisons on fields a
// number in some of index's indices guarded, and the fields it guarded,
// none when it changed nothing.
func (e *Engine) guardTextComparisons(ctx context.Context, index string, q map[string]any) (map[string]any, []string) {
	raw, isRaw := e.Store.(rawStore)
	if !isRaw || q == nil {
		return nil, nil
	}
	fields := map[string]bool{}
	walkTextComparisons(q, func(f string) { fields[f] = true })
	if len(fields) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(fields))
	for f := range fields {
		names = append(names, f)
	}
	sort.Strings(names)
	var caps struct {
		Indices []string `json:"indices"`
		Fields  map[string]map[string]struct {
			Indices []string `json:"indices"`
		} `json:"fields"`
	}
	path := "/" + url.PathEscape(index) + "/_field_caps?ignore_unavailable=true&allow_no_indices=true&fields=" + url.QueryEscape(strings.Join(names, ","))
	if err := raw.Do(ctx, http.MethodGet, path, nil, &caps); err != nil {
		return nil, nil
	}
	// For each field a number somewhere: the indices where it is not.
	textIn := map[string][]string{}
	for f, types := range caps.Fields {
		numeric, other := false, []string(nil)
		for t, c := range types {
			if numericTypes[t] {
				numeric = true
				continue
			}
			if len(c.Indices) == 0 {
				// One type for every index that has the field.
				other = append(other, caps.Indices...)
			} else {
				other = append(other, c.Indices...)
			}
		}
		if numeric {
			sort.Strings(other)
			textIn[f] = other
		}
	}
	if len(textIn) == 0 {
		return nil, nil
	}
	guarded := map[string]bool{}
	out := guardDSL(q, textIn, guarded)
	names = names[:0]
	for f := range guarded {
		names = append(names, f)
	}
	sort.Strings(names)
	return out, names
}

// textComparison returns the field of a DSL leaf that compares a field
// with text, or "".
func textComparison(kind string, body map[string]any) string {
	for f, spec := range body {
		if f == indexMeta || f == TimeField || f == StoredRawField {
			return ""
		}
		s, _ := spec.(map[string]any)
		switch kind {
		case "term":
			if ci, _ := s["case_insensitive"].(bool); ci {
				return f
			}
		case "wildcard", "prefix", "regexp":
			return f
		case "range":
			for k, v := range s {
				if str, isStr := v.(string); isStr && k != "format" && k != "time_zone" {
					if _, num := parseNumber(str); !num {
						return f
					}
				}
			}
		}
		return ""
	}
	return ""
}

// walkTextComparisons calls fn with the field of each text comparison in q.
func walkTextComparisons(q map[string]any, fn func(string)) {
	for kind, body := range q {
		b, _ := body.(map[string]any)
		if kind == "bool" {
			for _, clause := range []string{"filter", "must", "should", "must_not"} {
				list, _ := b[clause].([]any)
				for _, c := range list {
					if m, ok := c.(map[string]any); ok {
						walkTextComparisons(m, fn)
					}
				}
			}
			continue
		}
		if f := textComparison(kind, b); f != "" {
			fn(f)
		}
	}
}

// guardDSL copies q, putting each text comparison on a field of textIn
// behind a filter on the indices it lists, and adds those fields to
// guarded.
func guardDSL(q map[string]any, textIn map[string][]string, guarded map[string]bool) map[string]any {
	out := make(map[string]any, len(q))
	for kind, body := range q {
		b, _ := body.(map[string]any)
		if kind == "bool" {
			nb := make(map[string]any, len(b))
			for k, v := range b {
				list, isList := v.([]any)
				if !isList {
					nb[k] = v
					continue
				}
				nl := make([]any, len(list))
				for i, c := range list {
					if m, ok := c.(map[string]any); ok {
						nl[i] = guardDSL(m, textIn, guarded)
					} else {
						nl[i] = c
					}
				}
				nb[k] = nl
			}
			out[kind] = nb
			continue
		}
		f := textComparison(kind, b)
		indices, guard := textIn[f]
		if f == "" || !guard {
			out[kind] = body
			continue
		}
		guarded[f] = true
		if len(indices) == 0 {
			return map[string]any{"match_none": map[string]any{}}
		}
		list := make([]any, len(indices))
		for i, n := range indices {
			list[i] = n
		}
		return boolQuery("filter", []any{
			map[string]any{"terms": map[string]any{indexMeta: list}},
			map[string]any{kind: body},
		})
	}
	return out
}
