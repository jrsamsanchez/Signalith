// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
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

// fieldTypes is how the indices of a search store one field.
type fieldTypes struct {
	// text lists the indices that store it as text (a keyword, or any
	// type other than a number or a boolean), boolean those that store
	// it as a boolean.
	text, boolean []string
	// numeric is set when some index stores it as a number.
	numeric bool
	// kinds counts the kinds of type (text, number, boolean, other).
	kinds int
	// analyzed is set when some index stores it as full text, which has
	// no values a script can read.
	analyzed bool
}

// mixed reports whether a text comparison on the field fails somewhere.
func (t fieldTypes) mixed() bool { return t.numeric || len(t.boolean) > 0 }

// fieldCaps reads how the indices of index store each of names. ok is
// false when the store cannot tell (it takes no other requests); err is
// set when asking failed.
func (e *Engine) fieldCaps(ctx context.Context, index string, names []string) (map[string]fieldTypes, bool, error) {
	raw, isRaw := e.Store.(rawStore)
	if !isRaw || len(names) == 0 {
		return nil, false, nil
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
		return nil, true, err
	}
	out := map[string]fieldTypes{}
	for f, types := range caps.Fields {
		var ft fieldTypes
		kinds := map[string]bool{}
		for t, c := range types {
			in := c.Indices
			if len(in) == 0 {
				// One type for every index that has the field.
				in = caps.Indices
			}
			switch {
			case t == "unmapped":
				continue
			case numericTypes[t]:
				ft.numeric = true
				kinds["number"] = true
			case t == "boolean":
				ft.boolean = append(ft.boolean, in...)
				kinds["boolean"] = true
			default:
				ft.text = append(ft.text, in...)
				kinds["text"] = true
				ft.analyzed = ft.analyzed || t == "text"
			}
		}
		sort.Strings(ft.text)
		sort.Strings(ft.boolean)
		ft.kinds = len(kinds)
		out[f] = ft
	}
	return out, true, nil
}

// guardTypes returns body with the parts that fail on a field stored as
// different types in different indices rewritten, and the fields it
// rewrote, each with whether some events could not be compared as asked:
// each text comparison runs only on the indices where it can (guardDSL),
// terms and composite groups by such a field group by its value as text
// (textGroups), and sums, averages and the like read a field stored as
// text by parsing its numbers (numberAggs). err is set when the field
// types could not be read.
func (e *Engine) guardTypes(ctx context.Context, index string, body map[string]any) (map[string]any, map[string]bool, error) {
	q, _ := body["query"].(map[string]any)
	aggs, _ := body["aggs"].(map[string]any)
	fields := map[string]bool{}
	if q != nil {
		walkTextComparisons(q, func(f string) { fields[f] = true })
	}
	walkGroupFields(aggs, func(f string) { fields[f] = true })
	walkNumberFields(aggs, func(f string) { fields[f] = true })
	names := make([]string, 0, len(fields))
	for f := range fields {
		names = append(names, f)
	}
	types, ok, err := e.fieldCaps(ctx, index, names)
	if !ok || err != nil {
		return nil, nil, err
	}
	guarded := map[string]bool{}
	out := cloneMap(body)
	if q != nil {
		out["query"] = guardDSL(q, types, guarded)
	}
	if aggs != nil {
		out["aggs"] = numberAggs(textGroups(aggs, types, guarded), types, guarded)
	}
	return out, guarded, nil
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

// guardDSL copies q, putting each text comparison on a field stored as
// a number or a boolean somewhere behind a filter on the indices where
// it can run, and adds those fields to guarded. A comparison with true or
// false runs on the boolean indices too.
func guardDSL(q map[string]any, types map[string]fieldTypes, guarded map[string]bool) map[string]any {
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
						nl[i] = guardDSL(m, types, guarded)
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
		ft, known := types[f]
		if f == "" || !known || !ft.mixed() {
			out[kind] = body
			continue
		}
		indices := ft.text
		if kind == "term" && boolValue(b[f]) {
			// true or false also runs where the field is a boolean.
			if !ft.numeric {
				out[kind] = body
				continue
			}
			indices = append(slices.Clone(ft.text), ft.boolean...)
			sort.Strings(indices)
		}
		guarded[f] = true // compared: lossy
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

// boolValue reports whether a term's value is true or false.
func boolValue(spec any) bool {
	s, _ := spec.(map[string]any)
	v := strings.ToLower(fmt.Sprint(s["value"]))
	return v == "true" || v == "false"
}

// groupScript gives a field's values as text, whatever type each index
// stores it as: whole numbers without a fraction, as a search shows them.
const groupScript = `if (!doc.containsKey(params.f)) { return null; }
List out = new ArrayList();
for (def v : doc[params.f]) {
  if (v instanceof Number) {
    double d = ((Number) v).doubleValue();
    if (d == Math.floor(d) && Math.abs(d) < 9.0E15) { out.add(Long.toString((long) d)); } else { out.add(Double.toString(d)); }
  } else {
    out.add(v.toString());
  }
}
return out;`

// walkGroupFields calls fn with the field of each terms group in aggs,
// including composite sources.
func walkGroupFields(aggs map[string]any, fn func(string)) {
	for _, a := range aggs {
		am, _ := a.(map[string]any)
		if t, ok := am["terms"].(map[string]any); ok {
			if f, ok := t["field"].(string); ok {
				fn(f)
			}
		}
		if c, ok := am["composite"].(map[string]any); ok {
			srcs, _ := c["sources"].([]any)
			for _, src := range srcs {
				sm, _ := src.(map[string]any)
				for _, v := range sm {
					vm, _ := v.(map[string]any)
					if t, ok := vm["terms"].(map[string]any); ok {
						if f, ok := t["field"].(string); ok {
							fn(f)
						}
					}
				}
			}
		}
		if sub, ok := am["aggs"].(map[string]any); ok {
			walkGroupFields(sub, fn)
		}
	}
}

// textGroups copies aggs, grouping each terms group on a field stored as
// more than one kind of type by the field's values as text, which
// OpenSearch can merge across indices.
func textGroups(aggs map[string]any, types map[string]fieldTypes, guarded map[string]bool) map[string]any {
	script := func(t map[string]any) map[string]any {
		f, _ := t["field"].(string)
		if ft, ok := types[f]; !ok || ft.kinds < 2 {
			return t
		}
		keepGuard(guarded, f)
		nt := cloneMap(t)
		delete(nt, "field")
		nt["script"] = map[string]any{"source": groupScript, "lang": "painless", "params": map[string]any{"f": f}}
		nt["value_type"] = "string"
		return nt
	}
	out := make(map[string]any, len(aggs))
	for name, a := range aggs {
		am, ok := a.(map[string]any)
		if !ok {
			out[name] = a
			continue
		}
		na := cloneMap(am)
		if t, ok := am["terms"].(map[string]any); ok {
			na["terms"] = script(t)
		}
		if c, ok := am["composite"].(map[string]any); ok {
			nc := cloneMap(c)
			srcs, _ := c["sources"].([]any)
			ns := make([]any, len(srcs))
			for i, src := range srcs {
				sm, _ := src.(map[string]any)
				nsm := make(map[string]any, len(sm))
				for k, v := range sm {
					vm, _ := v.(map[string]any)
					if t, ok := vm["terms"].(map[string]any); ok {
						nvm := cloneMap(vm)
						nvm["terms"] = script(t)
						nsm[k] = nvm
					} else {
						nsm[k] = v
					}
				}
				ns[i] = nsm
			}
			nc["sources"] = ns
			na["composite"] = nc
		}
		if sub, ok := am["aggs"].(map[string]any); ok {
			na["aggs"] = textGroups(sub, types, guarded)
		}
		out[name] = na
	}
	return out
}

// numberAggs are the aggregations that take numbers only, and fail on a
// field an index stores as text.
var numberOnly = map[string]bool{
	"sum": true, "avg": true, "min": true, "max": true, "stats": true, "extended_stats": true,
	"percentiles": true, "percentile_ranks": true, "median_absolute_deviation": true,
}

// numberScript gives a field's values as numbers, whatever type each
// index stores it as: a number as it is, text that is a number parsed,
// and other values (true or false, other text) left out, as Splunk's
// sum and avg skip values that are not numbers.
const numberScript = `if (!doc.containsKey(params.f)) { return null; }
List out = new ArrayList();
for (def v : doc[params.f]) {
  if (v instanceof Number) {
    out.add(((Number) v).doubleValue());
  } else if (v instanceof String) {
    try { out.add(Double.parseDouble(((String) v).trim())); } catch (NumberFormatException e) {}
  }
}
return out;`

// walkNumberFields calls fn with the field of each number-only
// aggregation in aggs, in sub-aggregations too.
func walkNumberFields(aggs map[string]any, fn func(string)) {
	for _, a := range aggs {
		am, _ := a.(map[string]any)
		for kind, spec := range am {
			if !numberOnly[kind] {
				continue
			}
			if sm, ok := spec.(map[string]any); ok {
				if f, ok := sm["field"].(string); ok && f != TimeField {
					fn(f)
				}
			}
		}
		if sub, ok := am["aggs"].(map[string]any); ok {
			walkNumberFields(sub, fn)
		}
	}
}

// numberAggs copies aggs, reading each number-only aggregation on a
// field some index stores as text (a keyword) through numberScript, so
// it runs there too instead of failing that index. Nothing is lost:
// values that are numbers count wherever they are stored.
func numberAggs(aggs map[string]any, types map[string]fieldTypes, guarded map[string]bool) map[string]any {
	out := make(map[string]any, len(aggs))
	for name, a := range aggs {
		am, ok := a.(map[string]any)
		if !ok {
			out[name] = a
			continue
		}
		na := cloneMap(am)
		for kind, spec := range am {
			sm, ok := spec.(map[string]any)
			if !ok || !numberOnly[kind] {
				continue
			}
			f, _ := sm["field"].(string)
			ft, known := types[f]
			if !known || len(ft.text) == 0 || ft.analyzed || f == TimeField {
				continue
			}
			keepGuard(guarded, f)
			ns := cloneMap(sm)
			delete(ns, "field")
			ns["script"] = map[string]any{"source": numberScript, "lang": "painless", "params": map[string]any{"f": f}}
			na[kind] = ns
		}
		if sub, ok := am["aggs"].(map[string]any); ok {
			na["aggs"] = numberAggs(sub, types, guarded)
		}
		out[name] = na
	}
	return out
}

// keepGuard notes f as rewritten without loss, unless a comparison on it
// already lost some.
func keepGuard(guarded map[string]bool, f string) {
	if _, ok := guarded[f]; !ok {
		guarded[f] = false
	}
}
