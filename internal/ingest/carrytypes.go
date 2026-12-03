// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// A field a sender adds is typed by the first value each new index gets.
// Whoever writes first to a new index could so make a field that has held
// numbers for days text there, and a number comparison on it then compares
// text. So Signalith makes the next index of each data model itself, with
// the types it should keep (pins them): before UTC midnight the next day's
// index (or the next month's, for a model stored by month), and a day's
// next part as the day moves to it. A field is pinned as a number when the
// current and the previous index both store it as one, no index of them
// stores it as anything else, and the current one holds values of it; the
// most used first, up to maxCarried. A value of another kind is then kept
// in the event but not as the field, counted, and the type clash names its
// sender (ING-07). True or false is not pinned: OpenSearch refuses an
// event whose value does not fit a boolean field rather than leaving it
// unindexed. An admin can release a field from pinning
// (ingest.unpinned_fields); every pin is written to the audit log.

const (
	// carryBefore is how long before UTC midnight the next indices are
	// made. Events may be dated MaxEventAhead into the future, so they
	// cannot make tomorrow's index before then.
	carryBefore = 3 * time.Hour
	// maxCarried is the most field types one index pins, a small share
	// of the room totalFieldsLimit leaves.
	maxCarried = 100
	// countChunk is how many fields one search counts the use of.
	countChunk = 500
	// pinMeta marks a field's mapping as pinned.
	pinMeta = "signalith_pinned"
)

// target is an index to make with pins, the index it follows (whose
// fields it pins) and the one before that.
type target struct {
	next, from, before string
}

// carryTypes makes the next daily or monthly index of each data model
// written today, with the fields it should keep pinned. rows are the
// indices of the days the check covers.
func (r *Rollover) carryTypes(ctx context.Context, rows []catRow, now time.Time) {
	now = now.UTC()
	midnight := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if midnight.Sub(now) > carryBefore {
		return
	}
	today, yesterday, tomorrow := dayOf(now), dayOf(now.Add(-24*time.Hour)), dayOf(midnight)
	month, lastMonth, nextMonth := datamodel.MonthOf(now), datamodel.MonthOf(now.AddDate(0, 0, -now.Day())), datamodel.MonthOf(midnight)
	exists := map[string]bool{}
	for _, row := range rows {
		exists[row.Index] = true
	}
	var targets []target
	for _, row := range rows {
		var model datamodel.Model
		var from, before string
		if stem, m, ok := datamodel.SplitMonth(row.Index); ok {
			// A monthly index on its month's last day.
			if m != month || nextMonth == month || !strings.HasPrefix(stem, r.Prefix+"-") {
				continue
			}
			var known bool
			if model, known = datamodel.Get(strings.TrimSuffix(stem[len(r.Prefix)+1:], "-")); !known {
				continue
			}
			// Last month, whether stored by month or by day.
			from = row.Index
			before = datamodel.MonthIndexName(r.Prefix, model.Name, lastMonth) + "," + datamodel.MonthIndexName(r.Prefix, model.Name, lastMonth) + ".*"
		} else {
			day, n, ok := datamodel.SplitPart(row.Index)
			if !ok || n != 1 || len(day) <= len(r.Prefix)+len(today)+2 || !strings.HasSuffix(day, "-"+today) || !strings.HasPrefix(day, r.Prefix+"-") {
				continue
			}
			var known bool
			if model, known = datamodel.Get(day[len(r.Prefix)+1 : len(day)-len(today)-1]); !known {
				continue
			}
			// The day's parts, and the day before, by day or in its month.
			from = day + "*"
			before = datamodel.IndexName(r.Prefix, model.Name, yesterday) + "*," + datamodel.MonthIndexName(r.Prefix, model.Name, datamodel.MonthOf(now.Add(-24*time.Hour)))
		}
		next := datamodel.IndexName(r.Prefix, model.Name, tomorrow)
		if nextMonth != month && r.ByMonth != nil && r.ByMonth(model.Name) {
			// A model stored by month starts its next month in a monthly
			// index; a daily one would make it daily for that whole month.
			next = datamodel.MonthIndexName(r.Prefix, model.Name, nextMonth)
		} else if _, _, monthly := datamodel.SplitMonth(row.Index); monthly {
			continue
		}
		if exists[next] {
			continue
		}
		targets = append(targets, target{next: next, from: from, before: before})
	}
	for _, t := range targets {
		r.mu.Lock()
		done := r.carried[t.next]
		r.mu.Unlock()
		if done {
			continue
		}
		if err := r.pinIndex(ctx, t); err != nil {
			if r.Log != nil {
				r.Log.Warn("could not make the next index with the field types of today's; the first value of each field types it",
					"index", t.next, "err", err)
			}
			continue
		}
		r.mu.Lock()
		if r.carried == nil {
			r.carried = map[string]bool{}
		}
		for k := range r.carried {
			if !strings.HasSuffix(k, "-"+tomorrow) && !strings.HasSuffix(k, "-"+nextMonth) {
				delete(r.carried, k)
			}
		}
		r.carried[t.next] = true
		r.mu.Unlock()
	}
}

// pinIndex makes t.next with the fields it should pin, when there are
// any, and writes them to the audit log.
func (r *Rollover) pinIndex(ctx context.Context, t target) error {
	fields, err := r.typesToCarry(ctx, t.from, t.before)
	if err != nil || len(fields) == 0 {
		return err
	}
	made, err := r.makeIndex(ctx, t.next, fields)
	if err != nil {
		return err
	}
	if made {
		// Known at once, before a check lists the index, so the first
		// values written to it are counted against its pins.
		pins := make(map[string]byte, len(fields))
		for f := range fields {
			pins[f] = kindNumber
		}
		r.mu.Lock()
		if r.pins == nil {
			r.pins = map[string]map[string]byte{}
		}
		r.pins[t.next] = pins
		r.mu.Unlock()
	}
	if made && r.Log != nil {
		names := slices.Sorted(func(yield func(string) bool) {
			for f := range fields {
				if !yield(f) {
					return
				}
			}
		})
		r.Log.Info("pinned field types in a new index: a value of another kind is kept in the event but not indexed as the field",
			"audit", true, "action", "ingest.pin_types", "index", t.next, "count", len(names), "fields", strings.Join(names, ","))
	}
	return nil
}

// typesToCarry returns the fields to pin in an index that follows from,
// with before the index (or indices) before it: number fields senders
// added that both store as numbers and no index of them as anything else,
// that from holds values of, and that are not released; the most used
// first, up to maxCarried.
func (r *Rollover) typesToCarry(ctx context.Context, from, before string) (map[string]string, error) {
	var out map[string]struct {
		Mappings struct {
			Properties map[string]any `json:"properties"`
		} `json:"mappings"`
	}
	path := "/" + url.PathEscape(from+","+before) + "/_mapping?ignore_unavailable=true&allow_no_indices=true"
	if err := r.Client.Do(ctx, http.MethodGet, path, nil, &out); err != nil {
		var se *store.Error
		if errors.As(err, &se) && se.Status == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	inFrom := func(index string) bool {
		for _, p := range strings.Split(from, ",") {
			if index == p || strings.HasSuffix(p, "*") && strings.HasPrefix(index, strings.TrimSuffix(p, "*")) {
				return true
			}
		}
		return false
	}
	kinds, clash := map[string]string{}, map[string]bool{}
	onFrom, onBefore := map[string]bool{}, map[string]bool{}
	pinned := map[string]byte{}
	for index, m := range out {
		if inFrom(index) {
			pinnedLeaves("", m.Mappings.Properties, pinned)
		}
		flat := map[string]string{}
		flatten("", m.Mappings.Properties, flat)
		for f, t := range flat {
			if KnownField(f) {
				continue
			}
			k := carriedKind(t)
			if prev, seen := kinds[f]; seen && prev != k {
				clash[f] = true
			}
			kinds[f] = k
			if inFrom(index) {
				onFrom[f] = true
			} else {
				onBefore[f] = true
			}
		}
	}
	// A name that is both a value and an object ("a" and "a.b", in
	// today's parts or across days) is a clash too.
	for f := range kinds {
		for i := strings.IndexByte(f, '.'); i > 0; i = nextDot(f, i) {
			if _, ok := kinds[f[:i]]; ok {
				clash[f], clash[f[:i]] = true, true
			}
		}
	}
	released := r.released()
	var names []string
	for f, k := range kinds {
		if k != "" && !clash[f] && onFrom[f] && onBefore[f] && validFieldName(f) && !released[f] {
			names = append(names, f)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	slices.Sort(names)
	// How many events of from hold each, every candidate counted (a cut
	// before counting would let made-up names crowd real ones out): a
	// field no event holds there any more is not pinned again.
	count := make(map[string]int64, len(names))
	for chunk := range slices.Chunk(names, countChunk) {
		filters := map[string]any{}
		for _, f := range chunk {
			filters[f] = map[string]any{"exists": map[string]any{"field": f}}
		}
		var res struct {
			Aggs struct {
				Use struct {
					Buckets map[string]struct {
						Count int64 `json:"doc_count"`
					} `json:"buckets"`
				} `json:"use"`
			} `json:"aggregations"`
		}
		body := map[string]any{"size": 0, "track_total_hits": false, "aggs": map[string]any{"use": map[string]any{"filters": map[string]any{"filters": filters}}}}
		if err := r.Client.Do(ctx, http.MethodPost, "/"+url.PathEscape(from)+"/_search?ignore_unavailable=true&allow_no_indices=true", body, &res); err != nil {
			return nil, err
		}
		for _, f := range chunk {
			count[f] = res.Aggs.Use.Buckets[f].Count
		}
	}
	var used []string
	for _, f := range names {
		if count[f] > 0 {
			used = append(used, f)
		}
	}
	// Fields the current index was made with a pin for come first, so a
	// newcomer cannot push one out however often it is sent; then the
	// most used.
	slices.SortStableFunc(used, func(a, b string) int {
		if pa, pb := pinned[a] != 0, pinned[b] != 0; pa != pb {
			if pa {
				return -1
			}
			return 1
		}
		return cmp.Compare(count[b], count[a])
	})
	if len(used) > maxCarried {
		if r.Log != nil {
			r.Log.Warn("more number fields to pin than one index takes; those pinned before and then the most used are pinned, the rest are typed by their first value",
				"audit", true, "action", "ingest.pin_budget_full", "index", from, "fields", len(used), "pinned", maxCarried,
				"left_out", strings.Join(used[maxCarried:min(len(used), maxCarried+20)], ","))
		}
		used = used[:maxCarried]
	}
	fields := make(map[string]string, len(used))
	for _, f := range used {
		fields[f] = kinds[f]
	}
	return fields, nil
}

// carriedKind is the type a field keeps: double for any number (as the
// index template maps every number a sender adds), or "" for one left to
// its first value.
func carriedKind(t string) string {
	switch t {
	case "double", "float", "half_float", "scaled_float", "long", "integer", "short", "byte", "unsigned_long":
		return "double"
	}
	return ""
}

// flatten adds the leaf fields of a mapping's properties to out, by
// dotted name, with their types.
func flatten(prefix string, props map[string]any, out map[string]string) {
	for name, v := range props {
		p, _ := v.(map[string]any)
		full := prefix + name
		if sub, ok := p["properties"].(map[string]any); ok {
			flatten(full+".", sub, out)
			continue
		}
		if t, ok := p["type"].(string); ok {
			out[full] = t
		}
	}
}

// makeIndex makes index with fields mapped to their types and marked as
// pinned; the index template applies as to any new index. An index made
// meanwhile (by an early event, or another server) is left as it is, and
// made is false.
func (r *Rollover) makeIndex(ctx context.Context, index string, fields map[string]string) (made bool, err error) {
	props := map[string]any{}
	for f, t := range fields {
		at := props
		parts := strings.Split(f, ".")
		for _, p := range parts[:len(parts)-1] {
			obj, _ := at[p].(map[string]any)
			if obj == nil {
				obj = map[string]any{"properties": map[string]any{}}
				at[p] = obj
			}
			sub, ok := obj["properties"].(map[string]any)
			if !ok {
				return false, fmt.Errorf("field %q is under a field that holds a value", f)
			}
			at = sub
		}
		leaf := parts[len(parts)-1]
		if _, taken := at[leaf]; taken {
			return false, fmt.Errorf("field %q holds fields under it", f)
		}
		at[leaf] = map[string]any{"type": t, "meta": map[string]any{pinMeta: "true"}}
	}
	err = r.Client.Do(ctx, http.MethodPut, "/"+url.PathEscape(index), map[string]any{"mappings": map[string]any{"properties": props}}, nil)
	var se *store.Error
	if errors.As(err, &se) && se.Status == http.StatusBadRequest && strings.Contains(se.Body, "resource_already_exists_exception") {
		return false, nil
	}
	return err == nil, err
}

// nextDot is the index of the next '.' in f after i, or -1.
func nextDot(f string, i int) int {
	if j := strings.IndexByte(f[i+1:], '.'); j >= 0 {
		return i + 1 + j
	}
	return -1
}

// SetReleased sets the fields never to pin (ingest.unpinned_fields).
func (r *Rollover) SetReleased(fields []string) {
	if r == nil {
		return
	}
	m := make(map[string]bool, len(fields))
	for _, f := range fields {
		m[strings.TrimSpace(f)] = true
	}
	r.mu.Lock()
	r.releasedFields = m
	r.mu.Unlock()
}

func (r *Rollover) released() map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.releasedFields
}

// Pinned returns the fields index was made with a type for, as the
// fieldBudget's kinds, once a check has read them (loadPins); nil
// otherwise.
func (r *Rollover) Pinned(index string) map[string]byte {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pins[index]
}

// loadPins reads which fields the indices of rows that are new to this
// server were made with a type for, so the type clashes of their values
// are counted and named whichever server made them.
func (r *Rollover) loadPins(ctx context.Context, rows []catRow) {
	r.mu.Lock()
	var todo []string
	keep := map[string]map[string]byte{}
	// Indices this server just made, which the rows may not list yet.
	writing := map[string]bool{}
	for _, index := range r.write {
		writing[index] = true
	}
	for index, p := range r.pins {
		if r.carried[index] || writing[index] {
			keep[index] = p
		}
	}
	for _, row := range rows {
		if !strings.HasPrefix(row.Index, r.Prefix+"-") {
			continue
		}
		if p, ok := r.pins[row.Index]; ok {
			keep[row.Index] = p
		} else {
			todo = append(todo, row.Index)
		}
	}
	r.pins = keep
	r.mu.Unlock()
	for _, index := range todo {
		var out map[string]struct {
			Mappings struct {
				Properties map[string]any `json:"properties"`
			} `json:"mappings"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/"+url.PathEscape(index)+"/_mapping", nil, &out); err != nil {
			continue // asked again at the next check
		}
		pins := map[string]byte{}
		for _, m := range out {
			pinnedLeaves("", m.Mappings.Properties, pins)
		}
		r.mu.Lock()
		if r.pins == nil {
			r.pins = map[string]map[string]byte{}
		}
		r.pins[index] = pins
		r.mu.Unlock()
	}
}

// pinnedLeaves adds the fields of props marked pinned to out.
func pinnedLeaves(prefix string, props map[string]any, out map[string]byte) {
	for name, v := range props {
		p, _ := v.(map[string]any)
		if sub, ok := p["properties"].(map[string]any); ok {
			pinnedLeaves(prefix+name+".", sub, out)
			continue
		}
		meta, _ := p["meta"].(map[string]any)
		if meta[pinMeta] != "true" {
			continue
		}
		if t, _ := p["type"].(string); carriedKind(t) != "" {
			out[prefix+name] = kindNumber
		}
	}
}
