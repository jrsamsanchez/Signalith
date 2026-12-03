// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// A field a sender adds is typed by the first value each day's index
// gets. Whoever writes first in a new day could so make a field that has
// held numbers for days text for that day, and a number comparison on it
// then compares text. Before midnight, carryTypes makes tomorrow's index
// of each data model stored by day with the types of today's: every
// field a sender added that today's (and yesterday's) indices all store
// as a number, or all as true or false, keeps that type. A value of
// another kind is then kept in the event but not as the field, and the
// type clash names its sender (ING-07). A field whose type already
// differs between those days is left to the first value, as before, so
// one sender cannot fix the type of a field others send as text.

const (
	// carryBefore is how long before UTC midnight tomorrow's indices are
	// made. Events may be dated MaxEventAhead into the future, so they
	// cannot make tomorrow's index before then.
	carryBefore = 3 * time.Hour
	// maxCarried is the most field types one index carries over, a small
	// share of the room totalFieldsLimit leaves.
	maxCarried = 100
)

// carryTypes makes tomorrow's daily index of each data model with today's
// daily index and none tomorrow yet, with the types of the fields senders
// added that it should keep. rows are the indices of the days the check
// covers.
func (r *Rollover) carryTypes(ctx context.Context, rows []catRow, now time.Time) {
	now = now.UTC()
	midnight := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if midnight.Sub(now) > carryBefore {
		return
	}
	today, yesterday, tomorrow := dayOf(now), dayOf(now.Add(-24*time.Hour)), dayOf(midnight)
	exists := map[string]bool{}
	for _, row := range rows {
		exists[row.Index] = true
	}
	for _, row := range rows {
		day, n, ok := datamodel.SplitPart(row.Index)
		if !ok || n != 1 || !strings.HasSuffix(day, "-"+today) || !strings.HasPrefix(day, r.Prefix+"-") {
			continue
		}
		model, known := datamodel.Get(day[len(r.Prefix)+1 : len(day)-len(today)-1])
		if !known {
			continue
		}
		next := datamodel.IndexName(r.Prefix, model.Name, tomorrow)
		// A model stored by month starts its next month in a monthly
		// index: a daily one would make it daily for that whole month.
		if exists[next] || (datamodel.MonthOf(midnight) != datamodel.MonthOf(now) && r.ByMonth != nil && r.ByMonth(model.Name)) {
			continue
		}
		r.mu.Lock()
		done := r.carried[next]
		r.mu.Unlock()
		if done {
			continue
		}
		fields, err := r.typesToCarry(ctx, day, datamodel.IndexName(r.Prefix, model.Name, yesterday))
		if err == nil && len(fields) > 0 {
			err = r.makeIndex(ctx, next, fields)
		}
		if err != nil {
			if r.Log != nil {
				r.Log.Warn("could not make tomorrow's index with today's field types; the first value of each field types it, as on any day",
					"index", next, "err", err)
			}
			continue
		}
		r.mu.Lock()
		if r.carried == nil {
			r.carried = map[string]bool{}
		}
		for k := range r.carried {
			if !strings.HasSuffix(k, "-"+tomorrow) {
				delete(r.carried, k)
			}
		}
		r.carried[next] = true
		r.mu.Unlock()
		if len(fields) > 0 && r.Log != nil {
			r.Log.Info("made tomorrow's index with the types of the fields senders added today", "index", next, "fields", len(fields))
		}
	}
}

// typesToCarry reads the mappings of today's index of a model (and its
// parts) and yesterday's, and returns the fields senders added that all
// of them that have the field store as a number, or all as a boolean.
func (r *Rollover) typesToCarry(ctx context.Context, today, yesterday string) (map[string]string, error) {
	var out map[string]struct {
		Mappings struct {
			Properties map[string]any `json:"properties"`
		} `json:"mappings"`
	}
	path := "/" + url.PathEscape(today+"*,"+yesterday+"*") + "/_mapping?ignore_unavailable=true&allow_no_indices=true"
	if err := r.Client.Do(ctx, http.MethodGet, path, nil, &out); err != nil {
		var se *store.Error
		if errors.As(err, &se) && se.Status == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	kinds := map[string]string{}
	clash := map[string]bool{}
	onToday := map[string]bool{}
	for index, m := range out {
		d, _, _ := datamodel.SplitPart(index)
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
			if d == today {
				onToday[f] = true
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
	names := make([]string, 0, len(kinds))
	for f, k := range kinds {
		if k != "" && !clash[f] && onToday[f] && validFieldName(f) {
			names = append(names, f)
		}
	}
	sort.Strings(names)
	if len(names) > maxCarried {
		names = names[:maxCarried]
	}
	fields := make(map[string]string, len(names))
	for _, f := range names {
		fields[f] = kinds[f]
	}
	return fields, nil
}

// carriedKind is the type a field keeps: double for any number (as the
// index template maps every number a sender adds), boolean, or "" for
// one left to the first value.
func carriedKind(t string) string {
	switch t {
	case "double", "float", "half_float", "scaled_float", "long", "integer", "short", "byte", "unsigned_long":
		return "double"
	case "boolean":
		return "boolean"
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

// makeIndex makes index with fields mapped to their types; the index
// template applies as to any new index. An index made meanwhile (by an
// early event, or another server) is left as it is.
func (r *Rollover) makeIndex(ctx context.Context, index string, fields map[string]string) error {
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
				return fmt.Errorf("field %q is under a field that holds a value", f)
			}
			at = sub
		}
		leaf := parts[len(parts)-1]
		if _, taken := at[leaf]; taken {
			return fmt.Errorf("field %q holds fields under it", f)
		}
		at[leaf] = map[string]any{"type": t}
	}
	err := r.Client.Do(ctx, http.MethodPut, "/"+url.PathEscape(index), map[string]any{"mappings": map[string]any{"properties": props}}, nil)
	var se *store.Error
	if errors.As(err, &se) && se.Status == http.StatusBadRequest && strings.Contains(se.Body, "resource_already_exists_exception") {
		return nil
	}
	return err
}

// nextDot is the index of the next '.' in f after i, or -1.
func nextDot(f string, i int) int {
	if j := strings.IndexByte(f[i+1:], '.'); j >= 0 {
		return i + 1 + j
	}
	return -1
}
