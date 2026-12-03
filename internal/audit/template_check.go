// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Checking the audit indices' template (ASVS V7.3.3, NIST 800-53 AU-9).
// OpenSearch keeps index template permissions at cluster level, without
// template names, and Signalith's own login needs them for its other
// templates: so that login can also change the audit template, or add a
// template of its own above it, and next month's audit index would then
// be made with, say, a write block, an ingest pipeline that drops
// records, or mappings that hide them from searches. It cannot change an
// audit index once it is made (roles.yml), so the template is where such
// a change would wait. TemplateTampered asks OpenSearch which settings,
// mappings and aliases a new audit index would get now, whichever
// templates give them, and says how they differ from Template.

// TemplateTampered reports how the index template OpenSearch would apply
// to the next audit index (next month's, from now) differs from Template:
// one line for each difference, none when it is as Signalith makes it.
// replicas is the auto_expand_replicas EnsureTemplate was given. It needs
// indices:admin/index_template/simulate_index, which signalith_server
// has. The hourly audit check calls it, and on a difference puts the
// template again with EnsureTemplate and raises audit.tamper.
func TemplateTampered(ctx context.Context, c Doer, prefix, replicas string, now time.Time) ([]string, error) {
	now = now.UTC()
	next := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)
	index := IndexName(prefix, next)
	var out struct {
		Template struct {
			Settings map[string]any `json:"settings"`
			Mappings map[string]any `json:"mappings"`
			Aliases  map[string]any `json:"aliases"`
		} `json:"template"`
		Overlapping []struct {
			Name string `json:"name"`
		} `json:"overlapping"`
	}
	if err := c.Do(ctx, http.MethodPost, "/_index_template/_simulate_index/"+url.PathEscape(index), nil, &out); err != nil {
		return nil, fmt.Errorf("could not ask OpenSearch which template %s would get: %w", index, err)
	}
	want := Template(prefix, replicas)["template"].(map[string]any)
	return templateDiff(want, out.Template.Settings, out.Template.Mappings, out.Template.Aliases, overlapping(out.Overlapping, prefix)), nil
}

func overlapping(o []struct {
	Name string `json:"name"`
}, prefix string) []string {
	var names []string
	for _, t := range o {
		if t.Name != TemplateName(prefix) {
			names = append(names, t.Name)
		}
	}
	return names
}

// templateDiff compares what a new audit index would get with want, the
// "template" part of Template.
func templateDiff(want, settings, mappings, aliases map[string]any, others []string) []string {
	var diffs []string
	wantSet := flatSettings(want["settings"].(map[string]any))
	gotSet := flatSettings(settings)
	keys := make([]string, 0, len(gotSet))
	for k := range gotSet {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if w, ok := wantSet[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("new audit indices would get the setting %s: %s", k, gotSet[k]))
		} else if w != gotSet[k] {
			diffs = append(diffs, fmt.Sprintf("new audit indices would get %s %s instead of %s", k, gotSet[k], w))
		}
	}
	for k, w := range wantSet {
		if _, ok := gotSet[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("new audit indices would not get %s %s", k, w))
		}
	}
	if m, ok := mappings["_doc"].(map[string]any); ok && len(mappings) == 1 {
		mappings = m
	}
	if !reflect.DeepEqual(scalarsAsText(want["mappings"]), scalarsAsText(mappings)) {
		b, _ := json.Marshal(mappings)
		s := string(b)
		if len(s) > 300 {
			s = s[:300] + "..."
		}
		diffs = append(diffs, "new audit indices would get other mappings: "+s)
	}
	if len(aliases) > 0 {
		names := make([]string, 0, len(aliases))
		for a := range aliases {
			names = append(names, a)
		}
		slices.Sort(names)
		diffs = append(diffs, "new audit indices would get the aliases "+strings.Join(names, ", "))
	}
	if len(diffs) > 0 && len(others) > 0 {
		diffs = append(diffs, "other index templates match the audit indices too: "+strings.Join(others, ", "))
	}
	return diffs
}

// flatSettings flattens settings to index.x.y keys with text values, as
// OpenSearch may return them nested or flat, with or without "index.".
func flatSettings(m map[string]any) map[string]string {
	out := map[string]string{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		if mm, ok := v.(map[string]any); ok {
			for k, vv := range mm {
				key := k
				if path != "" {
					key = path + "." + k
				}
				walk(key, vv)
			}
			return
		}
		if !strings.HasPrefix(path, "index.") {
			path = "index." + path
		}
		out[path] = scalarText(v)
	}
	walk("", m)
	return out
}

// scalarsAsText returns v, through JSON, with every number and boolean as
// text, since OpenSearch gives some back as strings ("false", "1024").
func scalarsAsText(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var g any
	if json.Unmarshal(b, &g) != nil {
		return nil
	}
	var conv func(any) any
	conv = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, vv := range t {
				t[k] = conv(vv)
			}
			return t
		case []any:
			for i, vv := range t {
				t[i] = conv(vv)
			}
			return t
		case nil:
			return nil
		default:
			return scalarText(t)
		}
	}
	return conv(g)
}

func scalarText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = scalarText(x)
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	return fmt.Sprint(v)
}
