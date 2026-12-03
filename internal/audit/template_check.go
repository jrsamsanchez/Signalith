// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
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
// to an audit index (next month's and this month's, from now) differs
// from Template: one line for each difference, none when it is as
// Signalith makes it. This month's is simulated too: an index of this
// month made again (after a delete) would get it. The replicas are not
// compared: servers may be configured with other replicas, and each
// saves its own (replicas is kept for the caller's EnsureTemplate). It
// needs indices:admin/index_template/simulate_index, which
// signalith_server has. The sink calls it with each heal, and on a
// difference puts the template again with EnsureTemplate and raises
// audit.tamper.
func TemplateTampered(ctx context.Context, c Doer, prefix, replicas string, now time.Time) ([]string, error) {
	now = now.UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var diffs []string
	seen := map[string]bool{}
	for _, m := range []time.Time{month.AddDate(0, 1, 0), month} {
		index := IndexName(prefix, m)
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
		for _, d := range templateDiff(want, out.Template.Settings, out.Template.Mappings, out.Template.Aliases, overlapping(out.Overlapping, prefix)) {
			if !seen[d] {
				seen[d] = true
				diffs = append(diffs, d)
			}
		}
	}
	own, err := ownTemplateDiff(ctx, c, prefix)
	if err != nil {
		return nil, err
	}
	return append(diffs, own...), nil
}

// ownTemplateDiff reports how the audit template itself differs from
// Template in what the simulation does not show: its index patterns, its
// priority, component templates and a data stream. A template that is
// gone is a difference too.
func ownTemplateDiff(ctx context.Context, c Doer, prefix string) ([]string, error) {
	var out struct {
		IndexTemplates []struct {
			Name          string `json:"name"`
			IndexTemplate struct {
				IndexPatterns []string        `json:"index_patterns"`
				Priority      *int64          `json:"priority"`
				ComposedOf    []string        `json:"composed_of"`
				DataStream    json.RawMessage `json:"data_stream"`
			} `json:"index_template"`
		} `json:"index_templates"`
	}
	name := TemplateName(prefix)
	err := c.Do(ctx, http.MethodGet, "/_index_template/"+url.PathEscape(name), nil, &out)
	var se *store.Error
	if errors.As(err, &se) && se.Status == http.StatusNotFound {
		return []string{"the audit template " + name + " is missing"}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("could not read the audit template %s: %w", name, err)
	}
	if len(out.IndexTemplates) != 1 || out.IndexTemplates[0].Name != name {
		return []string{"the audit template " + name + " is missing"}, nil
	}
	t := out.IndexTemplates[0].IndexTemplate
	var diffs []string
	if want := []string{Pattern(prefix)}; !slices.Equal(t.IndexPatterns, want) {
		diffs = append(diffs, fmt.Sprintf("the audit template's index patterns are %q, not %q", t.IndexPatterns, want))
	}
	if t.Priority == nil || *t.Priority != TemplatePriority {
		got := "none"
		if t.Priority != nil {
			got = fmt.Sprint(*t.Priority)
		}
		diffs = append(diffs, fmt.Sprintf("the audit template's priority is %s, not %d", got, TemplatePriority))
	}
	if len(t.ComposedOf) > 0 {
		diffs = append(diffs, fmt.Sprintf("the audit template is composed of %q", t.ComposedOf))
	}
	if len(t.DataStream) > 0 && string(t.DataStream) != "null" {
		diffs = append(diffs, "the audit template makes a data stream")
	}
	return diffs, nil
}

// replicaSettings are left out of the comparison (see TemplateTampered).
var replicaSettings = map[string]bool{"index.auto_expand_replicas": true, "index.number_of_replicas": true}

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
		if replicaSettings[k] {
			continue
		}
		if w, ok := wantSet[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("new audit indices would get the setting %s: %s", k, gotSet[k]))
		} else if w != gotSet[k] {
			diffs = append(diffs, fmt.Sprintf("new audit indices would get %s %s instead of %s", k, gotSet[k], w))
		}
	}
	for k, w := range wantSet {
		if _, ok := gotSet[k]; !ok && !replicaSettings[k] {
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

// Templates that would put audit records elsewhere (B2, B3). Composable
// index templates do not merge: an index gets the one of the highest
// priority that matches its name. Signalith's login may add templates
// (OpenSearch keeps that permission at cluster level), so one of a
// priority above the audit template's, matching an audit index's name,
// would give the next audit index its own settings: a block, an old
// creation date that the retention policy deletes at once, or no
// retention policy. One of any priority, for any indices, may also give
// the indices it makes an alias named like an audit index, which
// OpenSearch's security does not check: the audit login's writes would
// then go to an index Signalith's login may change or delete.

// StrayTemplate is an index template that could change where or how
// audit records are stored.
type StrayTemplate struct {
	Name     string
	Priority int64
	// Patterns are its index patterns that match audit index names, and
	// Aliases its aliases named like audit indices.
	Patterns []string
	Aliases  []string
	// Own is set for a name Signalith gives one of its other templates:
	// those are never deleted, only reported.
	Own bool
}

// String describes t for an audit.tamper record.
func (t StrayTemplate) String() string {
	var parts []string
	if len(t.Patterns) > 0 {
		parts = append(parts, fmt.Sprintf("matches %s at priority %d", strings.Join(t.Patterns, ","), t.Priority))
	}
	if len(t.Aliases) > 0 {
		parts = append(parts, "gives the alias "+strings.Join(t.Aliases, ","))
	}
	return t.Name + " (" + strings.Join(parts, "; ") + ")"
}

// ownTemplates are the names of Signalith's other index templates for
// prefix: the event indices' (ingest), the config, sessions and runtime
// indices' (shared, cluster). None matches an audit index name.
func ownTemplates(prefix string) map[string]bool {
	return map[string]bool{prefix: true, prefix + "_config": true, prefix + "_sessions": true, prefix + "_runtime": true}
}

// StrayTemplates lists the index templates other than the audit one that
// match audit index names at the audit template's priority or above, or
// that give an alias named like an audit index. It needs
// indices:admin/index_template/get, which signalith_server has.
func StrayTemplates(ctx context.Context, c Doer, prefix string) ([]StrayTemplate, error) {
	var out struct {
		IndexTemplates []struct {
			Name          string `json:"name"`
			IndexTemplate struct {
				IndexPatterns []string `json:"index_patterns"`
				Priority      int64    `json:"priority"`
				Template      struct {
					Aliases map[string]any `json:"aliases"`
				} `json:"template"`
			} `json:"index_template"`
		} `json:"index_templates"`
	}
	if err := c.Do(ctx, http.MethodGet, "/_index_template", nil, &out); err != nil {
		return nil, fmt.Errorf("could not list the index templates: %w", err)
	}
	pattern, own := Pattern(prefix), ownTemplates(prefix)
	var stray []StrayTemplate
	for _, it := range out.IndexTemplates {
		if it.Name == TemplateName(prefix) {
			continue
		}
		t := StrayTemplate{Name: it.Name, Priority: it.IndexTemplate.Priority, Own: own[it.Name]}
		if t.Priority >= TemplatePriority {
			for _, p := range it.IndexTemplate.IndexPatterns {
				if globsOverlap(p, pattern) {
					t.Patterns = append(t.Patterns, p)
				}
			}
		}
		for a := range it.IndexTemplate.Template.Aliases {
			if globsOverlap(a, pattern) {
				t.Aliases = append(t.Aliases, a)
			}
		}
		if len(t.Patterns) > 0 || len(t.Aliases) > 0 {
			slices.Sort(t.Aliases)
			stray = append(stray, t)
		}
	}
	slices.SortFunc(stray, func(a, b StrayTemplate) int { return strings.Compare(a.Name, b.Name) })
	return stray, nil
}

// DeleteTemplate deletes the index template name; one already gone is
// not an error.
func DeleteTemplate(ctx context.Context, c Doer, name string) error {
	err := c.Do(ctx, http.MethodDelete, "/_index_template/"+url.PathEscape(name), nil, nil)
	if notFound(err) {
		return nil
	}
	return err
}

// AliasTampered reports the audit index names, this month's and next
// month's from now, that OpenSearch resolves to another index: an alias.
// Records written to that name would land in that index, which
// Signalith's login may change or delete. It reads GET <name>/_settings,
// which answers by concrete index, so it needs only the read access
// signalith_server has on audit names.
func AliasTampered(ctx context.Context, c Doer, prefix string, now time.Time) ([]string, error) {
	now = now.UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var lines []string
	for _, m := range []time.Time{month, month.AddDate(0, 1, 0)} {
		name := IndexName(prefix, m)
		targets, err := resolveName(ctx, c, name)
		if err != nil {
			return lines, err
		}
		if len(targets) > 0 {
			lines = append(lines, aliasLine(name, targets))
		}
	}
	return lines, nil
}

// resolveName returns the indices other than name that name resolves to:
// none for an index, or a name that does not exist.
func resolveName(ctx context.Context, c Doer, name string) ([]string, error) {
	var out map[string]json.RawMessage
	err := c.Do(ctx, http.MethodGet, "/"+url.PathEscape(name)+"/_settings", nil, &out)
	if notFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("could not read the settings of %s: %w", name, err)
	}
	var others []string
	for k := range out {
		if k != name {
			others = append(others, k)
		}
	}
	slices.Sort(others)
	return others, nil
}

func aliasLine(name string, targets []string) string {
	return "the audit index name " + name + " is an alias of " + strings.Join(targets, ", ") +
		": audit records written there would land in an index Signalith's login may change or delete"
}

// globsOverlap reports whether some name matches both index patterns a
// and b, whose only wildcard is *.
func globsOverlap(a, b string) bool {
	memo := map[[2]int]bool{}
	done := map[[2]int]bool{}
	var f func(i, j int) bool
	f = func(i, j int) bool {
		k := [2]int{i, j}
		if done[k] {
			return memo[k]
		}
		var r bool
		switch {
		case i == len(a) && j == len(b):
			r = true
		case i < len(a) && a[i] == '*':
			// The star matches nothing, or one more character of b's.
			r = f(i+1, j) || (j < len(b) && f(i, j+1))
		case j < len(b) && b[j] == '*':
			r = f(i, j+1) || (i < len(a) && f(i+1, j))
		case i < len(a) && j < len(b):
			r = a[i] == b[j] && f(i+1, j+1)
		}
		done[k], memo[k] = true, r
		return r
	}
	return f(0, 0)
}
