// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// osDoer answers requests from a table of method+path to JSON, and
// records what it was sent.
type osDoer struct {
	answers map[string]string
	status  map[string]int
	sent    []string
	bodies  []any
}

func (d *osDoer) Do(_ context.Context, method, path string, body, out any) error {
	key := method + " " + path
	d.sent = append(d.sent, key)
	d.bodies = append(d.bodies, body)
	if st := d.status[key]; st != 0 {
		return &store.Error{Status: st, Body: `{"error":{"type":"x","reason":"x"}}`}
	}
	if out == nil {
		return nil
	}
	a, ok := d.answers[key]
	if !ok {
		a = "{}"
		// The audit template as EnsureTemplate saved it.
		if name, own := strings.CutPrefix(key, "GET /_index_template/"); own && strings.HasSuffix(name, "_audit") {
			a = storedTemplate(strings.TrimSuffix(name, "_audit"), nil)
		}
	}
	return json.Unmarshal([]byte(a), out)
}

// storedTemplate is how OpenSearch answers GET _index_template for the
// audit template EnsureTemplate puts.
func storedTemplate(prefix string, edit func(m map[string]any)) string {
	m := map[string]any{"index_patterns": []string{Pattern(prefix)}, "priority": TemplatePriority, "composed_of": []string{}}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(map[string]any{"index_templates": []any{map[string]any{"name": TemplateName(prefix), "index_template": m}}})
	return string(b)
}

// The audit template's own patterns, priority, components and data
// stream are compared too: the simulation does not show them.
func TestTemplateTamperedOwnFields(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	get := "GET /_index_template/signalith_audit"
	for name, tc := range map[string]struct {
		answer string
		status int
		want   string
	}{
		"patterns":    {answer: storedTemplate("signalith", func(m map[string]any) { m["index_patterns"] = []string{"signalith_audit-1999.*"} }), want: "index patterns"},
		"priority":    {answer: storedTemplate("signalith", func(m map[string]any) { m["priority"] = 1 }), want: "priority is 1"},
		"components":  {answer: storedTemplate("signalith", func(m map[string]any) { m["composed_of"] = []string{"evil"} }), want: "composed of"},
		"data stream": {answer: storedTemplate("signalith", func(m map[string]any) { m["data_stream"] = map[string]any{} }), want: "data stream"},
		"missing":     {status: http.StatusNotFound, want: "missing"},
	} {
		t.Run(name, func(t *testing.T) {
			d := &osDoer{answers: map[string]string{
				"POST /_index_template/_simulate_index/signalith_audit-2027.01": simulated(t, "signalith", "", nil),
				"POST /_index_template/_simulate_index/signalith_audit-2026.12": simulated(t, "signalith", "", nil),
			}, status: map[string]int{}}
			if tc.status != 0 {
				d.status[get] = tc.status
			} else {
				d.answers[get] = tc.answer
			}
			lines, err := TemplateTampered(context.Background(), d, "signalith", "", now)
			if err != nil {
				t.Fatal(err)
			}
			if len(lines) != 1 || !strings.Contains(lines[0], tc.want) {
				t.Fatalf("got %q, want one line with %q", lines, tc.want)
			}
		})
	}
	// Any other failure to read it is an error, not a difference.
	d := &osDoer{status: map[string]int{get: http.StatusForbidden}}
	d.answers = map[string]string{
		"POST /_index_template/_simulate_index/signalith_audit-2027.01": simulated(t, "signalith", "", nil),
		"POST /_index_template/_simulate_index/signalith_audit-2026.12": simulated(t, "signalith", "", nil),
	}
	if _, err := TemplateTampered(context.Background(), d, "signalith", "", now); err == nil {
		t.Fatal("a refused read was not an error")
	}
}

// simulated is how OpenSearch answers _simulate_index for the template
// EnsureTemplate puts: settings nested and as text, booleans and numbers
// in the mappings as it keeps them.
func simulated(t *testing.T, prefix, replicas string, edit func(m map[string]any)) string {
	t.Helper()
	tpl := Template(prefix, replicas)["template"].(map[string]any)
	b, _ := json.Marshal(tpl["mappings"])
	var mappings map[string]any
	json.Unmarshal(b, &mappings)
	if replicas == "" {
		replicas = "0-1"
	}
	m := map[string]any{"template": map[string]any{
		"settings": map[string]any{"index": map[string]any{"number_of_shards": "1", "auto_expand_replicas": replicas}},
		"mappings": mappings,
		"aliases":  map[string]any{},
	}, "overlapping": []any{map[string]any{"name": "signalith", "index_patterns": []string{"signalith*"}}}}
	if edit != nil {
		edit(m)
	}
	out, _ := json.Marshal(m)
	return string(out)
}

func TestTemplateTampered(t *testing.T) {
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	path := "POST /_index_template/_simulate_index/signalith_audit-2027.01"
	current := "POST /_index_template/_simulate_index/signalith_audit-2026.12"
	settings := func(m map[string]any) map[string]any {
		return m["template"].(map[string]any)["settings"].(map[string]any)["index"].(map[string]any)
	}
	mappings := func(m map[string]any) map[string]any {
		return m["template"].(map[string]any)["mappings"].(map[string]any)
	}
	for _, tc := range []struct {
		name     string
		replicas string
		edit     func(m map[string]any)
		want     []string
	}{
		{name: "as made"},
		{name: "as made, replicas set", replicas: "0-all"},
		{name: "write block", edit: func(m map[string]any) {
			settings(m)["blocks"] = map[string]any{"write": "true"}
		}, want: []string{"index.blocks.write: true", "other index templates match"}},
		{name: "pipeline", edit: func(m map[string]any) { settings(m)["default_pipeline"] = "drop" },
			want: []string{"index.default_pipeline: drop"}},
		{name: "flat final pipeline", edit: func(m map[string]any) {
			m["template"].(map[string]any)["settings"] = map[string]any{"index.number_of_shards": "1", "index.auto_expand_replicas": "0-1", "index.final_pipeline": "x"}
		}, want: []string{"index.final_pipeline: x"}},
		// Servers may be set up with other replicas: not tampering.
		{name: "replicas changed", edit: func(m map[string]any) { settings(m)["auto_expand_replicas"] = "false" }},
		{name: "shards missing", edit: func(m map[string]any) { delete(settings(m), "number_of_shards") },
			want: []string{"would not get index.number_of_shards 1"}},
		{name: "dynamic strict", edit: func(m map[string]any) { mappings(m)["dynamic"] = "strict" },
			want: []string{"other mappings"}},
		{name: "runtime field hides action", edit: func(m map[string]any) {
			mappings(m)["runtime"] = map[string]any{"action": map[string]any{"type": "keyword"}}
		}, want: []string{"other mappings"}},
		{name: "mappings under _doc", edit: func(m map[string]any) {
			tpl := m["template"].(map[string]any)
			tpl["mappings"] = map[string]any{"_doc": tpl["mappings"]}
		}},
		{name: "alias", edit: func(m map[string]any) {
			m["template"].(map[string]any)["aliases"] = map[string]any{"elsewhere": map[string]any{}}
		}, want: []string{"aliases elsewhere"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &osDoer{answers: map[string]string{path: simulated(t, "signalith", tc.replicas, tc.edit), current: simulated(t, "signalith", tc.replicas, nil)}}
			got, err := TemplateTampered(context.Background(), d, "signalith", tc.replicas, now)
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.want) == 0 && len(got) > 0 {
				t.Fatalf("found a difference in the template as Signalith makes it: %q", got)
			}
			all := strings.Join(got, "\n")
			for _, w := range tc.want {
				if !strings.Contains(all, w) {
					t.Errorf("want %q in %q", w, got)
				}
			}
			if d.sent[0] != path {
				t.Errorf("asked %s", d.sent[0])
			}
		})
	}
}

// A template that matches only this month's audit index (which a delete
// would make again) is found too.
func TestTemplateTamperedThisMonth(t *testing.T) {
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	d := &osDoer{answers: map[string]string{
		"POST /_index_template/_simulate_index/signalith_audit-2027.01": simulated(t, "signalith", "", nil),
		"POST /_index_template/_simulate_index/signalith_audit-2026.12": simulated(t, "signalith", "", func(m map[string]any) {
			m["template"].(map[string]any)["settings"].(map[string]any)["index"].(map[string]any)["creation_date"] = "1"
		}),
	}}
	got, err := TemplateTampered(context.Background(), d, "signalith", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), "index.creation_date: 1") {
		t.Fatalf("got %q", got)
	}
}

func TestTemplateTamperedError(t *testing.T) {
	d := &osDoer{status: map[string]int{"POST /_index_template/_simulate_index/signalith_audit-2026.12": http.StatusForbidden}}
	if _, err := TemplateTampered(context.Background(), d, "signalith", "", time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("no error for a refused simulate")
	}
}
