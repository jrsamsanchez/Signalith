// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/store"
)

var (
	autoReplicas = map[string]any{"auto_expand_replicas": "0-1"}
	noReplicas   = map[string]any{"number_of_replicas": 0}
)

// templatePuts counts the template writes among the requests made since
// the last call.
func templatePuts(os *ostest.Server) int {
	n := 0
	for _, r := range os.Requests() {
		if strings.HasPrefix(r, "PUT /_index_template/") {
			n++
		}
	}
	return n
}

func withVersion(tmpl map[string]any, v any) map[string]any {
	if v == nil {
		delete(tmpl, "_meta")
	} else {
		tmpl["_meta"] = map[string]any{"signalith": map[string]any{"template_version": v, "managed_by": "signalith"}}
	}
	return tmpl
}

func TestPutIndexTemplateVersions(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		stored   map[string]any // nil: no template yet
		replicas map[string]any
		write    bool
	}{
		{"no template yet", nil, autoReplicas, true},
		{"from before template versions", withVersion(IndexTemplate("sig", noReplicas), nil), noReplicas, true},
		{"older version", withVersion(IndexTemplate("sig", autoReplicas), TemplateVersion-1), autoReplicas, true},
		{"same version and replicas", IndexTemplate("sig", autoReplicas), autoReplicas, false},
		{"same version, other replicas", IndexTemplate("sig", noReplicas), autoReplicas, true},
		{"same version, auto turned off", IndexTemplate("sig", autoReplicas), map[string]any{"number_of_replicas": 2}, true},
		{"newer version", withVersion(IndexTemplate("sig", noReplicas), TemplateVersion+1), autoReplicas, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os := ostest.New(t)
			cl := store.New(store.Config{URL: os.URL})
			if tc.stored != nil {
				if err := cl.PutIndexTemplate(ctx, "sig", tc.stored); err != nil {
					t.Fatal(err)
				}
			}
			before := os.Template("sig")
			templatePuts(os)
			if err := PutIndexTemplate(ctx, cl, "sig", tc.replicas, nil); err != nil {
				t.Fatal(err)
			}
			if got := templatePuts(os); (got == 1) != tc.write || got > 1 {
				t.Fatalf("%d template writes, want write %v", got, tc.write)
			}
			after := os.Template("sig")
			if !tc.write {
				if !bytes.Equal(before, after) {
					t.Error("the stored template changed")
				}
				return
			}
			var stored map[string]any
			if err := json.Unmarshal(after, &stored); err != nil {
				t.Fatal(err)
			}
			if v := storedVersion(stored); v != TemplateVersion {
				t.Errorf("stored version %d", v)
			}
			if !sameReplicas(stored, tc.replicas) {
				t.Errorf("stored settings %v, want %v", stored["template"].(map[string]any)["settings"], tc.replicas)
			}
		})
	}
}

// An older Signalith started after a newer one leaves the newer template
// alone, and says so once.
func TestPutIndexTemplateNewerLoggedOnce(t *testing.T) {
	ctx := context.Background()
	os := ostest.New(t)
	cl := store.New(store.Config{URL: os.URL})
	if err := cl.PutIndexTemplate(ctx, "sig", withVersion(IndexTemplate("sig", noReplicas), TemplateVersion+1)); err != nil {
		t.Fatal(err)
	}
	newerLogged.Store(false)
	t.Cleanup(func() { newerLogged.Store(false) })
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	for range 2 {
		if err := PutIndexTemplate(ctx, cl, "sig", autoReplicas, log); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(buf.String(), "newer Signalith"); n != 1 {
		t.Errorf("said %d times: %s", n, buf.String())
	}
}

// OpenSearch answers a template with its settings under "index", as text.
func TestSameReplicasOpenSearchShape(t *testing.T) {
	stored := func(settings string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(`{"template":{"settings":`+settings+`}}`), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tc := range []struct {
		settings string
		want     map[string]any
		same     bool
	}{
		{`{"index":{"number_of_shards":"1","auto_expand_replicas":"0-1"}}`, autoReplicas, true},
		{`{"index":{"number_of_shards":"1","number_of_replicas":"0"}}`, autoReplicas, false},
		{`{"index":{"number_of_shards":"1","number_of_replicas":"0"}}`, noReplicas, true},
		{`{"index":{"number_of_replicas":"1"}}`, noReplicas, false},
		{`{"index":{"number_of_replicas":"0","auto_expand_replicas":"false"}}`, noReplicas, true},
		{`{"index.auto_expand_replicas":"0-1"}`, autoReplicas, true},
		{`{}`, noReplicas, false},
		// Shards: one unless asked for, whether or not the template says so.
		{`{"index":{"number_of_shards":"3","auto_expand_replicas":"0-1"}}`, autoReplicas, false},
		{`{"index":{"number_of_shards":"3","auto_expand_replicas":"0-1"}}`, map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": 3}, true},
		{`{"index":{"number_of_shards":"1","auto_expand_replicas":"0-1"}}`, map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": 3}, false},
		{`{"index.auto_expand_replicas":"0-1"}`, map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": 1}, true},
	} {
		if got := sameReplicas(stored(tc.settings), tc.want); got != tc.same {
			t.Errorf("%s with %v: same %v", tc.settings, tc.want, got)
		}
	}
}

// opensearch.shards sets number_of_shards on each new day's indices;
// the default template keeps one.
func TestIndexTemplateShards(t *testing.T) {
	settings := func(tmpl map[string]any) map[string]any {
		return tmpl["template"].(map[string]any)["settings"].(map[string]any)
	}
	if got := settings(IndexTemplate("p", autoReplicas))["number_of_shards"]; got != 1 {
		t.Errorf("default shards %v, want 1", got)
	}
	s := settings(IndexTemplate("p", map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": 4}))
	if s["number_of_shards"] != 4 || s["auto_expand_replicas"] != "0-1" {
		t.Errorf("settings %v, want 4 shards and auto replicas", s)
	}
}

// The keyword fallback for OpenSearch before 2.15 is the same version.
func TestWithoutWildcardKeepsVersion(t *testing.T) {
	tmpl := withoutWildcard(IndexTemplate("sig", autoReplicas))
	if v := storedVersion(roundTrip(t, tmpl)); v != TemplateVersion {
		t.Errorf("version %d", v)
	}
}

func roundTrip(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestTemplateVersionBumped fails when IndexTemplate's output changes
// without a new TemplateVersion: servers of this version would otherwise
// keep the template another server of the same version wrote.
func TestTemplateVersionBumped(t *testing.T) {
	b, err := json.Marshal(IndexTemplate("p", autoReplicas))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != templateHash {
		t.Errorf("IndexTemplate changed: bump TemplateVersion and update this hash (templateHash in template.go) to %s", got)
	}
}

// An older server that wrote its template over this version's, as two
// servers starting together during an upgrade may, has it put back by the
// next check; a template of this version with other replicas is left
// alone, so servers whose Replicas differ do not take turns.
func TestRestoreIndexTemplate(t *testing.T) {
	ctx := context.Background()
	os := ostest.New(t)
	cl := store.New(store.Config{URL: os.URL})
	if err := cl.PutIndexTemplate(ctx, "sig", withVersion(IndexTemplate("sig", autoReplicas), TemplateVersion-1)); err != nil {
		t.Fatal(err)
	}
	if put, err := RestoreIndexTemplate(ctx, cl, "sig", autoReplicas, nil); err != nil || !put {
		t.Fatalf("older template: put %v, %v", put, err)
	}
	var stored map[string]any
	if err := json.Unmarshal(os.Template("sig"), &stored); err != nil || storedVersion(stored) != TemplateVersion {
		t.Fatalf("stored %v %v", stored["_meta"], err)
	}
	if put, err := RestoreIndexTemplate(ctx, cl, "sig", noReplicas, nil); err != nil || put {
		t.Errorf("same version, other replicas: put %v, %v", put, err)
	}
}

// opensearch.shards above the number of data nodes is capped at one shard
// per node, so a large setting cannot fill OpenSearch's shard limit per
// node and stop new days' indices from being created.
func TestPutIndexTemplateCapsShardsAtDataNodes(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		nodes, shards, want int
	}{
		{1, 64, 1},
		{3, 64, 3},
		{3, 2, 2},
		{5, 3, 3},
	} {
		os := ostest.New(t)
		os.SetDataNodes(tc.nodes)
		cl := store.New(store.Config{URL: os.URL})
		want := map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": tc.shards}
		if err := PutIndexTemplate(ctx, cl, "sig", want, nil); err != nil {
			t.Fatal(err)
		}
		var stored map[string]any
		if err := json.Unmarshal(os.Template("sig"), &stored); err != nil {
			t.Fatal(err)
		}
		got := map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": tc.want}
		if !sameReplicas(stored, got) {
			t.Errorf("%d nodes, shards %d: stored %v, want %d shards", tc.nodes, tc.shards, stored["template"].(map[string]any)["settings"], tc.want)
		}
		// The next start with the same setting leaves the capped template alone.
		templatePuts(os)
		if err := PutIndexTemplate(ctx, cl, "sig", want, nil); err != nil {
			t.Fatal(err)
		}
		if n := templatePuts(os); n != 0 {
			t.Errorf("%d nodes, shards %d: %d template writes at the next start, want 0", tc.nodes, tc.shards, n)
		}
	}
}

// TestNoFieldUnderAValue checks that no field the template maps sits
// under another mapped field that holds a value (device and
// device.os_platform), which OpenSearch refuses as a whole template.
func TestNoFieldUnderAValue(t *testing.T) {
	for name := range knownFields {
		if parts := strings.Split(name, "."); knownPrefix(parts) {
			t.Errorf("field %s is under a mapped field", name)
		}
	}
}

// Automatic opensearch.shards gives each new day's index one primary per
// data node, up to MaxAutoShards, and one while the cluster already holds
// more than half the shards it allows.
func TestPutIndexTemplateAutoShards(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		nodes, used, want int
	}{
		{1, 0, 1},
		{2, 0, 2},
		{3, 100, 3},
		{12, 0, MaxAutoShards},
		{3, 1501, 1}, // 3 nodes allow 3,000 shards
	} {
		os := ostest.New(t)
		os.SetDataNodes(tc.nodes)
		os.SetShardsUsed(tc.used)
		cl := store.New(store.Config{URL: os.URL})
		auto := map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": store.AutoShards}
		if err := PutIndexTemplate(ctx, cl, "sig", auto, nil); err != nil {
			t.Fatal(err)
		}
		var stored map[string]any
		if err := json.Unmarshal(os.Template("sig"), &stored); err != nil {
			t.Fatal(err)
		}
		if !sameReplicas(stored, map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": tc.want}) {
			t.Errorf("%d nodes, %d shards in use: stored %v, want %d shards", tc.nodes, tc.used, stored["template"].(map[string]any)["settings"], tc.want)
		}
		if strings.Contains(string(os.Template("sig")), store.AutoShards+`"`) {
			t.Errorf("%d nodes: the template kept %q: %s", tc.nodes, store.AutoShards, os.Template("sig"))
		}
	}
}

// With automatic shards, the check every few minutes follows the data
// nodes: a node added gives the next days a shard on it too, without a
// restart. A fixed number is left as the server that wrote it set it.
func TestRestoreIndexTemplateFollowsDataNodes(t *testing.T) {
	ctx := context.Background()
	os := ostest.New(t)
	os.SetDataNodes(2)
	cl := store.New(store.Config{URL: os.URL})
	auto := map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": store.AutoShards}
	if err := PutIndexTemplate(ctx, cl, "sig", auto, nil); err != nil {
		t.Fatal(err)
	}
	if put, err := RestoreIndexTemplate(ctx, cl, "sig", auto, nil); err != nil || put {
		t.Errorf("same nodes: put %v, %v", put, err)
	}
	os.SetDataNodes(3)
	if put, err := RestoreIndexTemplate(ctx, cl, "sig", auto, nil); err != nil || !put {
		t.Errorf("a node added: put %v, %v", put, err)
	}
	var stored map[string]any
	if err := json.Unmarshal(os.Template("sig"), &stored); err != nil {
		t.Fatal(err)
	}
	if !sameReplicas(stored, map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": 3}) {
		t.Errorf("stored %v, want 3 shards", stored["template"].(map[string]any)["settings"])
	}
	fixed := map[string]any{"auto_expand_replicas": "0-1", "number_of_shards": 2}
	if put, err := RestoreIndexTemplate(ctx, cl, "sig", fixed, nil); err != nil || put {
		t.Errorf("fixed shards: put %v, %v", put, err)
	}
}

// An upgraded template's new fields reach this month's indices, which a
// quiet model keeps for the whole month: fields an index lacks are added
// to its mapping, while one it maps otherwise is left alone and logged,
// and a refused update never fails the template (STO3-07).
func TestUpgradeAddsFieldsToOpenMonths(t *testing.T) {
	ctx := context.Background()
	month := datamodel.MonthOf(time.Now())
	// clashField is typed by the template but was mapped as a keyword by
	// an event first; sameField is in place already.
	var clashField, sameField string
	for _, name := range slices.Sorted(maps.Keys(knownFields)) {
		switch knownFields[name] {
		case "long":
			if clashField == "" {
				clashField = name
			}
		case "keyword":
			if sameField == "" {
				sameField = name
			}
		}
	}
	quiet, broken := "sig-quiet-"+month, "sig-broken-"+month
	var mu sync.Mutex
	puts := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/_index_template/sig":
			enc.Encode(map[string]any{"index_templates": []any{map[string]any{"name": "sig",
				"index_template": withVersion(IndexTemplate("sig", autoReplicas), TemplateVersion-1)}}})
		case r.Method == http.MethodGet && r.URL.Path == "/sig-*-"+month+"/_mapping":
			props := map[string]any{
				clashField: map[string]any{"type": "keyword"},
				sameField:  map[string]any{"type": "keyword"},
			}
			enc.Encode(map[string]any{
				quiet:  map[string]any{"mappings": map[string]any{"properties": props}},
				broken: map[string]any{"mappings": map[string]any{"properties": map[string]any{}}},
				// Not this month's: left alone.
				"sig-old-2001.01": map[string]any{"mappings": map[string]any{"properties": map[string]any{}}},
			})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/_mapping"):
			index := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
			if index == broken {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":{"type":"illegal_argument_exception","reason":"Limit of total fields exceeded"},"status":400}`))
				return
			}
			var body map[string]map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			puts[index] = body["properties"]
			mu.Unlock()
			w.Write([]byte(`{"acknowledged":true}`))
		default:
			w.Write([]byte(`{"acknowledged":true}`))
		}
	}))
	defer srv.Close()
	cl := store.New(store.Config{URL: srv.URL})
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	if err := PutIndexTemplate(ctx, cl, "sig", autoReplicas, log); err != nil {
		t.Fatalf("template: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(puts) != 1 || puts[quiet] == nil {
		t.Fatalf("mapping updates: %v", slices.Collect(maps.Keys(puts)))
	}
	got := puts[quiet]
	if _, ok := got[clashField]; ok {
		t.Errorf("%s, mapped otherwise, was put", clashField)
	}
	if _, ok := got[sameField]; ok {
		t.Errorf("%s, in place already, was put", sameField)
	}
	if def, _ := got["@timestamp"].(map[string]any); def["type"] != "date" || len(got) != len(knownFields)-2 {
		t.Errorf("put %d fields of %d, @timestamp %v", len(got), len(knownFields), got["@timestamp"])
	}
	out := buf.String()
	for _, want := range []string{"maps fields otherwise than the new template", clashField, "could not add the new template's fields", broken} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}

	// The template of this version in place: nothing is put again.
	clear(puts)
	mu.Unlock()
	addToOpenMonths(ctx, cl, "sig", map[string]any{}, time.Now(), nil)
	mu.Lock()
	if len(puts) != 0 {
		t.Errorf("no fields to add, yet put %v", puts)
	}
}

func TestPropClashes(t *testing.T) {
	have := map[string]string{"user": "keyword", "src.ip": "ip", "geo": "object"}
	for name, want := range map[string]bool{"user.name": true, "src": true, "src.port": false, "geo.city": false, "dst": false} {
		if got := propClashes(name, have); got != want {
			t.Errorf("propClashes(%q) = %v", name, got)
		}
	}
}
