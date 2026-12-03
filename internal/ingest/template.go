// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// TemplateVersion is the version of IndexTemplate's output, kept in the
// template's _meta. Bump it whenever that output changes (the test that
// hashes the template says so): a server only replaces a template of a
// lower version, so an older Signalith started next to a newer one does
// not put its older template back.
const TemplateVersion = 52

// totalFieldsLimit is index.mapping.total_fields.limit: the most fields one
// daily index may have. It leaves room above the known fields, a day's
// budget of new names and a burst of names from several servers before
// the mapping guard (mappingStop) sees them.
const totalFieldsLimit = 2500

// templateHash is the SHA-256 of IndexTemplate("p", auto replicas) as
// JSON, which TestTemplateVersionBumped compares, so a change to the
// template cannot go out without a new TemplateVersion.
const templateHash = "89ef2ba09601d5deb3530cf589ea8e9f8ad8620ea66970e974d52c22349cea9e"

// IndexTemplate returns the OpenSearch index template every Signalith index
// uses: strings are exact-match keywords (fast filters and stats), the raw
// message is full-text, and ports, IDs and counts stay numeric.
//
// Every field Signalith produces itself (knownFields) is mapped up front,
// so a sender cannot claim one with another type first (user as a number,
// say), and an event made of known fields always fits, however many other
// names a day's index has. Dates are not guessed from strings, so a user
// named like a date stays a keyword; and a value a field's type cannot
// take (a port "ssh") is left unindexed, not a reason to reject the event.
//
// The field limit leaves room for the names senders choose (generic JSON
// keys, syslog structured data, CEF extensions): the pipeline lets each
// daily index gain at most maxNewNamesPerIndex of them per run, which with
// the known fields stays well under the limit, even across a restart.
// device_time (an event's own time when it was too old or too far ahead
// to be the event time) is a keyword, so any value a sender wrote is
// stored rather than rejected as a bad date.
//
// replicas are the index settings for extra copies on other nodes (see
// config.Replicas.IndexSettings): number_of_replicas, or
// auto_expand_replicas, and number_of_shards when more than one (see
// config.OpenSearch.EventIndexSettings, and fitShards for automatic). They
// apply to each new day's indices; days already stored keep the copies
// and shards they have.
func IndexTemplate(prefix string, replicas map[string]any) map[string]any {
	props := map[string]any{}
	for name, typ := range knownFields {
		switch typ {
		case "keyword":
			props[name] = map[string]any{"type": "keyword", "ignore_above": 8191}
		case "wildcard":
			// Indexes the whole value however long, for *word* searches
			// inside it; lowercased so matches ignore case as keywords do.
			// No doc values (the default): they cannot hold a value over
			// 32,766 bytes and would refuse the event, so the field cannot
			// be a stats by field, as when it was text.
			props[name] = map[string]any{"type": "wildcard", "normalizer": "lowercase"}
		default:
			props[name] = map[string]any{"type": typ}
		}
	}
	// The fields threat intel matches domains and emails in also keep a
	// lowercased copy, so an indicator matches however an event writes
	// it in a terms query of any size (datamodel.FoldedFields).
	folded := map[string]any{"type": "keyword", "normalizer": "lowercase", "ignore_above": 8191}
	var foldTemplates []any
	for _, name := range datamodel.FoldedFields {
		if p, ok := props[name].(map[string]any); ok && p["type"] == "keyword" {
			p["fields"] = map[string]any{datamodel.FoldedSub: folded}
			continue
		}
		foldTemplates = append(foldTemplates, map[string]any{"folded_" + name: map[string]any{
			"match":              name,
			"match_mapping_type": "string",
			"mapping":            map[string]any{"type": "keyword", "ignore_above": 8191, "fields": map[string]any{datamodel.FoldedSub: folded}},
		}})
	}
	settings := map[string]any{
		"number_of_shards": 1,
		"refresh_interval": "5s",
		"mapping": map[string]any{
			"total_fields":     map[string]any{"limit": totalFieldsLimit},
			"ignore_malformed": true,
		},
	}
	for k, v := range replicas {
		settings[k] = v
	}
	return map[string]any{
		"index_patterns": []string{prefix + "-*"},
		"priority":       100,
		"_meta":          map[string]any{"signalith": map[string]any{"template_version": TemplateVersion, "managed_by": "signalith"}},
		"template": map[string]any{
			"settings": settings,
			"mappings": map[string]any{
				"date_detection": false,
				"dynamic_templates": append(foldTemplates,
					// Every number a sender adds is a double, whole or not:
					// typed by the first value of each day, a whole number
					// first made the field long, which cut the fractions of
					// the rest and dropped them from sums and filters
					// (SRCH3-07).
					map[string]any{"whole_numbers_as_doubles": map[string]any{
						"match_mapping_type": "long",
						"mapping":            map[string]any{"type": "double"},
					}},
					map[string]any{"numbers_as_doubles": map[string]any{
						"match_mapping_type": "double",
						"mapping":            map[string]any{"type": "double"},
					}},
					map[string]any{"strings_as_keywords": map[string]any{
						"match_mapping_type": "string",
						"mapping":            map[string]any{"type": "keyword", "ignore_above": 8191},
					}},
				),
				"properties": props,
			},
		},
	}
}

// newerLogged is set once this process has said that a newer template is
// in place, so that is said once rather than at every start in place.
var newerLogged atomic.Bool

// PutIndexTemplate installs IndexTemplate, unless the template in place
// is already this one or comes from a newer Signalith. Several servers
// share one OpenSearch, and may run different versions while they are
// upgraded one by one: the newest template wins, whichever server starts
// last (see RestoreIndexTemplate for two that start together). A
// template of this version is written again only when its replicas or
// shards differ from this server's settings, so a changed setting still applies,
// and no start writes it for nothing. log may be nil.
//
// OpenSearch before 2.15 has no wildcard field type, so there the
// wildcard fields are keywords instead: they still match, except values
// longer than a keyword indexes.
func PutIndexTemplate(ctx context.Context, cl *store.Client, prefix string, replicas map[string]any, log *slog.Logger) error {
	_, err := putTemplate(ctx, cl, prefix, replicas, log, false)
	return err
}

// RestoreIndexTemplate installs IndexTemplate again only when the
// template in place is missing or from an older Signalith, and reports
// whether it did. Each server runs it every few minutes: during an
// upgrade, a server of the older version that started at the same time
// may have written its template over this one. A template of this
// version with other replicas or shards is left alone, so servers whose
// Replicas or Shards differ do not take turns rewriting it.
func RestoreIndexTemplate(ctx context.Context, cl *store.Client, prefix string, replicas map[string]any, log *slog.Logger) (bool, error) {
	return putTemplate(ctx, cl, prefix, replicas, log, true)
}

func putTemplate(ctx context.Context, cl *store.Client, prefix string, replicas map[string]any, log *slog.Logger, onlyOlder bool) (bool, error) {
	// Automatic shards follow the data nodes: a restore check rewrites a
	// template of this version whose shards no longer fit them, as every
	// server sizes them the same way from the same cluster.
	auto := fmt.Sprint(replicas["number_of_shards"]) == store.AutoShards
	replicas, err := fitShards(ctx, cl, prefix, replicas, log)
	if err != nil {
		return false, err
	}
	stored, found, err := getTemplate(ctx, cl, prefix)
	if err != nil {
		return false, err
	}
	older := false
	if found {
		switch v := storedVersion(stored); {
		case v > TemplateVersion:
			if log != nil && !newerLogged.Swap(true) {
				log.Info("An index template from a newer Signalith is in place; this server leaves it as it is",
					"template", prefix, "version", v, "this_version", TemplateVersion)
			}
			return false, nil
		case v == TemplateVersion && sameReplicas(stored, replicas):
			return false, nil
		case v == TemplateVersion && onlyOlder && !auto:
			return false, nil
		}
		older = storedVersion(stored) < TemplateVersion
	}
	tmpl := IndexTemplate(prefix, replicas)
	err = cl.PutIndexTemplate(ctx, prefix, tmpl)
	var se *store.Error
	if errors.As(err, &se) && se.Status == http.StatusBadRequest && strings.Contains(se.Body, "wildcard") {
		err = cl.PutIndexTemplate(ctx, prefix, withoutWildcard(tmpl))
	}
	if err == nil && log != nil && found {
		log.Info("index template updated; new days' indices get its settings", "template", prefix,
			"shards", tmpl["template"].(map[string]any)["settings"].(map[string]any)["number_of_shards"])
	}
	if err == nil && older {
		props := tmpl["template"].(map[string]any)["mappings"].(map[string]any)["properties"].(map[string]any)
		addToOpenMonths(ctx, cl, prefix, props, time.Now(), log)
	}
	return err == nil, err
}

// addToOpenMonths adds the fields of a newer template that the current
// month's indices lack to their mappings. A quiet data model keeps a
// whole month in one index (datamodel.MonthIndexName), which otherwise
// gets the new template's fields only next month: until then a field the
// new template types (an ip, a number) would be mapped as a keyword by
// the first event that has it. Only fields an index does not have are
// added: a field it has already, or one that clashes with an object or a
// field it has, keeps its mapping, and is logged. Settings such as shards
// and replicas cannot change on an open index and wait for the next one.
// It is best effort: a failure is logged, and never stops ingestion.
func addToOpenMonths(ctx context.Context, cl *store.Client, prefix string, props map[string]any, now time.Time, log *slog.Logger) {
	warn := func(msg string, args ...any) {
		if log != nil {
			log.Warn(msg, args...)
		}
	}
	pattern := prefix + "-*-" + datamodel.MonthOf(now)
	var indices map[string]struct {
		Mappings struct {
			Properties map[string]any `json:"properties"`
		} `json:"mappings"`
	}
	if err := cl.Do(ctx, http.MethodGet, "/"+url.PathEscape(pattern)+"/_mapping?ignore_unavailable=true&allow_no_indices=true", nil, &indices); err != nil {
		warn("could not read this month's indices to add the new template's fields; they get them next month", "pattern", pattern, "err", err)
		return
	}
	names := slices.Sorted(maps.Keys(indices))
	for _, index := range names {
		if _, month, ok := datamodel.SplitMonth(index); !ok || month != datamodel.MonthOf(now) {
			continue
		}
		have := map[string]string{}
		flattenProps("", indices[index].Mappings.Properties, have)
		add := map[string]any{}
		var clash []string
		for name, def := range props {
			if _, ok := have[name]; ok {
				if fmt.Sprint(def.(map[string]any)["type"]) != have[name] {
					clash = append(clash, name)
				}
				continue
			}
			if propClashes(name, have) {
				clash = append(clash, name)
				continue
			}
			add[name] = def
		}
		if len(clash) > 0 {
			slices.Sort(clash)
			warn("this month's index maps fields otherwise than the new template; they keep that mapping until next month's index",
				"index", index, "fields", strings.Join(clash[:min(len(clash), 20)], ","), "count", len(clash))
		}
		if len(add) == 0 {
			continue
		}
		err := cl.Do(ctx, http.MethodPut, "/"+url.PathEscape(index)+"/_mapping", map[string]any{"properties": add}, nil)
		if err != nil {
			warn("could not add the new template's fields to this month's index; it gets them next month", "index", index, "fields", len(add), "err", err)
			continue
		}
		if log != nil {
			log.Info("added the new template's fields to this month's index", "index", index, "fields", len(add))
		}
	}
}

// propClashes reports whether adding the field name (dotted) clashes with
// the fields an index has (flattened, dotted): a parent of name is a
// field there, or name is an object there.
func propClashes(name string, have map[string]string) bool {
	for i := range len(name) {
		if name[i] == '.' {
			if t, ok := have[name[:i]]; ok && t != "object" {
				return true
			}
		}
	}
	for h := range have {
		if strings.HasPrefix(h, name+".") {
			return true
		}
	}
	return false
}

// flattenProps flattens an index's mapping properties to dotted names
// and their types; an object without properties is "object".
func flattenProps(parent string, props map[string]any, out map[string]string) {
	for name, v := range props {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		full := name
		if parent != "" {
			full = parent + "." + name
		}
		if sub, ok := m["properties"].(map[string]any); ok {
			flattenProps(full, sub, out)
			continue
		}
		t, _ := m["type"].(string)
		if t == "" {
			t = "object"
		}
		out[full] = t
	}
}

// MaxAutoShards is the most primary shards an automatic opensearch.shards
// gives each day's index: past that, each search of a day would fan out to
// more shards than it gains from, and rollover (see Rollover) keeps the
// shards of a busy day small instead.
const MaxAutoShards = 8

// autoShardRoom is the share of the cluster's shard limit in use above
// which automatic shards fall back to one per index: each day adds an
// index per data model, and once the limit is reached OpenSearch refuses
// new indices, which stops ingestion at the start of a day.
const autoShardRoom = 0.5

// ShardRoomWarn is the share of the cluster's shard limit in use, or
// projected from the data models written each day and how long they are
// kept, at which Signalith warns: in the server log when the template is
// checked, and on the Servers page.
const ShardRoomWarn = 0.8

// roomLogged is set once this process has warned that automatic shards
// fell back to one, so the template checks every few minutes do not
// repeat it.
var roomLogged atomic.Bool

// fullLogged is when this process last warned that the cluster is near
// its shard limit (Unix seconds), so the template checks every few
// minutes repeat it only every few hours.
var fullLogged atomic.Int64

// fullLogEvery is how often the near-the-limit warning is repeated.
const fullLogEvery = 6 * time.Hour

// fitShards sets number_of_shards for the data nodes OpenSearch has.
//
// Automatic (store.AutoShards) is one primary per data node, up to
// MaxAutoShards, so each node writes and merges a share of every day
// rather than one node doing a whole day's merges; on one node it is one.
// It is one as well while the cluster already holds more than half the
// shards it allows, so more shards cannot be what stops ingestion.
//
// A number is capped at the number of data nodes. OpenSearch refuses new
// indices once a node holds cluster.max_shards_per_node shards (1,000 by
// default), and each day adds an index per data model, so more shards
// than nodes would fill that limit sooner than one shard per index does
// on one node, and stop ingestion at the start of a day. With at most one
// shard per node, each node holds no more per day than a single node
// holds with one.
//
// Whatever the number of nodes, it warns in the log when the cluster
// holds ShardRoomWarn of the shards it allows.
func fitShards(ctx context.Context, cl *store.Client, prefix string, settings map[string]any, log *slog.Logger) (map[string]any, error) {
	auto := fmt.Sprint(settings["number_of_shards"]) == store.AutoShards
	var want int
	if !auto {
		fmt.Sscan(fmt.Sprint(settings["number_of_shards"]), &want)
		if want <= 1 {
			shardRoomCheck(ctx, cl, prefix, log)
			return settings, nil
		}
	}
	nodes, err := cl.DataNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not count OpenSearch's data nodes for opensearch.shards: %w", err)
	}
	nodes = max(nodes, 1)
	out := maps.Clone(settings)
	checked := false
	if auto {
		want = min(nodes, MaxAutoShards)
		if want > 1 {
			used, limit, err := cl.ShardRoom(ctx)
			if err != nil {
				return nil, fmt.Errorf("could not read OpenSearch's shard limit for automatic opensearch.shards: %w", err)
			}
			warnShardRoom(prefix, used, limit, log)
			checked = true
			if float64(used) > autoShardRoom*float64(limit) {
				if log != nil && !roomLogged.Swap(true) {
					log.Warn("OpenSearch holds more than half the shards it allows, so each new day's events get one shard per data model instead of one per data node; "+
						"keep fewer days, or raise cluster.max_shards_per_node",
						"template", prefix, "shards_in_use", used, "shard_limit", limit)
				}
				want = 1
			}
		}
	} else if want > nodes {
		if log != nil {
			log.Warn("opensearch.shards is more than OpenSearch's data nodes; each new day's events get one shard per data node instead",
				"template", prefix, "shards", want, "data_nodes", nodes)
		}
		want = nodes
	}
	if !checked {
		shardRoomCheck(ctx, cl, prefix, log)
	}
	if want <= 1 {
		delete(out, "number_of_shards")
	} else {
		out["number_of_shards"] = want
	}
	return out, nil
}

// shardRoomCheck warns when the cluster is near its shard limit. It is
// best effort: a user without the right to read the cluster settings
// still gets its template.
func shardRoomCheck(ctx context.Context, cl *store.Client, prefix string, log *slog.Logger) {
	if log == nil {
		return
	}
	if used, limit, err := cl.ShardRoom(ctx); err == nil {
		warnShardRoom(prefix, used, limit, log)
	}
}

// warnShardRoom logs, every few hours at most, that the cluster holds
// ShardRoomWarn or more of the shards it allows.
func warnShardRoom(prefix string, used, limit int, log *slog.Logger) {
	if log == nil || !NearShardLimit(used, limit) {
		return
	}
	now := time.Now().Unix()
	last := fullLogged.Load()
	if last != 0 && now-last < int64(fullLogEvery/time.Second) || !fullLogged.CompareAndSwap(last, now) {
		return
	}
	log.Warn("OpenSearch is near its shard limit; once it is reached, OpenSearch refuses each new day's indices and events stop being stored. "+
		"Keep fewer days, send fewer data models, add a data node, or raise cluster.max_shards_per_node (a soft limit)",
		"template", prefix, "shards_in_use", used, "shard_limit", limit)
}

// NearShardLimit reports whether used shards are ShardRoomWarn or more of
// limit.
func NearShardLimit(used, limit int) bool {
	return limit > 0 && float64(used) >= ShardRoomWarn*float64(limit)
}

// getTemplate reads the index template called name, as OpenSearch keeps
// it; found is false when there is none.
func getTemplate(ctx context.Context, cl *store.Client, name string) (tmpl map[string]any, found bool, err error) {
	var out struct {
		Templates []struct {
			Name     string         `json:"name"`
			Template map[string]any `json:"index_template"`
		} `json:"index_templates"`
	}
	err = cl.Do(ctx, http.MethodGet, "/_index_template/"+url.PathEscape(name), nil, &out)
	var se *store.Error
	if errors.As(err, &se) && se.Status == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	for _, t := range out.Templates {
		if t.Name == name {
			return t.Template, true, nil
		}
	}
	return nil, false, nil
}

// storedVersion returns the template_version in a stored template's
// _meta, or 0 for a template from before there was one.
func storedVersion(tmpl map[string]any) int {
	meta, _ := tmpl["_meta"].(map[string]any)
	sig, _ := meta["signalith"].(map[string]any)
	var n int
	if v, ok := sig["template_version"]; ok {
		// A number, however it was decoded (json.Number with the store
		// client), or text.
		fmt.Sscan(fmt.Sprint(v), &n)
	}
	return n
}

// sameReplicas reports whether a stored template has the replica and
// shard settings want. OpenSearch gives settings back under "index", with
// values as text; a template put as is (a test's fake) has them as they
// were put.
func sameReplicas(tmpl map[string]any, want map[string]any) bool {
	inner, _ := tmpl["template"].(map[string]any)
	settings, _ := inner["settings"].(map[string]any)
	got := func(key string) string {
		if v, ok := settings[key]; ok {
			return fmt.Sprint(v)
		}
		if ix, ok := settings["index"].(map[string]any); ok {
			if v, ok := ix[key]; ok {
				return fmt.Sprint(v)
			}
		}
		if v, ok := settings["index."+key]; ok {
			return fmt.Sprint(v)
		}
		return ""
	}
	for _, key := range []string{"auto_expand_replicas", "number_of_replicas"} {
		w := ""
		if v, ok := want[key]; ok {
			w = fmt.Sprint(v)
		}
		g := got(key)
		if key == "auto_expand_replicas" && g == "false" {
			g = ""
		}
		if g != w {
			return false
		}
	}
	// One shard unless the settings ask for more (IndexTemplate always
	// writes the number; a fake template may leave it out).
	w, g := "1", got("number_of_shards")
	if v, ok := want["number_of_shards"]; ok {
		w = fmt.Sprint(v)
	}
	if g == "" {
		g = "1"
	}
	return g == w
}

// withoutWildcard maps a template's wildcard fields as keywords.
func withoutWildcard(tmpl map[string]any) map[string]any {
	props := tmpl["template"].(map[string]any)["mappings"].(map[string]any)["properties"].(map[string]any)
	for name, typ := range knownFields {
		if typ == "wildcard" {
			props[name] = map[string]any{"type": "keyword", "ignore_above": 8191}
		}
	}
	return tmpl
}
