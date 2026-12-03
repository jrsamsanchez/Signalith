// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

func TestGlobsOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"signalith_audit-*", "signalith_audit-*", true},
		{"signalith_audit-2027.01", "signalith_audit-*", true},
		{"signalith*", "signalith_audit-*", true},
		{"*", "signalith_audit-*", true},
		{"*audit-2027*", "signalith_audit-*", true},
		{"signalith-*", "signalith_audit-*", false},
		{"signalith_config", "signalith_audit-*", false},
		{"other_audit-*", "signalith_audit-*", false},
		{"signalith_audit", "signalith_audit-*", false},
	} {
		if got := globsOverlap(tc.a, tc.b); got != tc.want {
			t.Errorf("globsOverlap(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

// healSink is a sink with the template check on, healing at each call,
// whose tap collects what it raises.
func healSink(t *testing.T, d *osDoer) (*Sink, *[]Event) {
	t.Helper()
	HealEvery = 0
	t.Cleanup(func() { HealEvery = 5 * time.Minute })
	s := newTestSink(t, SinkOptions{Dir: filepath.Join(t.TempDir(), "spool"), NodeID: "n1", Prefix: testPrefix})
	var mu sync.Mutex
	var tapped []Event
	s.SetTap(func(ev Event) {
		mu.Lock()
		tapped = append(tapped, ev)
		mu.Unlock()
	})
	s.SetTarget(tplBulk{d}, testPrefix)
	s.CheckTemplate("")
	now := s.now().UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for _, m := range []time.Time{month, month.AddDate(0, 1, 0)} {
		d.answers["POST /_index_template/_simulate_index/"+IndexName(testPrefix, m)] = simulated(t, testPrefix, "", nil)
	}
	return s, &tapped
}

func sentCount(d *osDoer, key string) int {
	n := 0
	for _, k := range d.sent {
		if k == key {
			n++
		}
	}
	return n
}

// Index templates other than the audit one that match audit index names
// at its priority or above, or give an alias named like an audit index,
// are raised, again each TamperRepeat while they stay; none is deleted.
func TestStrayTemplatesAreRaised(t *testing.T) {
	d := &osDoer{answers: map[string]string{}}
	s, tapped := healSink(t, d)
	tpl := func(name string, prio int, patterns []string, aliases map[string]any) map[string]any {
		return map[string]any{"name": name, "index_template": map[string]any{"index_patterns": patterns, "priority": prio,
			"template": map[string]any{"aliases": aliases}}}
	}
	list := map[string]any{"index_templates": []any{
		tpl(TemplateName(testPrefix), 500, []string{Pattern(testPrefix)}, nil),
		tpl(testPrefix, 100, []string{testPrefix + "-*"}, nil),
		tpl("catchall", 10, []string{"*"}, nil),
		tpl("evil", 1000, []string{testPrefix + "_audit-2027.01"}, nil),
		tpl("redirect", 1, []string{testPrefix + "_x-*"}, map[string]any{testPrefix + "_audit-2027.02": map[string]any{"is_write_index": true}}),
		tpl(testPrefix+"_config", 900, []string{"*"}, nil),
	}}
	b, _ := json.Marshal(list)
	d.answers["GET /_index_template"] = string(b)
	s.healNow(context.Background(), true)
	for _, sent := range d.sent {
		if strings.HasPrefix(sent, "DELETE ") {
			t.Errorf("deleted: %s", sent)
		}
	}
	if n := tamperCount(*tapped, ActionTamper); n != 3 {
		t.Fatalf("%d tamper records, want 3: %+v", n, *tapped)
	}
	// Not raised again before TamperRepeat.
	s.healNow(context.Background(), true)
	if n := tamperCount(*tapped, ActionTamper); n != 3 {
		t.Fatalf("%d tamper records, want 3", n)
	}
	TamperRepeat = 0
	defer func() { TamperRepeat = time.Hour }()
	s.healNow(context.Background(), true)
	if n := tamperCount(*tapped, ActionTamper); n != 6 {
		t.Fatalf("%d tamper records, want 6", n)
	}
}

// An audit index name that resolves to another index is raised while it
// lasts.
func TestAuditAliasIsRaised(t *testing.T) {
	d := &osDoer{answers: map[string]string{}}
	s, tapped := healSink(t, d)
	now := s.now().UTC()
	next := IndexName(testPrefix, time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC))
	d.answers["GET /"+next+"/_settings"] = `{"` + testPrefix + `_x-1":{"settings":{"index":{}}}}`
	for range 2 {
		s.healNow(context.Background(), true)
	}
	n, ev := countAction(*tapped, ActionTamper)
	if n != 1 || !strings.Contains(ev.Fields["detail"], next+" is an alias of "+testPrefix+"_x-1") {
		t.Fatalf("%d tamper records, last %+v", n, ev)
	}
	lines, err := AliasTampered(context.Background(), d, testPrefix, s.now())
	if err != nil || len(lines) != 1 {
		t.Fatalf("AliasTampered %q %v", lines, err)
	}
}

// Settings of the live audit index that would have the retention policy
// delete it early, or not at all, are raised.
func TestAuditIndexRetentionSettings(t *testing.T) {
	d := &osDoer{answers: map[string]string{}}
	s, tapped := healSink(t, d)
	cur := IndexName(testPrefix, s.now())
	d.answers["GET /"+cur+"/_settings"] = `{"` + cur + `":{"settings":{"index":{"creation_date":"86400000",` +
		`"plugins":{"index_state_management":{"auto_manage":"false"}}}}}}`
	d.answers["GET /_plugins/_ism/explain/"+cur] = `{"` + cur + `":{"index.plugins.index_state_management.policy_id":"keep-forever"}}`
	s.healNow(context.Background(), true)
	n, ev := countAction(*tapped, ActionTamper)
	if n != 1 {
		t.Fatalf("%d tamper records: %+v", n, *tapped)
	}
	for _, w := range []string{"before its month", "auto_manage is false", "keep-forever"} {
		if !strings.Contains(ev.Fields["detail"], w) {
			t.Errorf("want %q in %q", w, ev.Fields["detail"])
		}
	}
	// As Signalith makes it: nothing.
	d.answers["GET /"+cur+"/_settings"] = `{"` + cur + `":{"settings":{"index":{"creation_date":"` +
		jsonNumber(s.now().UnixMilli()) + `"}}}}`
	delete(d.answers, "GET /_plugins/_ism/explain/"+cur)
	TamperRepeat = 0
	defer func() { TamperRepeat = time.Hour }()
	s.healNow(context.Background(), true)
	if n, _ := countAction(*tapped, ActionTamper); n != 1 {
		t.Fatalf("%d tamper records once put right", n)
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// A read_only_allow_delete block on the audit index while every disk has
// room was not set by OpenSearch: it is taken off and raised.
func TestDiskBlockWithRoomIsTakenOff(t *testing.T) {
	d := &osDoer{answers: map[string]string{}}
	s, tapped := healSink(t, d)
	cur := IndexName(testPrefix, s.now())
	d.answers["GET /"+cur+"/_settings"] = `{"` + cur + `":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`
	d.answers["GET /_cluster/settings?include_defaults=true&flat_settings=true"] = `{"defaults":{"cluster.routing.allocation.disk.watermark.high":"90%"}}`
	d.answers["GET /_cat/allocation?format=json"] = `[{"disk.percent":"40"},{"disk.percent":null}]`
	s.healNow(context.Background(), true)
	if sentCount(d, "PUT /"+cur+"/_settings") != 1 {
		t.Fatalf("not taken off: %q", d.sent)
	}
	if n, ev := countAction(*tapped, ActionTamper); n != 1 || ev.Fields["blocks"] != "index.blocks.read_only_allow_delete" {
		t.Fatalf("%d tamper records, last %+v", n, ev)
	}
	// With a disk near its watermark, it is OpenSearch's: left alone.
	d.answers["GET /_cat/allocation?format=json"] = `[{"disk.percent":"88"}]`
	s.healNow(context.Background(), true)
	if sentCount(d, "PUT /"+cur+"/_settings") != 1 {
		t.Fatal("a block of a full disk was taken off")
	}
}

// A template check OpenSearch keeps refusing is logged and raised as
// audit.check_failed, once until it runs again.
func TestTemplateCheckThatFailsIsRaised(t *testing.T) {
	d := &osDoer{answers: map[string]string{}, status: map[string]int{}}
	s, tapped := healSink(t, d)
	now := s.now().UTC()
	next := IndexName(testPrefix, time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC))
	d.status["POST /_index_template/_simulate_index/"+next] = http.StatusForbidden
	for range CheckFailedAfter + 2 {
		s.healNow(context.Background(), true)
	}
	if n, ev := countAction(*tapped, ActionCheckFailed); n != 1 || ev.Fields["check"] != "template" {
		t.Fatalf("%d check_failed records, last %+v", n, ev)
	}
	delete(d.status, "POST /_index_template/_simulate_index/"+next)
	s.healNow(context.Background(), true)
	d.status["POST /_index_template/_simulate_index/"+next] = http.StatusForbidden
	for range CheckFailedAfter {
		s.healNow(context.Background(), true)
	}
	if n, _ := countAction(*tapped, ActionCheckFailed); n != 2 {
		t.Fatalf("%d check_failed records after a new run of failures", n)
	}
}

// creatingWriter is an audit login that creates indices: names in alias
// are aliases.
type creatingWriter struct {
	mu      sync.Mutex
	alias   map[string]bool
	made    map[string]bool
	creates []string
	stored  int
}

func (w *creatingWriter) CreateIndex(_ context.Context, name string, _ any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.creates = append(w.creates, name)
	switch {
	case w.alias[name]:
		return &store.Error{Status: 400, Body: `{"error":{"type":"invalid_index_name_exception","reason":"Invalid index name [` + name + `], already exists as alias"}}`}
	case w.made[name]:
		return &store.Error{Status: 400, Body: `{"error":{"type":"resource_already_exists_exception","reason":"index [` + name + `] already exists"}}`}
	}
	if w.made == nil {
		w.made = map[string]bool{}
	}
	w.made[name] = true
	return nil
}

func (w *creatingWriter) Bulk(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range docs {
		if !w.made[d.Index] {
			panic("written before " + d.Index + " was made")
		}
	}
	w.stored += len(docs)
	return nil, nil
}

// The audit login creates each month's audit index before writing to it,
// so a name an alias holds fails, and the records stay in the spool.
func TestWriterCreatesTheIndexFirst(t *testing.T) {
	w := &creatingWriter{}
	s := newTestSink(t, SinkOptions{NodeID: "n1", Prefix: testPrefix})
	var tapped []Event
	s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
	s.SetTarget(&blockIndex{}, testPrefix)
	s.SetWriter(func() Bulker { return w })
	addN(s, 2, 0)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	cur := IndexName(testPrefix, time.Now())
	if w.stored != 2 || !slices.Equal(w.creates, []string{cur}) {
		t.Fatalf("stored %d, creates %q", w.stored, w.creates)
	}
	// Made once per process; one made by another server is found made.
	addN(s, 1, 2)
	if err := s.Flush(context.Background()); err != nil || len(w.creates) != 1 {
		t.Fatalf("%v, creates %q", err, w.creates)
	}
	s2 := newTestSink(t, SinkOptions{NodeID: "n2", Prefix: testPrefix})
	s2.SetTarget(&blockIndex{}, testPrefix)
	s2.SetWriter(func() Bulker { return w })
	addN(s2, 1, 0)
	if err := s2.Flush(context.Background()); err != nil {
		t.Fatalf("an index another server made: %v", err)
	}
	// An alias holding the name: nothing is written there.
	w2 := &creatingWriter{alias: map[string]bool{cur: true}}
	s3 := newTestSink(t, SinkOptions{NodeID: "n3", Prefix: testPrefix})
	var tapped3 []Event
	s3.SetTap(func(ev Event) { tapped3 = append(tapped3, ev) })
	s3.SetTarget(&blockIndex{}, testPrefix)
	s3.SetWriter(func() Bulker { return w2 })
	addN(s3, 1, 0)
	err := s3.Flush(context.Background())
	if err == nil || !strings.Contains(err.Error(), "alias") || w2.stored != 0 {
		t.Fatalf("flush with an alias: %v, stored %d", err, w2.stored)
	}
	if n, ev := countAction(tapped3, ActionTamper); n != 1 || ev.Fields["index"] != cur {
		t.Fatalf("%d tamper records, last %+v", n, ev)
	}
	if st := s3.Stats(); st.SpooledBytes == 0 {
		t.Fatal("the records left the spool")
	}
}

// A template above the audit one (one that sets an old creation date,
// say, so the retention policy would delete the month at once) keeps a
// new month's index from being made: the records stay in the spool and
// audit.tamper says why, until the template is gone.
func TestNoNewAuditIndexWhileATemplateWouldChangeIt(t *testing.T) {
	d := &osDoer{answers: map[string]string{}, status: map[string]int{}}
	s, tapped := healSink(t, d)
	w := &creatingWriter{}
	s.SetWriter(func() Bulker { return w })
	cur := IndexName(testPrefix, s.now())
	d.status["GET /"+cur+"/_settings"] = http.StatusNotFound
	stray := map[string]any{"index_templates": []any{map[string]any{"name": "pastdate", "index_template": map[string]any{
		"index_patterns": []string{testPrefix + "_audit-*"}, "priority": 1000,
		"template": map[string]any{"settings": map[string]any{"index": map[string]any{"creation_date": "1"}}}}}}}
	b, _ := json.Marshal(stray)
	d.answers["GET /_index_template"] = string(b)
	addN(s, 2, 0)
	err := s.Flush(context.Background())
	if err == nil || len(w.creates) != 0 || w.stored != 0 {
		t.Fatalf("created %q, stored %d, err %v", w.creates, w.stored, err)
	}
	found := false
	for _, ev := range *tapped {
		if ev.Action == ActionTamper && strings.Contains(ev.Message, "not created") && strings.Contains(ev.Fields["detail"], "pastdate") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no tamper record about the index not made: %+v", *tapped)
	}
	// Once it is gone, the month is made and the records written.
	d.answers["GET /_index_template"] = `{"index_templates":[]}`
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The tamper records went into the spool too.
	if !slices.Equal(w.creates, []string{cur}) || w.stored < 2 {
		t.Fatalf("created %q, stored %d", w.creates, w.stored)
	}
}
