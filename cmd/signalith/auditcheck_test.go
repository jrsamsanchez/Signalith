// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// The audit check reports records removed once it finds them still
// missing when it checks again, and only once while they stay missing,
// however old they are (SH-04).
func TestHourlyAuditCheckReportsRemovals(t *testing.T) {
	fake := ostest.New(t)
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", dir)
	c := config.Default()
	c.OpenSearch.URL = fake.URL
	c.Lookups.Dir = filepath.Join(dir, "lookups")
	cl := store.New(store.Config{URL: fake.URL})
	prefix := c.OpenSearch.IndexPrefix
	sink := audit.NewSink(audit.SinkOptions{Dir: filepath.Join(dir, "spool"), NodeID: "n1", Server: "a", Client: cl, Prefix: prefix})
	start := time.Now().Add(-3 * 24 * time.Hour)
	for i := range 5 {
		sink.Add(audit.Event{Time: start.Add(time.Duration(i) * time.Minute), Message: "x.y: record", Fields: map[string]string{"i": strings.Repeat("a", i)}})
	}
	if err := sink.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	res, err := cl.Search(context.Background(), audit.Pattern(prefix), map[string]any{"query": map[string]any{"term": map[string]any{"seq": 3}}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	var page struct {
		Hits struct {
			Hits []struct {
				Index string `json:"_index"`
				ID    string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(b, &page); err != nil || len(page.Hits.Hits) != 1 {
		t.Fatalf("record 3: %v %s", err, b)
	}
	h := page.Hits.Hits[0]
	if err := cl.Do(context.Background(), "DELETE", "/"+h.Index+"/_doc/"+h.ID, nil, nil); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	auditConfirmAfter = 0
	defer func() { auditConfirmAfter = 10 * time.Minute }()
	st := &auditCheckState{}
	tampers := func() int { return strings.Count(logs.String(), "audit.tamper:") }
	// The first run reads 35 days, and checks again before it reports.
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, time.Now())
	if n := tampers(); n != 1 || !strings.Contains(logs.String(), "removed=1") || !strings.Contains(logs.String(), "audit=true") {
		t.Fatalf("after the first check: %s", logs.String())
	}
	// An hourly run reads 25 hours: the older problem is neither reported
	// again nor forgotten.
	hourly := time.Now()
	if hourly.UTC().Hour() == 0 {
		hourly = hourly.Add(time.Hour)
	}
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, hourly)
	daily := time.Now().UTC().Truncate(24 * time.Hour).Add(24*time.Hour + 30*time.Minute)
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, daily)
	if n := tampers(); n != 1 {
		t.Fatalf("reported again: %s", logs.String())
	}
}

// An audit check that cannot run (here OpenSearch refuses its reads) is
// raised as an audit.check_failed record once it failed twice in a row,
// once for each run of failures, handed to the tap like every audit
// record so the audit integrity alert goes out (5c).
func TestHourlyAuditCheckThatCannotRunIsRaised(t *testing.T) {
	fake := ostest.New(t)
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", dir)
	c := config.Default()
	c.OpenSearch.URL = fake.URL
	c.Lookups.Dir = filepath.Join(dir, "lookups")
	cl := store.New(store.Config{URL: fake.URL})
	sink := audit.NewSink(audit.SinkOptions{Dir: filepath.Join(dir, "spool"), NodeID: "n1", Server: "a"})
	t.Cleanup(func() { _ = sink.Close() })
	var tapped []audit.Event
	sink.SetTap(func(ev audit.Event) { tapped = append(tapped, ev) })
	var logs bytes.Buffer
	log := slog.New(audit.Handler(slog.NewTextHandler(&logs, nil), sink))
	failed := func() int {
		n := 0
		for _, ev := range tapped {
			if ev.Action == audit.ActionCheckFailed {
				n++
			}
		}
		return n
	}
	refuse := func(on bool) {
		fake.SetFault(func(method, path string) *ostest.Fault {
			if on && strings.Contains(path, "_search") {
				return &ostest.Fault{Status: 403, Type: "cluster_block_exception"}
			}
			return nil
		})
	}
	st := &auditCheckState{}
	now := time.Now()
	refuse(true)
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, now)
	if n := failed(); n != 0 {
		t.Fatalf("raised after one failure: %s", logs.String())
	}
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, now.Add(time.Hour))
	if n := failed(); n != 1 {
		t.Fatalf("%d audit.check_failed records after two failures: %s", n, logs.String())
	}
	var ev audit.Event
	for _, e := range tapped {
		if e.Action == audit.ActionCheckFailed {
			ev = e
		}
	}
	if ev.Fields["failures"] != "2" || ev.Fields["reason"] == "" || ev.Fields["since"] != now.UTC().Format(time.RFC3339) {
		t.Errorf("record %+v", ev)
	}
	// Heads failing counts the same, and the run of failures is raised
	// once.
	st.checkFailed(context.Background(), log, errors.New("the latest audit records cannot be read"), now.Add(2*time.Hour))
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, now.Add(3*time.Hour))
	if n := failed(); n != 1 {
		t.Fatalf("raised again in the same run of failures: %d", n)
	}
	// A check that runs ends it; a single failure after is not raised.
	refuse(false)
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, now.Add(4*time.Hour))
	if st.failed != 0 {
		t.Fatalf("still failing after a run that checked: %+v", st)
	}
	refuse(true)
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, now.Add(5*time.Hour))
	if n := failed(); n != 1 {
		t.Fatalf("raised after one new failure: %d", n)
	}
	// A stop is not a failure: the next failure is the second in a row.
	st2 := &auditCheckState{failed: 1, failedSince: now.Add(-time.Hour)}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	st2.checkFailed(stopped, log, errors.New("context canceled"), now)
	if st2.failed != 1 || failed() != 1 {
		t.Fatalf("a stop counted as a failure: %+v", st2)
	}
	st2.checkFailed(context.Background(), log, errors.New("timed out"), now)
	if n := failed(); n != 2 {
		t.Fatalf("not raised after the second failure in a row: %d", n)
	}
}

// The 35-day sweep runs a day after the last one, whatever the hour the
// runs drifted to, and problems older than it reads are forgotten.
func TestHourlyAuditCheckSweepsDaily(t *testing.T) {
	fake := ostest.New(t)
	dir := t.TempDir()
	t.Setenv("SIGNALITH_STATE_DIR", dir)
	c := config.Default()
	c.OpenSearch.URL = fake.URL
	c.Lookups.Dir = filepath.Join(dir, "lookups")
	cl := store.New(store.Config{URL: fake.URL})
	log := slog.New(slog.DiscardHandler)
	now := time.Now()
	// Older than any range a run reads, so no run forgets it otherwise.
	st := &auditCheckState{reported: map[string]time.Time{"old": now.Add(-40 * 24 * time.Hour)}}
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, now)
	if !st.swept.Equal(now) {
		t.Fatalf("first run swept at %v", st.swept)
	}
	if _, ok := st.reported["old"]; ok {
		t.Error("a problem older than 35 days was kept")
	}
	for i := 1; i < 24; i++ {
		checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, now.Add(time.Duration(i)*time.Hour+7*time.Minute))
	}
	if !st.swept.Equal(now) {
		t.Fatalf("swept again within a day, at %v", st.swept)
	}
	next := now.Add(24*time.Hour + 30*time.Minute)
	checkAuditRecords(context.Background(), c, cl, nil, nil, log, st, next)
	if !st.swept.Equal(next) {
		t.Fatalf("no sweep a day after the last: %v", st.swept)
	}
}

// namesDoer answers the hourly check of audit names: a template that
// gives an alias named like an audit index, and next month's name taken
// by that alias.
type namesDoer struct{ next string }

func (d namesDoer) Do(_ context.Context, method, path string, _, out any) error {
	switch method + " " + path {
	case "GET /_index_template":
		return json.Unmarshal([]byte(`{"index_templates":[{"name":"redirect","index_template":{"index_patterns":["signalith_x-*"],"priority":1,`+
			`"template":{"aliases":{"`+d.next+`":{"is_write_index":true}}}}}]}`), out)
	case "GET /" + d.next + "/_settings":
		return json.Unmarshal([]byte(`{"signalith_x-1":{"settings":{"index":{}}}}`), out)
	}
	return &store.Error{Status: 404, Body: `{}`}
}

// The hourly check raises an audit name that is an alias, and a template
// that would make one, at each run.
func TestHourlyAuditCheckFindsAliases(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	d := namesDoer{next: "signalith_audit-2027.01"}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	for range 2 {
		checkAuditNames(context.Background(), d, "signalith", log, now)
	}
	out := buf.String()
	if strings.Count(out, "audit.tamper") != 2 || !strings.Contains(out, "is an alias of signalith_x-1") || !strings.Contains(out, "redirect") {
		t.Fatalf("logged:\n%s", out)
	}
	buf.Reset()
	checkAuditNames(context.Background(), namesDoer{next: "x"}, "signalith", log, now)
	if strings.Contains(buf.String(), "audit.tamper") {
		t.Fatalf("raised with nothing found:\n%s", buf.String())
	}
}
