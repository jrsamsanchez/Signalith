// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// blockIndex is an OpenSearch whose audit index may have a block set on
// it: writes are refused while it does, and its settings can be read and
// the block taken off, unless putErr says the login may not.
type blockIndex struct {
	mu      sync.Mutex
	block   string // "write", "read_only" or "read_only_allow_delete"; "" for none
	putErr  error
	puts    []string
	stored  int
	failErr error // when set, Bulk fails with it as a whole
}

func (b *blockIndex) Bulk(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failErr != nil {
		return nil, b.failErr
	}
	if b.block == "" {
		b.stored += len(docs)
		return nil, nil
	}
	var errs []store.BulkItemError
	for i, d := range docs {
		e := store.BulkItemError{Index: d.Index, Pos: i, Type: "cluster_block_exception", Status: 403,
			Reason: "index [" + d.Index + "] blocked by: [FORBIDDEN/8/index write (api)];"}
		if b.block == "read_only_allow_delete" {
			e.Status, e.Reason = 429, "index ["+d.Index+"] blocked by: [TOO_MANY_REQUESTS/12/disk usage exceeded flood-stage watermark, index has read-only-allow-delete block];"
		}
		errs = append(errs, e)
	}
	return errs, nil
}

func (b *blockIndex) Do(_ context.Context, method, path string, body any, out any) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	idx := strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/_settings")
	switch method {
	case "GET":
		set := map[string]any{"number_of_shards": "1"}
		if b.block != "" {
			set["blocks"] = map[string]any{b.block: "true"}
		}
		raw, _ := json.Marshal(map[string]any{idx: map[string]any{"settings": map[string]any{"index": set}}})
		return json.Unmarshal(raw, out)
	case "PUT":
		raw, _ := json.Marshal(body)
		b.puts = append(b.puts, string(raw))
		if b.putErr != nil {
			return b.putErr
		}
		if strings.Contains(string(raw), `"blocks.`+b.block+`":false`) {
			b.block = ""
		}
	}
	return nil
}

func (b *blockIndex) set(f func(b *blockIndex)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	f(b)
}

// tapped counts the records of an action a tap heard.
func countAction(evs []Event, action string) (n int, last Event) {
	for _, ev := range evs {
		if ev.Action == action {
			n++
			last = ev
		}
	}
	return n, last
}

// Flushes that keep failing are raised once as an audit.refused record
// after RefusedAlert, whatever the cause: errors that take turns keep the
// episode going, and only a flush that succeeds ends it.
func TestFailingFlushesRaiseOneRefusal(t *testing.T) {
	RefusedAlert = 10 * time.Minute
	defer func() { RefusedAlert = 15 * time.Minute }()
	start := time.Now()
	now := start
	ix := &blockIndex{block: "write"}
	// Only Bulk: no settings to read or fix here.
	bulk := bulkFunc(ix.Bulk)
	s := newTestSink(t, SinkOptions{NodeID: "n1", Prefix: testPrefix, Now: func() time.Time { return now }})
	s.SetKeySource(keySource("k1"))
	var tapped []Event
	s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
	s.SetTarget(bulk, testPrefix)
	addN(s, 2, 0)
	flush := func(at time.Duration, fail error) {
		t.Helper()
		now = start.Add(at)
		ix.set(func(b *blockIndex) { b.failErr = fail })
		if err := s.Flush(context.Background()); err == nil {
			t.Fatalf("flush at %v succeeded", at)
		}
	}
	flush(0, nil)
	flush(6*time.Minute, errors.New("dial tcp: connection refused"))
	flush(9*time.Minute, &store.Error{Status: 403, Body: `{"error":{"type":"security_exception"}}`})
	if n, _ := countAction(tapped, ActionRefused); n != 0 {
		t.Fatalf("audit.refused before %v: %+v", RefusedAlert, tapped)
	}
	flush(11*time.Minute, nil)
	flush(12*time.Minute, nil)
	n, ev := countAction(tapped, ActionRefused)
	if n != 1 || ev.Fields["cause"] != "write_block" || ev.Fields["since"] != start.UTC().Format(time.RFC3339) ||
		!strings.Contains(ev.Fields["reason"], "cluster_block_exception") || !strings.Contains(ev.Message, "write block") {
		t.Fatalf("%d audit.refused records, last %+v", n, ev)
	}
	// A flush that succeeds ends the episode; the next one is raised
	// again.
	ix.set(func(b *blockIndex) { b.block = "" })
	now = start.Add(13 * time.Minute)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	addN(s, 1, 2)
	flush(20*time.Minute, errors.New("dial tcp: connection refused"))
	flush(31*time.Minute, errors.New("dial tcp: connection refused"))
	if n, ev := countAction(tapped, ActionRefused); n != 2 || ev.Fields["cause"] != "unavailable" {
		t.Fatalf("%d audit.refused records, last %+v", n, ev)
	}
}

// A write block set on the audit index through the API is taken off and
// raised as an audit.tamper record, while the flushes fail.
func TestWriteBlockIsTakenOff(t *testing.T) {
	for _, block := range []string{"write", "read_only"} {
		t.Run(block, func(t *testing.T) {
			ix := &blockIndex{block: block}
			s := newTestSink(t, SinkOptions{NodeID: "n1", Prefix: testPrefix})
			s.SetKeySource(keySource("k1"))
			var tapped []Event
			s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
			s.SetTarget(ix, testPrefix)
			addN(s, 2, 0)
			if err := s.Flush(context.Background()); err == nil {
				t.Fatal("flush succeeded while the index was blocked")
			}
			n, ev := countAction(tapped, ActionTamper)
			if n != 1 || ev.Fields["removed"] != "true" || ev.Fields["blocks"] != "index.blocks."+block || !strings.Contains(ev.Message, "taken off") {
				t.Fatalf("%d audit.tamper records, last %+v", n, ev)
			}
			if len(ix.puts) != 1 || !strings.Contains(ix.puts[0], `"blocks.`+block+`":false`) {
				t.Fatalf("settings put %v", ix.puts)
			}
			if err := s.Flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			// The records and the audit.tamper record.
			if ix.stored != 3 {
				t.Fatalf("stored %d", ix.stored)
			}
		})
	}
}

// When Signalith's login may not change the audit index's settings, the
// block stays: the audit.tamper record is raised once, and the
// audit.refused record of the flushes that fail goes out too.
func TestWriteBlockThatCannotBeTakenOff(t *testing.T) {
	RefusedAlert, HealEvery = 0, 0
	defer func() { RefusedAlert, HealEvery = 15*time.Minute, 5*time.Minute }()
	ix := &blockIndex{block: "write", putErr: &store.Error{Status: 403,
		Body: `{"error":{"type":"security_exception","reason":"no permissions for [indices:admin/settings/update]"}}`}}
	s := newTestSink(t, SinkOptions{NodeID: "n1", Prefix: testPrefix})
	s.SetKeySource(keySource("k1"))
	var tapped []Event
	s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
	s.SetTarget(ix, testPrefix)
	addN(s, 2, 0)
	for range 4 {
		if err := s.Flush(context.Background()); err == nil {
			t.Fatal("flush succeeded while the index was blocked")
		}
	}
	if len(ix.puts) != 4 {
		t.Errorf("tried to take the block off %d times, want 4", len(ix.puts))
	}
	n, ev := countAction(tapped, ActionTamper)
	if n != 1 || ev.Fields["removed"] != "false" || !strings.Contains(ev.Message, "may not change") || !strings.Contains(ev.Fields["error"], "settings/update") {
		t.Fatalf("%d audit.tamper records, last %+v", n, ev)
	}
	if n, ev := countAction(tapped, ActionRefused); n != 1 || ev.Fields["cause"] != "write_block" {
		t.Fatalf("%d audit.refused records, last %+v", n, ev)
	}
	// Once an OpenSearch admin takes it off, the records are written.
	ix.set(func(b *blockIndex) { b.block = "" })
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ix.stored != 4 {
		t.Fatalf("stored %d, want the 2 records, audit.tamper and audit.refused", ix.stored)
	}
	// Set again later: raised again.
	ix.set(func(b *blockIndex) { b.block = "write" })
	addN(s, 1, 2)
	_ = s.Flush(context.Background())
	if n, _ := countAction(tapped, ActionTamper); n != 2 {
		t.Fatalf("%d audit.tamper records after the block came back", n)
	}
}

// The block OpenSearch sets itself when its disk is full is left alone:
// it lifts it once there is room. The audit.refused record says why the
// records wait.
func TestDiskFullBlockIsLeftAlone(t *testing.T) {
	RefusedAlert, HealEvery = 0, 0
	defer func() { RefusedAlert, HealEvery = 15*time.Minute, 5*time.Minute }()
	ix := &blockIndex{block: "read_only_allow_delete"}
	s := newTestSink(t, SinkOptions{NodeID: "n1", Prefix: testPrefix})
	var tapped []Event
	s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
	s.SetTarget(ix, testPrefix)
	addN(s, 1, 0)
	for range 2 {
		if err := s.Flush(context.Background()); err == nil {
			t.Fatal("flush succeeded while the disk was full")
		}
	}
	if len(ix.puts) != 0 {
		t.Fatalf("settings put %v", ix.puts)
	}
	if n, _ := countAction(tapped, ActionTamper); n != 0 {
		t.Fatalf("audit.tamper for a full disk: %+v", tapped)
	}
	if n, ev := countAction(tapped, ActionRefused); n != 1 || ev.Fields["cause"] != "disk_full" {
		t.Fatalf("%d audit.refused records, last %+v", n, ev)
	}
}

// The audit.lost records the sink makes when its cap drops records are
// handed to the tap as they are made, as OpenSearch may refuse them too.
func TestLostRecordsAreTapped(t *testing.T) {
	s := newTestSink(t, SinkOptions{MaxBytes: 4000})
	s.segMax = 600
	var tapped []Event
	s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
	for i := 0; s.Stats().Lost == 0; i++ {
		s.Add(Event{Time: time.Now(), Action: "x.y", Message: fmt.Sprintf("%d %s", i, strings.Repeat("m", 100))})
		if i > 1000 {
			t.Fatal("the cap never dropped anything")
		}
	}
	n, ev := countAction(tapped, ActionLost)
	if n == 0 || ev.Fields[fieldLost] == "" || ev.Message != "audit records lost: the spool was full" {
		t.Fatalf("%d audit.lost records tapped, last %+v", n, ev)
	}
	spooledLost, _ := countAction(spooled(t, s.dir), ActionLost)
	if n != spooledLost {
		t.Errorf("%d audit.lost records tapped, %d spooled", n, spooledLost)
	}
}
