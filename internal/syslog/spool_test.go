// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package syslog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// flaky is a Bulker standing for an OpenSearch that can be down (down),
// too busy for every document (busy), or up. It always refuses a
// document whose message has "unmappable" in it, as a mapping error,
// and refuses a document ID it already stored as a conflict.
type flaky struct {
	mu   sync.Mutex
	down error
	busy bool
	// storeThenFail stores the next writes this many times, then answers
	// with an error, as when a connection resets after OpenSearch took a
	// batch.
	storeThenFail int
	// stuck refuses, for now, every document whose message has it with
	// the shard limit for a new index, as OpenSearch might one event
	// among others it takes;
	// busyFor refuses them as too busy (429), a reason about OpenSearch's
	// load; blockIndex refuses every document for that index as one with
	// index.blocks.write set (what retention's compaction does).
	stuck, busyFor, blockIndex string
	busyRefusals               int
	docs                       []store.IndexedDoc
	ids                        map[string]bool
}

func (f *flaky) Bulk(ctx context.Context, docs []store.IndexedDoc) (errs []store.BulkItemError, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down != nil {
		return nil, f.down
	}
	if f.ids == nil {
		f.ids = map[string]bool{}
	}
	defer func() {
		if f.storeThenFail > 0 {
			f.storeThenFail--
			errs, err = nil, errors.New("read tcp 127.0.0.1:9200: connection reset by peer")
		}
	}()
	for i, d := range docs {
		switch {
		case strings.Contains(fmt.Sprint(d.Doc["message"]), "unmappable"):
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusBadRequest, Type: "mapper_parsing_exception", Reason: "mapper_parsing_exception: failed to parse"})
		case f.stuck != "" && strings.Contains(fmt.Sprint(d.Doc["message"]), f.stuck):
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusBadRequest, Type: "validation_exception",
				Reason: "Validation Failed: 1: this action would add [2] total shards, but this cluster currently has [1000]/[1000] maximum shards open;"})
		case f.busyFor != "" && strings.Contains(fmt.Sprint(d.Doc["message"]), f.busyFor):
			f.busyRefusals++
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusTooManyRequests, Type: "es_rejected_execution_exception", Reason: "es_rejected_execution_exception: queue full"})
		case d.Index == f.blockIndex:
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusForbidden, Type: "cluster_block_exception",
				Reason: "index [" + d.Index + "] blocked by: [FORBIDDEN/8/index write (api)];"})
		case f.busy:
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusTooManyRequests, Type: "es_rejected_execution_exception", Reason: "es_rejected_execution_exception: queue full"})
		case d.ID != "" && f.ids[d.ID]:
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusConflict, Type: "version_conflict_engine_exception"})
		default:
			if d.ID != "" {
				f.ids[d.ID] = true
			}
			f.docs = append(f.docs, d)
		}
	}
	return errs, nil
}

func (f *flaky) set(down error, busy bool) {
	f.mu.Lock()
	f.down, f.busy = down, busy
	f.mu.Unlock()
}

func (f *flaky) stored() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, d := range f.docs {
		out = append(out, fmt.Sprint(d.Doc["message"]))
	}
	return out
}

var errDown = errors.New("dial tcp 127.0.0.1:9200: connect: connection refused")

// startSpooled runs a receiver with a spool in dir, writing through a
// pipeline to os, and retrying the spool quickly.
func startSpooled(t *testing.T, dir string, os *flaky, cfg Config) (*Receiver, context.CancelFunc) {
	t.Helper()
	cfg.SpoolDir = dir
	if cfg.UDP == "" {
		cfg.UDP = "127.0.0.1:0"
	}
	return startWith(t, cfg, &ingest.Pipeline{Store: os, Prefix: "sig"}, func(r *Receiver) {
		r.replayMin, r.replayMax = 10*time.Millisecond, 50*time.Millisecond
	})
}

func messages(prefix string, n int) [][]byte {
	at := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	var out [][]byte
	for i := range n {
		out = append(out, fmt.Appendf(nil, "<13>1 %s h app - - - %s %d", at, prefix, i))
	}
	return out
}

func handleAll(r *Receiver, msgs [][]byte) {
	for _, m := range msgs {
		r.handle(context.Background(), m, sender, "udp", true)
	}
}

func spoolFiles(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// TestSpoolKeepsEventsWhileOpenSearchIsDown: batches OpenSearch cannot
// take go to the spool, and are written once it is back, none twice.
func TestSpoolKeepsEventsWhileOpenSearchIsDown(t *testing.T) {
	dir := t.TempDir()
	fo := &flaky{down: errDown}
	r, _ := startSpooled(t, dir, fo, Config{BatchSize: 10})
	handleAll(r, messages("down", 25))
	waitFor(t, "25 spooled", func() bool { return r.Stats().Spooled == 25 })
	s := r.Stats()
	if s.WriteFailed != 0 || s.SpoolEvents != 25 || s.SpoolBytes == 0 || s.SpoolMaxBytes != DefaultSpoolBytes {
		t.Errorf("while down: %+v", s)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("spool folder: %v %v", fi.Mode(), err)
		}
	}
	// Too busy for every document is the same.
	fo.set(nil, true)
	handleAll(r, messages("busy", 5))
	waitFor(t, "30 spooled", func() bool { return r.Stats().Spooled == 30 })

	fo.set(nil, false)
	waitFor(t, "all written", func() bool { return len(fo.stored()) == 30 })
	waitFor(t, "the spool empty", func() bool { s := r.Stats(); return s.SpoolEvents == 0 && s.Replayed == 30 })
	if s := r.Stats(); s.WriteFailed != 0 || s.Dropped != 0 || s.SpoolBytes != 0 {
		t.Errorf("after: %+v", s)
	}
	if n := spoolFiles(t, dir); n != 0 {
		t.Errorf("%d files left in the spool", n)
	}
	// Oldest first.
	if got := fo.stored(); !strings.Contains(got[0], "down 0") || !strings.Contains(got[29], "busy 4") {
		t.Errorf("order: %q ... %q", got[0], got[29])
	}
	// Once it is back, new batches go straight to OpenSearch.
	handleAll(r, messages("up", 3))
	waitFor(t, "33 written", func() bool { return len(fo.stored()) == 33 })
	if s := r.Stats(); s.Spooled != 30 {
		t.Errorf("spooled %d", s.Spooled)
	}
}

// TestSpoolReplaysAfterRestart: what was spooled, also while stopping
// with OpenSearch hanging, is written by the next start.
func TestSpoolReplaysAfterRestart(t *testing.T) {
	dir := t.TempDir()
	sk := &sink{hang: true}
	r, cancel := startWith(t, Config{UDP: "127.0.0.1:0", BatchSize: 100, SpoolDir: dir}, sk, func(r *Receiver) { r.finalFlush = 300 * time.Millisecond })
	handleAll(r, messages("before", 1200))
	time.Sleep(50 * time.Millisecond) // the first write is in progress
	cancel()
	r.Wait()
	if s := r.Stats(); s.Spooled != 1200 || s.Dropped != 0 || s.WriteFailed != 0 {
		t.Fatalf("after stop: %+v", s)
	}

	// The replay starts as soon as OpenSearch is ready: hold it until the
	// count is read, or a fast first batch makes it 1100.
	fo := &flaky{}
	ready := make(chan struct{})
	r2, _ := startSpooled(t, dir, fo, Config{Ready: ready})
	if s := r2.Stats(); s.SpoolEvents != 1200 {
		t.Errorf("found %d events in the spool", s.SpoolEvents)
	}
	close(ready)
	waitFor(t, "all written", func() bool { return len(fo.stored()) == 1200 })
	waitFor(t, "the spool empty", func() bool { return r2.Stats().SpoolEvents == 0 })
	if s := r2.Stats(); s.Replayed != 1200 || s.WriteFailed != 0 {
		t.Errorf("after replay: %+v", s)
	}
	seen := map[string]bool{}
	for _, m := range fo.stored() {
		if seen[m] {
			t.Fatalf("written twice: %s", m)
		}
		seen[m] = true
	}
}

// TestPermanentRejectionsAreNotSpooled: an event OpenSearch refuses for
// good is counted, not spooled; one refused for now in the same batch is.
func TestPermanentRejectionsAreNotSpooled(t *testing.T) {
	dir := t.TempDir()
	fo := &flaky{}
	r, _ := startSpooled(t, dir, fo, Config{BatchSize: 10})
	handleAll(r, messages("unmappable", 2))
	waitFor(t, "the rejections", func() bool { return r.Stats().WriteFailed == 2 })
	if s := r.Stats(); s.Spooled != 0 || spoolFiles(t, dir) != 0 {
		t.Errorf("spooled a permanent rejection: %+v", s)
	}

	fo.set(nil, true)
	handleAll(r, [][]byte{messages("unmappable", 1)[0], messages("fine", 1)[0]})
	waitFor(t, "the batch", func() bool { s := r.Stats(); return s.WriteFailed == 3 && s.Spooled == 1 })
	fo.set(nil, false)
	waitFor(t, "the spooled one written", func() bool { return len(fo.stored()) == 1 && r.Stats().SpoolEvents == 0 })
	if s := r.Stats(); s.WriteFailed != 3 || s.Replayed != 1 {
		t.Errorf("after: %+v", s)
	}
}

// TestTooLargeIsSpooled: a batch OpenSearch answers 413 (larger than its
// http.max_content_length) is kept in the spool and written later, not
// dropped.
func TestTooLargeIsSpooled(t *testing.T) {
	dir := t.TempDir()
	fo := &flaky{down: &store.Error{Status: http.StatusRequestEntityTooLarge}}
	r, _ := startSpooled(t, dir, fo, Config{BatchSize: 10})
	handleAll(r, messages("big", 10))
	waitFor(t, "10 spooled", func() bool { return r.Stats().Spooled == 10 })
	fo.set(nil, false)
	waitFor(t, "all written", func() bool { return len(fo.stored()) == 10 })
	if s := r.Stats(); s.WriteFailed != 0 || s.Dropped != 0 {
		t.Errorf("after: %+v", s)
	}
}

// TestSpoolCap: a full spool drops its oldest batches, counts them, and
// never holds more than its cap.
func TestSpoolCap(t *testing.T) {
	batch := func(tag string, n int) []ingest.Event {
		var evs []ingest.Event
		for i := range n {
			evs = append(evs, ingest.Event{Time: time.Now().Add(-time.Hour), Model: "Other",
				Fields: map[string]any{"message": fmt.Sprintf("%s %d %s", tag, i, strings.Repeat("x", 200))}})
		}
		return evs
	}
	one, _ := encode(batch("a", 10))
	dir := t.TempDir()
	sp, err := openSpool(dir, int64(len(one))*3+100)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		dropped, err := sp.add(batch(fmt.Sprint("b", i), 10))
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 10, false: 0}[i >= 3]; dropped != want {
			t.Errorf("batch %d dropped %d", i, dropped)
		}
	}
	st := sp.stats()
	if st.spooled != 50 || st.dropped != 20 || st.events != 30 || st.bytes > st.max {
		t.Errorf("stats %+v", st)
	}
	// The oldest left is the third batch.
	f, _ := sp.next()
	evs, bad, err := sp.read(f)
	if err != nil || bad != 0 || len(evs) != 10 || !strings.HasPrefix(evs[0].Fields["message"].(string), "b2 0") {
		t.Fatalf("oldest: %v %d %v", err, bad, evs)
	}
	sp.release()
	// A batch larger than the whole spool is dropped itself.
	if dropped, _ := sp.add(batch("huge", 50)); dropped != 50 || sp.stats().events != 30 {
		t.Errorf("a batch over the cap: dropped %d, %+v", dropped, sp.stats())
	}

	// Through the receiver: the drops are in the stats.
	fo := &flaky{down: errDown}
	r, _ := startSpooled(t, t.TempDir(), fo, Config{BatchSize: 10, SpoolMaxBytes: int64(len(one)) * 2})
	handleAll(r, messages("full", 60))
	// Each batch is kept, or dropped when even the oldest batches cannot
	// make room (the one being retried stays).
	waitFor(t, "drops", func() bool { s := r.Stats(); return s.SpoolEvents+s.SpoolDropped == 60 && s.SpoolDropped > 0 })
	if s := r.Stats(); s.SpoolBytes > s.SpoolMaxBytes || s.WriteFailed != 0 || s.Dropped != 0 {
		t.Errorf("stats %+v", s)
	}
}

// TestSpoolRecords: the fields only Signalith sets are left out, each
// event gets an ID it keeps, and numbers come back as numbers.
func TestSpoolRecords(t *testing.T) {
	at := time.Now().Add(-time.Hour).UTC()
	evs := []ingest.Event{
		{Time: at, Model: "Network_Traffic", Origin: ingest.Origin{Intake: ingest.IntakeSyslog, Sender: "192.0.2.1"},
			Fields: map[string]any{"message": "m", "bytes": int64(42), "ratio": 0.5, "dropped_fields": int64(1), ingest.IntakeField: "syslog", "nested": map[string]any{"n": 7}}},
		{Time: at, Model: "Other", ID: "fixed", Fields: map[string]any{"message": "n"}},
	}
	data, n := encode(evs)
	if n != 2 {
		t.Fatalf("encoded %d", n)
	}
	back, bad := decode(data)
	if bad != 0 || len(back) != 2 {
		t.Fatalf("decoded %d, %d bad", len(back), bad)
	}
	a := back[0]
	if !a.Time.Equal(at) || a.Model != "Network_Traffic" || a.Origin != evs[0].Origin || a.ID == "" {
		t.Errorf("event: %+v", a)
	}
	if a.Fields["bytes"] != int64(42) || a.Fields["ratio"] != 0.5 || a.Fields["message"] != "m" || a.Fields["nested"] == nil {
		t.Errorf("fields: %#v", a.Fields)
	}
	if _, ok := a.Fields["dropped_fields"]; ok {
		t.Error("dropped_fields kept")
	}
	if _, ok := a.Fields[ingest.IntakeField]; ok {
		t.Error("the origin field kept")
	}
	if back[1].ID != "fixed" {
		t.Errorf("id %q", back[1].ID)
	}
	again, _ := encode(back)
	if back2, _ := decode(again); back2[0].ID != a.ID {
		t.Error("the ID changed when spooled again")
	}
	if a.DroppedFields != 1 || a.Arrived.IsZero() {
		t.Errorf("dropped fields %d, arrived %v", a.DroppedFields, a.Arrived)
	}
	if _, bad := decode([]byte("not json\n{}\n")); bad != 2 {
		t.Errorf("bad lines: %d", bad)
	}
}

// TestNoDuplicatesAfterAnAmbiguousFailure: OpenSearch stores a batch but
// answers with an error; the batch is spooled and written again, and
// each event is stored once, the second write counting as duplicates.
func TestNoDuplicatesAfterAnAmbiguousFailure(t *testing.T) {
	fo := &flaky{storeThenFail: 1}
	r, _ := startSpooled(t, t.TempDir(), fo, Config{BatchSize: 10})
	handleAll(r, messages("once", 10))
	waitFor(t, "the batch spooled", func() bool { return r.Stats().Spooled == 10 })
	waitFor(t, "the spool empty", func() bool { s := r.Stats(); return s.SpoolEvents == 0 && s.Replayed == 10 })
	if got := fo.stored(); len(got) != 10 {
		t.Errorf("%d stored, want 10", len(got))
	}
	fo.mu.Lock()
	for _, d := range fo.docs {
		if d.ID == "" {
			t.Errorf("written without an ID: %v", d.Doc)
		}
	}
	fo.mu.Unlock()
	if s := r.Stats(); s.WriteFailed != 0 {
		t.Errorf("stats %+v", s)
	}
}

// TestSpoolStartTrustsNoFile: on start, only regular files with a batch
// name are taken, counted from their lines, and no larger than a batch
// may be; others are left alone and counted.
func TestSpoolStartTrustsNoFile(t *testing.T) {
	dir := t.TempDir()
	good, _ := encode([]ingest.Event{{Time: time.Now().Add(-time.Hour), Model: "Other", Fields: map[string]any{"message": "a"}},
		{Time: time.Now().Add(-time.Hour), Model: "Other", Fields: map[string]any{"message": "b"}}})
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(spoolName(1), good)
	// The count an older name carried, an overflowing number, one past
	// the bound, and a name that is not a batch's are not read.
	write("batch-00000000000000000002-999999999999.ndjson", good)
	write("batch-99999999999999999999999.ndjson", good)
	write(fmt.Sprintf("batch-%020d.ndjson", uint64(1)<<63), good)
	write("notes.txt", good)
	// Too large for the spool.
	write(spoolName(3), bytes.Repeat([]byte("x"), 5000))
	if err := os.Mkdir(filepath.Join(dir, spoolName(4)), 0o700); err != nil {
		t.Fatal(err)
	}
	skipped := 6
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, spoolName(5))); err == nil {
		skipped++
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	skipped += makeFIFO(t, filepath.Join(dir, spoolName(6)))

	sp, err := openSpool(dir, 4000)
	if err != nil {
		t.Fatal(err)
	}
	st := sp.stats()
	if st.events != 2 || st.skipped != int64(skipped) || len(sp.files) != 1 || sp.files[0].name != spoolName(1) {
		t.Fatalf("stats %+v, files %+v, want %d skipped", st, sp.files, skipped)
	}
	// New batches are numbered after the one taken.
	if _, err := sp.add([]ingest.Event{{Time: time.Now(), Model: "Other", Fields: map[string]any{"message": "c"}}}); err != nil {
		t.Fatal(err)
	}
	if sp.files[1].seq != 2 {
		t.Errorf("next number %d", sp.files[1].seq)
	}
	// A file swapped for a link after start is not followed.
	if runtime.GOOS != "windows" {
		os.Remove(filepath.Join(dir, spoolName(1)))
		if err := os.Symlink(outside, filepath.Join(dir, spoolName(1))); err != nil {
			t.Fatal(err)
		}
		if _, _, err := sp.read(sp.files[0]); err == nil {
			t.Error("read through a link")
		}
	}
}

// TestSpoolKeepsArrivalAndDroppedFields: a spooled event keeps when it
// arrived and how many of its fields were left out, through the spool
// and a second spooling, and a line from an older version without them
// still reads (ING3-07).
func TestSpoolKeepsArrivalAndDroppedFields(t *testing.T) {
	arrived := time.Now().Add(-3 * time.Hour).UTC()
	evs := []ingest.Event{
		{Time: arrived.Add(-time.Hour), Arrived: arrived, Model: "Other", Fields: map[string]any{"message": "a", "dropped_fields": int64(4)}},
		// Spooled straight after a write, which set Received.
		{Time: arrived.Add(-time.Hour), Received: arrived, Model: "Other", Fields: map[string]any{"message": "b"}},
	}
	data, _ := encodeTries(evs, []replayTry{{n: 2}}, time.Now())
	back, tries, bad := decodeTries(data)
	if bad != 0 || len(back) != 2 {
		t.Fatalf("decoded %d, %d bad", len(back), bad)
	}
	for i, ev := range back {
		if !ev.Arrived.Equal(arrived) {
			t.Errorf("%d: arrived %v, want %v", i, ev.Arrived, arrived)
		}
	}
	if back[0].DroppedFields != 4 || back[1].DroppedFields != 0 || tries[0].n != 2 || tries[1].n != 0 {
		t.Errorf("dropped fields %d %d, tries %v", back[0].DroppedFields, back[1].DroppedFields, tries)
	}
	again, _ := encode(back)
	if back2, _ := decode(again); !back2[0].Arrived.Equal(arrived) || back2[0].DroppedFields != 4 {
		t.Errorf("spooled again: %+v", back2[0])
	}

	old := fmt.Sprintf(`{"time":%q,"model":"Other","fields":{"message":"x"},"id":"x1"}`, arrived.Format(time.RFC3339Nano))
	back, tries, bad = decodeTries([]byte(old + "\n"))
	if bad != 0 || len(back) != 1 || !back[0].Arrived.IsZero() || back[0].DroppedFields != 0 || tries[0].n != 0 || back[0].ID != "x1" {
		t.Errorf("an older line: %+v %v %d", back, tries, bad)
	}

	// Through the receiver and the pipeline: the stored event says when
	// it arrived, not when the spool wrote it.
	dir := t.TempDir()
	sp, err := openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.add(evs[:1]); err != nil {
		t.Fatal(err)
	}
	fo := &flaky{}
	startSpooled(t, dir, fo, Config{})
	waitFor(t, "the spooled event", func() bool { return len(fo.stored()) == 1 })
	fo.mu.Lock()
	doc := fo.docs[0].Doc
	fo.mu.Unlock()
	if doc[ingest.ReceivedField] != arrived.Format(time.RFC3339Nano) || doc["dropped_fields"] != int64(4) {
		t.Errorf("stored %v, dropped_fields %v", doc[ingest.ReceivedField], doc["dropped_fields"])
	}
}

// TestSpooledEventSaysWhenItWasStored: an event that came in on time and
// was kept in the spool while OpenSearch refused writes keeps its arrival
// as its time, and says when it was written, which the detections look
// for events that came late by (signalith_stored), so the runs after the
// spool's replay look at it.
func TestSpooledEventSaysWhenItWasStored(t *testing.T) {
	arrived := time.Now().Add(-20 * time.Minute).UTC()
	ev := ingest.Event{Time: arrived, Arrived: arrived, Model: "Other", Fields: map[string]any{"message": "held"}}
	dir := t.TempDir()
	sp, err := openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.add([]ingest.Event{ev}); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	fo := &flaky{}
	startSpooled(t, dir, fo, Config{})
	waitFor(t, "the spooled event", func() bool { return len(fo.stored()) == 1 })
	fo.mu.Lock()
	doc := fo.docs[0].Doc
	fo.mu.Unlock()
	if doc["@timestamp"] != arrived.Format(time.RFC3339Nano) || doc[ingest.ReceivedField] != nil {
		t.Errorf("time %v, received %v: want the arrival and no received mark", doc["@timestamp"], doc[ingest.ReceivedField])
	}
	s, _ := doc[ingest.StoredField].(string)
	stored, err := time.Parse(ingest.StoredFormat, s)
	if err != nil || stored.Before(before.Truncate(time.Millisecond)) || stored.After(time.Now()) {
		t.Errorf("stored %q (%v), want the replay's time", s, err)
	}
}

// TestWriteBlockedDayDoesNotStopSyslog: a late event for a day whose index
// takes no more writes is stored under its arrival, and syslog goes on;
// nothing goes to the spool (ING3-02).
func TestWriteBlockedDayDoesNotStopSyslog(t *testing.T) {
	old := time.Now().Add(-3 * 24 * time.Hour).UTC()
	fo := &flaky{blockIndex: "sig-other-" + old.Format("2006.01.02")}
	r, _ := startSpooled(t, t.TempDir(), fo, Config{BatchSize: 10})
	late := fmt.Appendf(nil, "<13>1 %s h app - - - late", old.Format(time.RFC3339))
	handleAll(r, append([][]byte{late}, messages("current", 20)...))
	waitFor(t, "all stored", func() bool { return len(fo.stored()) == 21 })
	if s := r.Stats(); s.Spooled != 0 || s.WriteFailed != 0 || r.blocked.Load() {
		t.Errorf("stats %+v", s)
	}
	fo.mu.Lock()
	defer fo.mu.Unlock()
	for _, d := range fo.docs {
		if d.Doc["message"] == "late" && (d.Index == fo.blockIndex || d.Doc["device_time"] == nil) {
			t.Errorf("the late event: %s %v", d.Index, d.Doc)
		}
	}
}

// startFastClock runs a receiver as startSpooled does, with a clock that
// moves an hour each time it is read, so a day of replays passes at once.
func startFastClock(t *testing.T, dir string, fo *flaky, cfg Config) *Receiver {
	t.Helper()
	cfg.SpoolDir = dir
	cfg.UDP = "127.0.0.1:0"
	var hours atomic.Int64
	r, _ := startWith(t, cfg, &ingest.Pipeline{Store: fo, Prefix: "sig"}, func(r *Receiver) {
		r.replayMin, r.replayMax = 10*time.Millisecond, 50*time.Millisecond
		r.now = func() time.Time { return time.Now().Add(time.Duration(hours.Add(1)) * time.Hour) }
	})
	return r
}

// TestSpoolDoesNotStallBehindOneEvent: an event OpenSearch refuses for
// now while it takes the others (here the shard limit for its index)
// neither holds back the newer batches nor sends new ones to the spool.
// The shard limit is room the cluster lacks, so however many replays
// it is refused in, the spool keeps the event until room is made and
// stores it then (ING3-02).
func TestSpoolDoesNotStallBehindOneEvent(t *testing.T) {
	dir := t.TempDir()
	fo := &flaky{down: errDown, stuck: "stuck"}
	r := startFastClock(t, dir, fo, Config{BatchSize: 5, FlushInterval: 10 * time.Millisecond})
	handleAll(r, messages("stuck", 1))
	handleAll(r, messages("waiting", 24))
	waitFor(t, "25 spooled", func() bool { return r.Stats().Spooled == 25 })

	// Too busy for everything: many replays, none of which count. Then
	// down again, so no replay rewrites a batch while it is read here.
	fo.set(nil, true)
	time.Sleep(300 * time.Millisecond)
	fo.set(errDown, false)
	time.Sleep(150 * time.Millisecond)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("spool: %v %v", entries, err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		_, tries, _ := decodeTries(data)
		for _, n := range tries {
			if n.n != 0 {
				t.Fatalf("a try counted while OpenSearch took nothing: %v", tries)
			}
		}
	}

	fo.set(nil, false)
	waitFor(t, "the others written", func() bool { return len(fo.stored()) == 24 })
	// New batches go to OpenSearch, not to the spool behind the stuck one.
	handleAll(r, messages("live", 5))
	waitFor(t, "the live batch", func() bool { return len(fo.stored()) == 29 })
	if s := r.Stats(); s.Spooled != 25 {
		t.Errorf("spooled %d", s.Spooled)
	}
	// Many replays in which OpenSearch took others: still kept.
	for i := range 40 {
		handleAll(r, [][]byte{fmt.Appendf(nil, "<13>1 %s h app - - - more %d", time.Now().UTC().Format(time.RFC3339), i)})
		time.Sleep(5 * time.Millisecond)
	}
	waitFor(t, "the others after it written", func() bool { return len(fo.stored()) == 69 })
	if s := r.Stats(); s.SpoolGaveUp != 0 || s.SpoolEvents != 1 || s.WriteFailed != 0 {
		t.Fatalf("with the shard limit: %+v", s)
	}
	// Room made: it is stored.
	fo.mu.Lock()
	fo.stuck = ""
	fo.mu.Unlock()
	waitFor(t, "the spool empty", func() bool { return r.Stats().SpoolEvents == 0 })
	if s := r.Stats(); s.SpoolGaveUp != 0 || s.WriteFailed != 0 || s.Replayed != 25 {
		t.Errorf("after: %+v", s)
	}
	n := 0
	for _, m := range fo.stored() {
		if strings.Contains(m, "stuck") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("stuck stored %d times", n)
	}
}

// TestBusyRefusalsNeverCountATry: an event OpenSearch refuses as too busy
// (es_rejected_execution_exception) while it stores the others, as when
// another sender floods it, stays in the spool however many replays and
// however long, so no sender can make the spool give up on another's
// events.
func TestBusyRefusalsNeverCountATry(t *testing.T) {
	dir := t.TempDir()
	fo := &flaky{down: errDown, busyFor: "victim"}
	r := startFastClock(t, dir, fo, Config{BatchSize: 5, FlushInterval: 10 * time.Millisecond})
	handleAll(r, messages("victim", 1))
	handleAll(r, messages("other", 4))
	waitFor(t, "5 spooled", func() bool { return r.Stats().Spooled == 5 })
	fo.set(nil, false)
	i := 0
	waitFor(t, "30 replays refused as busy", func() bool {
		i++
		handleAll(r, [][]byte{fmt.Appendf(nil, "<13>1 %s h app - - - flood %d", time.Now().UTC().Format(time.RFC3339), i)})
		fo.mu.Lock()
		defer fo.mu.Unlock()
		return fo.busyRefusals >= 30
	})
	if s := r.Stats(); s.SpoolGaveUp != 0 || s.SpoolEvents != 1 || s.WriteFailed != 0 {
		t.Errorf("after: %+v", s)
	}
}

// TestGiveUpWaitsADay: maxReplayTries counted tries are not enough for
// the spool to give up on an event; the first must be minGiveUpAge old.
// Tries from a record are clamped: never a first try in the future.
func TestGiveUpWaitsADay(t *testing.T) {
	now := time.Now()
	r := New(Config{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.now = func() time.Time { return now }
	evs := []ingest.Event{{Time: now, Model: "Other"}, {Time: now, Model: "Other"}, {Time: now, Model: "Other"}}
	tries := []replayTry{
		{n: maxReplayTries - 1, first: now.Add(-time.Hour)},
		{n: maxReplayTries - 1, first: now.Add(-minGiveUpAge - time.Minute)},
		{n: maxReplayTries + 5, first: now.Add(48 * time.Hour)}, // a clock that ran ahead
	}
	keep, kept, gaveUp := r.tryOnce(evs, tries, []bool{true, true, true}, "")
	if gaveUp != 1 || len(keep) != 2 || kept[0].n != maxReplayTries || !kept[1].first.Equal(now) {
		t.Errorf("gave up %d, kept %+v", gaveUp, kept)
	}
	// Not counted: unchanged.
	if _, kept, gaveUp := r.tryOnce(evs[:1], tries[1:2], []bool{false}, ""); gaveUp != 0 || kept[0].n != maxReplayTries-1 {
		t.Errorf("uncounted: %d %+v", gaveUp, kept)
	}
	// Through a record: the first try is kept, and one from an older
	// version without it reads as now.
	data, _ := encodeTries(evs[:1], tries[1:2], now)
	if _, back, _ := decodeTries(data); back[0].n != maxReplayTries-1 || !back[0].first.Equal(tries[1].first) {
		t.Errorf("round trip %+v", back)
	}
	old := fmt.Sprintf(`{"time":%q,"model":"Other","fields":{},"id":"x","tries":3}`, now.Format(time.RFC3339Nano))
	if _, back, _ := decodeTries([]byte(old)); len(back) != 1 || back[0].n != 3 || back[0].first.IsZero() || time.Since(back[0].first) > time.Minute {
		t.Errorf("older record %+v", back)
	}
}
