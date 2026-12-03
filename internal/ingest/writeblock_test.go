// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// blockingBulk refuses documents for the indices in blocked with the
// error given there, as OpenSearch does for an index with a block on it,
// and stores the others.
type blockingBulk struct {
	mu      sync.Mutex
	blocked map[string]store.BulkItemError
	docs    []store.IndexedDoc
}

func (b *blockingBulk) Bulk(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs []store.BulkItemError
	for i, d := range docs {
		if e, ok := b.blocked[d.Index]; ok {
			e.Index, e.Pos = d.Index, i
			errs = append(errs, e)
			continue
		}
		b.docs = append(b.docs, d)
	}
	return errs, nil
}

var (
	indexWriteBlock = store.BulkItemError{Status: http.StatusForbidden, Type: "cluster_block_exception",
		Reason: "index [x] blocked by: [FORBIDDEN/8/index write (api)];"}
	floodStage = store.BulkItemError{Status: http.StatusTooManyRequests, Type: "cluster_block_exception",
		Reason: "index [x] blocked by: [TOO_MANY_REQUESTS/12/disk usage exceeded flood-stage watermark, index has read-only-allow-delete block];"}
)

func TestWriteBlocked(t *testing.T) {
	for _, c := range []struct {
		e                  store.BulkItemError
		blocked, temporary bool
	}{
		{indexWriteBlock, true, false},
		{store.BulkItemError{Status: 403, Type: "cluster_block_exception", Reason: "index [x] blocked by: [FORBIDDEN/5/index read-only (api)];"}, true, false},
		{store.BulkItemError{Status: 403, Type: "cluster_block_exception", Reason: "index [x] blocked by: [FORBIDDEN/13/remote index is read-only];"}, true, false},
		// The flood stage, old and new, passes once the disk has room.
		{floodStage, false, true},
		{store.BulkItemError{Status: 403, Type: "cluster_block_exception", Reason: "index [x] blocked by: [FORBIDDEN/12/index read-only / allow delete (api)];"}, false, true},
		// So does a block on the whole cluster, once someone lifts it.
		{store.BulkItemError{Status: 403, Type: "cluster_block_exception", Reason: "blocked by: [FORBIDDEN/6/cluster read-only (api)];"}, false, true},
		{store.BulkItemError{Status: 400, Type: "mapper_parsing_exception", Reason: "index write (api)"}, false, false},
	} {
		if got := WriteBlocked(c.e); got != c.blocked {
			t.Errorf("WriteBlocked(%s) = %v", c.e.Reason, got)
		}
		if got := Temporary(c.e); got != c.temporary {
			t.Errorf("Temporary(%s) = %v", c.e.Reason, got)
		}
	}
}

// TestBusy: refusals because of OpenSearch's load are told apart from
// temporary refusals about the event, such as the shard limit.
func TestBusy(t *testing.T) {
	for _, c := range []struct {
		e    store.BulkItemError
		busy bool
	}{
		{store.BulkItemError{Status: 429, Type: "es_rejected_execution_exception"}, true},
		{store.BulkItemError{Status: 429, Type: "circuit_breaking_exception"}, true},
		{store.BulkItemError{Status: 503, Type: "unavailable_shards_exception"}, true},
		{store.BulkItemError{Status: 504, Type: "timeout_exception"}, true},
		{store.BulkItemError{Status: 500, Type: "some_exception"}, true},
		{floodStage, true},
		{store.BulkItemError{Status: 403, Type: "cluster_block_exception", Reason: "index [x] blocked by: [FORBIDDEN/12/index read-only / allow delete (api)];"}, true},
		{indexWriteBlock, false},
		{store.BulkItemError{Status: 400, Type: "validation_exception", Reason: "this action would add [2] total shards, but this cluster currently has [1000]/[1000] maximum shards open;"}, false},
	} {
		if got := Busy(c.e); got != c.busy {
			t.Errorf("Busy(%s %s) = %v", c.e.Type, c.e.Reason, got)
		}
	}
}

// TestWriteBlockedDayIsRefiled: an event for a day whose index takes no
// more writes (compacted, or in cold storage) is stored under the time it
// arrived, with its own time in device_time, not refused for now forever
// (ING3-02). The flood stage stays a refusal for now, and an event whose
// arrival day is blocked too is refused for good.
func TestWriteBlockedDayIsRefiled(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-3 * 24 * time.Hour)
	oldIndex := "sig-other-" + old.Format("2006.01.02")
	today := "sig-other-" + now.Format("2006.01.02")
	b := &blockingBulk{blocked: map[string]store.BulkItemError{oldIndex: indexWriteBlock}}
	p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now }}
	// "current" is at now: a minute earlier is yesterday just after midnight.
	events := []Event{
		{Time: old, Model: "Other", ID: "late", Fields: map[string]any{"message": "late"}},
		{Time: now, Model: "Other", Fields: map[string]any{"message": "current"}},
	}
	res, err := p.IngestEvents(context.Background(), events)
	if err != nil {
		t.Fatal(err)
	}
	if res.Indexed != 2 || res.Rejected != 0 || res.Temporary != 0 || len(res.TemporaryAt) != 0 || res.Retimed != 1 {
		t.Fatalf("result %+v", res)
	}
	var late *store.IndexedDoc
	for i := range b.docs {
		if b.docs[i].ID == "late" {
			late = &b.docs[i]
		}
	}
	if late == nil || late.Index != today {
		t.Fatalf("the late event: %+v", late)
	}
	if late.Doc["device_time"] != old.Format(time.RFC3339Nano) || late.Doc["@timestamp"] != now.Format(time.RFC3339Nano) {
		t.Errorf("times: %v %v", late.Doc["device_time"], late.Doc["@timestamp"])
	}
	if p.Stats().Retimed != 1 {
		t.Errorf("stats %+v", p.Stats())
	}

	// The flood stage: refused for now, sent again later.
	b = &blockingBulk{blocked: map[string]store.BulkItemError{oldIndex: floodStage, today: floodStage}}
	p.Store = b
	res, err = p.IngestEvents(context.Background(), []Event{{Time: old, Model: "Other", Fields: map[string]any{"message": "late"}}})
	if err != nil || res.Temporary != 1 || len(b.docs) != 0 {
		t.Fatalf("flood stage: %+v %v", res, err)
	}

	// The arrival day's index blocked as well (retention blocks this
	// month's index for a moment before a last check): refused for now,
	// as for OpenSearch's load, not for good, both for a refiled event
	// and for one filed under its arrival from the start.
	b = &blockingBulk{blocked: map[string]store.BulkItemError{oldIndex: indexWriteBlock, today: indexWriteBlock}}
	p.Store = b
	res, err = p.IngestEvents(context.Background(), []Event{
		{Time: old, Model: "Other", Fields: map[string]any{"message": "late"}},
		{Time: now, Model: "Other", Fields: map[string]any{"message": "current"}},
	})
	if err != nil || res.Rejected != 2 || res.Temporary != 2 || len(res.TemporaryAt) != 2 || len(res.BusyAt) != 2 || len(b.docs) != 0 {
		t.Fatalf("both blocked: %+v %v", res, err)
	}
	// Once the block is lifted, both are stored.
	delete(b.blocked, today)
	res, err = p.IngestEvents(context.Background(), []Event{{Time: old, Model: "Other", Fields: map[string]any{"message": "late"}}})
	if err != nil || res.Indexed != 1 || len(b.docs) != 1 || b.docs[0].Index != today {
		t.Fatalf("after the block: %+v %v %+v", res, err, b.docs)
	}
}

// TestArrivedAndDroppedFieldsAreKept: an event that waited in a spool
// stores its arrival, not the time it was written, in signalith_received,
// and the fields left out before it was spooled in dropped_fields
// (ING3-07).
func TestArrivedAndDroppedFieldsAreKept(t *testing.T) {
	now := time.Now().UTC()
	arrived := now.Add(-2 * time.Hour)
	b := &blockingBulk{}
	p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now }}
	res, err := p.IngestEvents(context.Background(), []Event{
		{Time: arrived.Add(-time.Hour), Arrived: arrived, DroppedFields: 3, Model: "Other", ID: "a", Fields: map[string]any{"message": "a"}},
		{Arrived: arrived, Model: "Other", ID: "b", Fields: map[string]any{"message": "b"}},
		{Time: arrived, Arrived: arrived, Model: "Other", ID: "c", Fields: map[string]any{"message": "c", "dropped_fields": int64(9)}},
	})
	if err != nil || res.Indexed != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	docs := map[string]map[string]any{}
	for _, d := range b.docs {
		docs[d.ID] = d.Doc
	}
	if docs["a"][ReceivedField] != arrived.Format(time.RFC3339Nano) || docs["a"]["dropped_fields"] != int64(3) {
		t.Errorf("a: received %v, dropped_fields %v", docs["a"][ReceivedField], docs["a"]["dropped_fields"])
	}
	// No time of its own: filed under its arrival.
	if docs["b"]["@timestamp"] != arrived.Format(time.RFC3339Nano) || docs["b"][ReceivedField] != nil {
		t.Errorf("b: %v %v", docs["b"]["@timestamp"], docs["b"][ReceivedField])
	}
	// Its time is its arrival; a sender's dropped_fields is not taken.
	if docs["c"][ReceivedField] != nil || docs["c"]["dropped_fields"] != int64(1) {
		t.Errorf("c: %v %v", docs["c"][ReceivedField], docs["c"]["dropped_fields"])
	}
	// The earlier fields left out were counted when they were.
	if res.FieldsDropped != 1 {
		t.Errorf("fields dropped %d", res.FieldsDropped)
	}
}
