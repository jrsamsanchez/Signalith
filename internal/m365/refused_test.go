// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package m365

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// blockedBulk is OpenSearch under a flood-stage disk block: while
// refuse says so for a document's place in a request, the document is
// answered 429 cluster_block_exception, as OpenSearch does. Otherwise it is
// stored, and a document with an ID already stored is answered 409.
type blockedBulk struct {
	mu     sync.Mutex
	refuse func(pos int) bool
	stored map[string]int // by ID
	noID   int
}

func (b *blockedBulk) Bulk(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stored == nil {
		b.stored = map[string]int{}
	}
	var errs []store.BulkItemError
	for i, d := range docs {
		switch {
		case b.refuse != nil && b.refuse(i):
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusTooManyRequests, Type: "cluster_block_exception",
				Reason: "index [" + d.Index + "] blocked by: [TOO_MANY_REQUESTS/12/disk usage exceeded flood-stage watermark, index has read-only-allow-delete block];"})
		case d.ID == "":
			b.noID++
		case b.stored[d.ID] > 0:
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusConflict, Type: "version_conflict_engine_exception", Reason: "document already exists"})
		default:
			b.stored[d.ID]++
		}
	}
	return errs, nil
}

func (b *blockedBulk) set(refuse func(int) bool) {
	b.mu.Lock()
	b.refuse = refuse
	b.mu.Unlock()
}

func (b *blockedBulk) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.stored) + b.noID
}

// Records OpenSearch refuses for now (a flood-stage block) are not stored:
// the blob is not marked read, the cursor stays, the status says why, and
// the blob is read again once OpenSearch takes writes, each record stored
// once (ING3-01).
func TestPollerKeepsBlobWhenRecordsAreRefusedForNow(t *testing.T) {
	f := newFake(t)
	now := time.Now().UTC().Truncate(time.Second)
	start := now
	f.blobs["Audit.Exchange"] = []time.Time{now.Add(-3 * time.Hour)}
	runs := detect.NewMemoryRunStore()
	db := &blockedBulk{}
	pipe := &ingest.Pipeline{Store: db, Prefix: "sig"}
	p := &Poller{Settings: f.settings, Store: runs, Index: "rt", Ingest: pipe.Ingest, HTTP: f.srv.Client(), now: func() time.Time { return now }}
	cursor := func() Cursor {
		t.Helper()
		raw, _, found, err := runs.Get(context.Background(), "rt", cursorID("tenant-1", "Audit.Exchange"))
		var cur Cursor
		if err != nil || !found || json.Unmarshal(raw, &cur) != nil {
			t.Fatalf("cursor %s %v", raw, err)
		}
		return cur
	}

	// Every record refused.
	db.set(func(int) bool { return true })
	p.Round(context.Background())
	st := p.Status()
	if !strings.Contains(st.LastError, "refused events for now") || st.Records != 0 || !st.LastOK.IsZero() || db.count() != 0 {
		t.Fatalf("status %+v, %d stored", st, db.count())
	}
	if cur := cursor(); !cur.Until.Equal(start.Add(-firstLook)) || !strings.Contains(cur.LastError, "flood-stage") {
		t.Fatalf("cursor moved %+v", cur)
	}

	// Only the second refused: the first is stored, the blob read again.
	db.set(func(pos int) bool { return pos == 1 })
	now = now.Add(time.Minute)
	p.Round(context.Background())
	if st := p.Status(); st.LastError == "" || db.count() != 1 {
		t.Fatalf("status %+v, %d stored", st, db.count())
	}

	// OpenSearch takes writes again: the blob is read again, the first
	// record is a duplicate and the second is stored.
	db.set(nil)
	now = now.Add(time.Minute)
	p.Round(context.Background())
	if st := p.Status(); st.LastError != "" || st.Records != 2 {
		t.Fatalf("status %+v", st)
	}
	if db.count() != 2 || db.noID != 0 {
		t.Errorf("%d stored (%d without an ID), want both records once", db.count(), db.noID)
	}
	for id, n := range db.stored {
		if n != 1 {
			t.Errorf("%s stored %d times", id, n)
		}
	}
	if cur := cursor(); !cur.Until.Equal(now) || f.reads != 3 {
		t.Errorf("cursor %+v, %d reads", cur, f.reads)
	}
	// Read and stored: not read again.
	now = now.Add(time.Minute)
	p.Round(context.Background())
	if f.reads != 3 || db.count() != 2 {
		t.Errorf("%d reads, %d stored", f.reads, db.count())
	}
}
