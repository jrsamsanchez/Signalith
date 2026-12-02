// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package okta

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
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

// Events OpenSearch refuses for now (a flood-stage block) are not stored:
// the cursor stays, the status says why, and the page is read again once
// OpenSearch takes writes, each event stored once (ING3-01).
func TestPollerKeepsCursorWhenEventsAreRefusedForNow(t *testing.T) {
	ek := newEC(t, elliptic.P256())
	f := newFakeOkta(t, &ek.PublicKey)
	now := time.Now().UTC().Truncate(time.Second)
	start := now
	f.pages = [][]map[string]any{
		{event("e1", now.Add(-3*time.Hour)), event("e2", now.Add(-2*time.Hour))},
		{event("e3", now.Add(-time.Minute))},
	}
	s := f.oauth(pemOf(t, "EC PRIVATE KEY", func() []byte { b, _ := x509.MarshalECPrivateKey(ek); return b }()))
	runs := detect.NewMemoryRunStore()
	db := &blockedBulk{}
	pipe := &ingest.Pipeline{Store: db, Prefix: "sig"}
	p := &Poller{Settings: func() Settings { return s }, Store: runs, Index: "rt", Ingest: pipe.Ingest, HTTP: f.srv.Client(),
		now: func() time.Time { return now }}

	// Every event refused.
	db.set(func(int) bool { return true })
	p.Round(context.Background())
	st := p.Status()
	if !strings.Contains(st.LastError, "refused events for now") || st.Records != 0 || !st.LastOK.IsZero() || db.count() != 0 {
		t.Fatalf("status %+v, %d stored", st, db.count())
	}
	cur, found, err := CursorOf(context.Background(), runs, "rt", f.domain())
	if err != nil || !found || cur.Next != "" || !cur.Until.IsZero() || !strings.Contains(cur.LastError, "flood-stage") {
		t.Fatalf("cursor %+v %v", cur, err)
	}

	// Only the second refused: the first is stored, the page read again.
	db.set(func(pos int) bool { return pos == 1 })
	now = now.Add(time.Minute)
	p.Round(context.Background())
	if st := p.Status(); st.LastError == "" || db.count() != 1 {
		t.Fatalf("status %+v, %d stored", st, db.count())
	}
	if cur, _, _ = CursorOf(context.Background(), runs, "rt", f.domain()); cur.Next != "" || !cur.Until.IsZero() {
		t.Fatalf("cursor moved %+v", cur)
	}

	// OpenSearch takes writes again: the page is read again, e1 is a
	// duplicate and e2 is stored, then the next page.
	db.set(nil)
	for range 2 {
		now = now.Add(time.Minute)
		p.Round(context.Background())
		if st := p.Status(); st.LastError != "" {
			t.Fatalf("status %+v", st)
		}
	}
	if db.count() != 3 || db.noID != 0 {
		t.Errorf("%d stored (%d without an ID), want e1, e2 and e3 once each", db.count(), db.noID)
	}
	for id, n := range db.stored {
		if n != 1 {
			t.Errorf("%s stored %d times", id, n)
		}
	}
	if cur, _, _ = CursorOf(context.Background(), runs, "rt", f.domain()); !cur.Until.Equal(start.Add(-time.Minute)) {
		t.Errorf("cursor %+v", cur)
	}
}
