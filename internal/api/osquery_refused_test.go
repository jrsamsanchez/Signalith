// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/endpoint"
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

// Results OpenSearch refuses for now (a flood-stage block) are answered
// 503, so osquery sends them again, and the resend stores each result
// once (ING3-01).
func TestOsqueryResultsRefusedForNowAre503(t *testing.T) {
	db := &blockedBulk{}
	ts, _ := newTestServerWith(t, func(s *Server) {
		s.Endpoints = endpoint.NewStore(endpoint.NewMemoryDocs(), "signalith")
		s.Pipeline.Store = db
	})
	call := func(body string) (int, map[string]any) { return do(t, ts, "POST", "/api/osquery/log", body, false) }
	code, body := do(t, ts, "POST", "/api/osquery/enroll", fmt.Sprintf(enrollBody, "tok-0123456789abcdef"), false)
	key, _ := body["node_key"].(string)
	if code != 200 || key == "" {
		t.Fatalf("enroll = %d %v", code, body)
	}
	at := fmt.Sprint(nowUnix())
	line := `{"name":"signalith_software","unixTime":` + at + `,"diffResults":{"added":[{"name":"openssl","version":"3.0.2"},{"name":"curl","version":"8.5.0"}],"removed":[]}}`
	// The same line twice in a batch is two events.
	logBody := `{"node_key":"` + key + `","log_type":"result","data":[` + line + `,` + line + `]}`

	db.set(func(int) bool { return true })
	if code, body := call(logBody); code != http.StatusServiceUnavailable || db.count() != 0 {
		t.Fatalf("all refused = %d %v, %d stored", code, body, db.count())
	}
	db.set(func(pos int) bool { return pos == 1 })
	if code, body := call(logBody); code != http.StatusServiceUnavailable || db.count() != 3 {
		t.Fatalf("one refused = %d %v, %d stored", code, body, db.count())
	}
	db.set(nil)
	if code, body := call(logBody); code != 200 {
		t.Fatalf("stored = %d %v", code, body)
	}
	if db.count() != 4 || db.noID != 0 {
		t.Errorf("%d stored (%d without an ID), want 4 once each", db.count(), db.noID)
	}
	for id, n := range db.stored {
		if n != 1 {
			t.Errorf("%s stored %d times", id, n)
		}
	}
}
