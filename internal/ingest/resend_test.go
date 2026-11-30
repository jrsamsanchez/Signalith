// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// idStore stores documents by index and ID, refusing an ID already in
// its index as OpenSearch's create does, and reads them back by ID.
type idStore struct {
	mu      sync.Mutex
	docs    map[store.Ref]map[string]any
	reads   int
	readErr error
}

func (s *idStore) Bulk(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.docs == nil {
		s.docs = map[store.Ref]map[string]any{}
	}
	var errs []store.BulkItemError
	for i, d := range docs {
		r := store.Ref{Index: d.Index, ID: d.ID}
		if _, ok := s.docs[r]; ok && d.ID != "" {
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: http.StatusConflict, Type: "version_conflict_engine_exception"})
			continue
		}
		s.docs[r] = d.Doc
	}
	return errs, nil
}

func (s *idStore) MGetVersions(_ context.Context, refs []store.Ref) (map[store.Ref]store.Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.readErr != nil {
		return nil, s.readErr
	}
	out := map[store.Ref]store.Version{}
	for _, r := range refs {
		if _, ok := s.docs[r]; ok {
			out[r] = store.Version{Version: 1}
		}
	}
	return out, nil
}

// A request with undated events sent just before UTC midnight and sent
// again just after is not stored twice in the next day's index (ING3-06).
func TestResendAfterMidnightIsDuplicate(t *testing.T) {
	midnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	body := []byte(`[{"message":"undated one"},{"message":"undated two"},{"message":"dated","date":"` +
		midnight.Add(-time.Minute).Format(time.RFC3339) + `"}]`)
	s := &idStore{}
	at := midnight.Add(-10 * time.Second)
	p := &Pipeline{Store: s, Prefix: "sig", Now: func() time.Time { return at }}
	if res, err := p.IngestBody(context.Background(), "app", body); err != nil || res.Indexed != 3 {
		t.Fatalf("first send: %+v %v", res, err)
	}
	at = midnight.Add(20 * time.Second)
	res, err := p.IngestBody(context.Background(), "app", body)
	if err != nil {
		t.Fatal(err)
	}
	if res.Duplicates != 3 || len(s.docs) != 3 {
		t.Errorf("resend: duplicates %d, stored %d", res.Duplicates, len(s.docs))
	}
	// New events after midnight go to the new day.
	res, err = p.IngestBody(context.Background(), "app", []byte(`[{"message":"new"}]`))
	if err != nil || res.Indexed != 1 {
		t.Fatalf("new event: %+v %v", res, err)
	}
	if _, ok := s.docs[store.Ref{Index: "sig-other-" + dayOf(midnight), ID: recordID(bodySeed("app", []byte(`[{"message":"new"}]`)), 0)}]; !ok {
		t.Errorf("new event not in the new day: %v", s.docs)
	}
	// Past the window nothing is read.
	reads := s.reads
	at = midnight.Add(resendWindow + time.Minute)
	if _, err := p.IngestBody(context.Background(), "app", []byte(`[{"message":"later"}]`)); err != nil {
		t.Fatal(err)
	}
	if s.reads != reads {
		t.Errorf("read past the window")
	}
}

// When the previous day cannot be read, the events are written as before.
func TestResendCheckFailureStillWrites(t *testing.T) {
	midnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	s := &idStore{readErr: errors.New("no shard")}
	p := &Pipeline{Store: s, Prefix: "sig", Now: func() time.Time { return midnight.Add(time.Minute) }}
	res, err := p.IngestBody(context.Background(), "app", []byte(`[{"message":"x"}]`))
	if err != nil || res.Indexed != 1 || s.reads != 1 {
		t.Fatalf("%+v %v reads %d", res, err, s.reads)
	}
}
