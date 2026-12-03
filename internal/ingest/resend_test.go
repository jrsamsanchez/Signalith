// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"errors"
	"net/http"
	"strconv"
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

// A request sent again after its day moved to its next part, or its
// month to daily indices, is not stored again in the new index
// (ING3-06); past SwitchWindow nothing is read.
func TestResendAfterRolloverIsDuplicate(t *testing.T) {
	at := now.UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	day := "sig-other-" + dayOf(at)
	body := []byte(`[{"message":"one","date":"` + at.Add(-time.Minute).Format(time.RFC3339) + `"},{"message":"two","date":"` +
		at.Add(-time.Minute).Format(time.RFC3339) + `"}]`)
	c := &catIndices{rows: []map[string]any{row(day, 1, 1)}}
	r := &Rollover{Client: c, Prefix: "sig", MaxShardBytes: 40 << 30, Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := &idStore{}
	p := &Pipeline{Store: s, Prefix: "sig", Rollover: r, Now: func() time.Time { return at }}
	if res, err := p.IngestBody(context.Background(), "app", body); err != nil || res.Indexed != 2 {
		t.Fatalf("first send: %+v %v", res, err)
	}
	// The day fills: its events go to part 2.
	c.rows = []map[string]any{row(day, 1, 50)}
	at = at.Add(time.Minute)
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.Index(day); got != day+"-2" {
		t.Fatalf("writes to %s", got)
	}
	res, err := p.IngestBody(context.Background(), "app", body)
	if err != nil || res.Duplicates != 2 || len(s.docs) != 2 {
		t.Fatalf("resend: %+v %v, stored %d", res, err, len(s.docs))
	}
	if res, err := p.IngestBody(context.Background(), "app", []byte(`[{"message":"new","date":"`+at.Format(time.RFC3339)+`"}]`)); err != nil || res.Indexed != 1 {
		t.Fatalf("new event: %+v %v", res, err)
	}
	// Past the window nothing is read.
	at = at.Add(SwitchWindow + time.Minute)
	reads := s.reads
	if _, err := p.IngestBody(context.Background(), "app", []byte(`[{"message":"later","date":"`+at.Format(time.RFC3339)+`"}]`)); err != nil {
		t.Fatal(err)
	}
	if s.reads != reads {
		t.Errorf("read past the window")
	}
}

func TestResendAfterMonthClosedIsDuplicate(t *testing.T) {
	at := now.UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	body := []byte(`[{"message":"one","date":"` + at.Add(-time.Minute).Format(time.RFC3339) + `"}]`)
	r := &Rollover{Client: &catIndices{}, Prefix: "sig", MaxShardBytes: 40 << 30, Now: func() time.Time { return at },
		ByMonth: func(string) bool { return true }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := &idStore{}
	p := &Pipeline{Store: s, Prefix: "sig", Rollover: r, Now: func() time.Time { return at }}
	if res, err := p.IngestBody(context.Background(), "app", body); err != nil || res.Indexed != 1 {
		t.Fatalf("first send: %+v %v", res, err)
	}
	month := "sig-other-" + at.Format("2006.01")
	if _, ok := s.docs[store.Ref{Index: month, ID: recordID(bodySeed("app", body), 0)}]; !ok {
		t.Fatalf("not in the month's index: %v", s.docs)
	}
	if !r.CloseMonth(month) {
		t.Fatal("not closed")
	}
	res, err := p.IngestBody(context.Background(), "app", body)
	if err != nil || res.Duplicates != 1 || len(s.docs) != 1 {
		t.Fatalf("resend: %+v %v, stored %d", res, err, len(s.docs))
	}
}

// rowMade is row with the index's creation date.
func rowMade(index string, pri int, gb float64, made time.Time) map[string]any {
	r := row(index, pri, gb)
	r["creation.date"] = strconv.FormatInt(made.UnixMilli(), 10)
	return r
}

// A spool replayed hours after its day moved to its next part, by a
// server restarted since, is still not stored twice: events dated before
// the switch are looked for in the part before. Events dated after it
// cost no read (ING3-06).
func TestResendLongAfterRolloverIsDuplicate(t *testing.T) {
	base := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	day := "sig-other-" + dayOf(base)
	body := []byte(`[{"message":"one","date":"` + base.Add(-time.Minute).Format(time.RFC3339) + `"}]`)
	s := &idStore{}
	at := base
	r := &Rollover{Client: &catIndices{rows: []map[string]any{rowMade(day, 1, 1, base.Add(-6*time.Hour))}},
		Prefix: "sig", MaxShardBytes: 40 << 30, Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{Store: s, Prefix: "sig", Rollover: r, Now: func() time.Time { return at }}
	if res, err := p.IngestBody(context.Background(), "app", body); err != nil || res.Indexed != 1 {
		t.Fatalf("first send: %+v %v", res, err)
	}
	// Part 2 was made a minute after; this server restarts hours later.
	switched := base.Add(time.Minute)
	at = base.Add(3 * time.Hour)
	r = &Rollover{Client: &catIndices{rows: []map[string]any{
		rowMade(day, 1, 50, base.Add(-6*time.Hour)), rowMade(day+"-2", 1, 1, switched),
	}}, Prefix: "sig", MaxShardBytes: 40 << 30, Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	p = &Pipeline{Store: s, Prefix: "sig", Rollover: r, Now: func() time.Time { return at }}
	res, err := p.IngestBody(context.Background(), "app", body)
	if err != nil || res.Duplicates != 1 || len(s.docs) != 1 {
		t.Fatalf("replay: %+v %v, stored %d", res, err, len(s.docs))
	}
	// An event dated before the switch that was never stored goes to part 2.
	late := []byte(`[{"message":"late","date":"` + base.Add(-time.Hour).Format(time.RFC3339) + `"}]`)
	if res, err := p.IngestBody(context.Background(), "app", late); err != nil || res.Indexed != 1 {
		t.Fatalf("late event: %+v %v", res, err)
	}
	if _, ok := s.docs[store.Ref{Index: day + "-2", ID: recordID(bodySeed("app", late), 0)}]; !ok {
		t.Errorf("late event not in part 2: %v", s.docs)
	}
	// Events dated after the switch are not looked for.
	reads := s.reads
	if res, err := p.IngestBody(context.Background(), "app", []byte(`[{"message":"new","date":"`+at.Format(time.RFC3339)+`"}]`)); err != nil || res.Indexed != 1 {
		t.Fatalf("new event: %+v %v", res, err)
	}
	if s.reads != reads {
		t.Errorf("read for an event dated after the switch")
	}
}

// The same holds for a month that closed: a replay hours later, after a
// restart, is found in the month's index.
func TestResendLongAfterMonthClosedIsDuplicate(t *testing.T) {
	base := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	body := []byte(`[{"message":"one","date":"` + base.Add(-time.Minute).Format(time.RFC3339) + `"}]`)
	month := "sig-other-" + base.Format("2006.01")
	s := &idStore{docs: map[store.Ref]map[string]any{{Index: month, ID: recordID(bodySeed("app", body), 0)}: {}}}
	at := base.Add(3 * time.Hour)
	r := &Rollover{Client: &catIndices{rows: []map[string]any{
		rowMade(month, 1, 1, base.Add(-48*time.Hour)), rowMade("sig-other-"+dayOf(base), 1, 1, base.Add(time.Minute)),
	}}, Prefix: "sig", MaxShardBytes: 40 << 30, Now: func() time.Time { return at }, ByMonth: func(string) bool { return true }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{Store: s, Prefix: "sig", Rollover: r, Now: func() time.Time { return at }}
	res, err := p.IngestBody(context.Background(), "app", body)
	if err != nil || res.Duplicates != 1 || len(s.docs) != 1 {
		t.Fatalf("replay: %+v %v, stored %d", res, err, len(s.docs))
	}
	reads := s.reads
	if res, err := p.IngestBody(context.Background(), "app", []byte(`[{"message":"new","date":"`+at.Format(time.RFC3339)+`"}]`)); err != nil || res.Indexed != 1 {
		t.Fatalf("new event: %+v %v", res, err)
	}
	if s.reads != reads {
		t.Errorf("read for an event dated after the month closed")
	}
}
