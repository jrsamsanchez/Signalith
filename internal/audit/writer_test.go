// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// The records are written with the writer's client, an OpenSearch login
// that may only add them (ASVS V7.3.3, AU-9); the client SetTarget gives
// only reads and fixes settings. Without a writer, or while it has none,
// the target client writes them, as before.
func TestWriterWritesTheRecords(t *testing.T) {
	fake := ostest.New(t)
	c := store.New(store.Config{URL: fake.URL})
	var mainBulks, writerBulks atomic.Int64
	var settings []string
	main := &healBulk{bulk: func(ctx context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
		mainBulks.Add(1)
		return c.Bulk(ctx, docs)
	}, do: func(method, path string, _ any) { settings = append(settings, method+" "+path) }}
	writer := bulkFunc(func(ctx context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
		writerBulks.Add(1)
		return c.Bulk(ctx, docs)
	})
	have := true
	s := newTestSink(t, SinkOptions{NodeID: "n1", Client: main, Prefix: testPrefix})
	s.SetKeySource(keySource("k1"))
	s.SetWriter(func() Bulker {
		if have {
			return writer
		}
		return nil
	})
	addN(s, 3, 0)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mainBulks.Load() != 0 || writerBulks.Load() != 1 || count(t, c) != 3 {
		t.Fatalf("main wrote %d times, the writer %d; stored %d", mainBulks.Load(), writerBulks.Load(), count(t, c))
	}
	// No audit certificate: written with the target client, as before.
	have = false
	addN(s, 2, 3)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mainBulks.Load() != 1 || writerBulks.Load() != 1 || count(t, c) != 5 {
		t.Fatalf("main wrote %d times, the writer %d; stored %d", mainBulks.Load(), writerBulks.Load(), count(t, c))
	}

	// A record OpenSearch refuses for good is kept, and tried again with
	// the writer after the target client takes the pipeline off.
	have = true
	refuse := true
	writerRefusing := bulkFunc(func(ctx context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
		writerBulks.Add(1)
		if refuse {
			var errs []store.BulkItemError
			for i, d := range docs {
				errs = append(errs, store.BulkItemError{Index: d.Index, Reason: "pipeline [x] failed", Pos: i, Type: "illegal_argument_exception", Status: 400})
			}
			return errs, nil
		}
		return c.Bulk(ctx, docs)
	})
	s.SetWriter(func() Bulker { return writerRefusing })
	HeldRetry = 0
	defer func() { HeldRetry = time.Minute }()
	addN(s, 1, 5)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.Stats().Held == 0 {
		t.Fatal("the refused record was not kept")
	}
	refuse = false
	before := mainBulks.Load()
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.Stats().Held != 0 || mainBulks.Load() != before {
		t.Fatalf("held %d, main wrote %d more times", s.Stats().Held, mainBulks.Load()-before)
	}
	if len(settings) == 0 {
		t.Fatal("the target client did not look at the index's settings")
	}
	r, err := Verify(context.Background(), c, testPrefix, VerifyQuery{}, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	// 6 records, the audit.refused record and the audit.tamper record for
	// the pipeline taken off.
	if r.Records != 8 || r.OK != 8 || r.Dropped != 0 || r.Tampered() {
		t.Fatalf("report %+v", r)
	}
}

// After the security settings that take the right to write audit records
// from Signalith's own login are loaded, a server that still writes with
// it (an older version, or one that has no audit certificate yet) is
// refused: the whole request (403), or each record (security_exception,
// as OpenSearch answers a bulk request whose shard requests it refuses).
// The records stay in the spool, in order, neither kept apart as refused
// nor lost, and are written once the server has a login that may write
// them, such as after its upgrade, with nothing reported removed.
func TestLoginRefusalKeepsTheSpool(t *testing.T) {
	for _, tc := range []struct {
		name   string
		refuse func(fake *ostest.Server, c *store.Client) Bulker
	}{
		{"whole request", func(fake *ostest.Server, c *store.Client) Bulker {
			fake.SetFault(func(method, path string) *ostest.Fault {
				if strings.Contains(path, "_bulk") {
					return &ostest.Fault{Status: 403, Type: "security_exception"}
				}
				return nil
			})
			return c
		}},
		{"each record", func(_ *ostest.Server, _ *store.Client) Bulker {
			return bulkFunc(func(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
				var errs []store.BulkItemError
				for i, d := range docs {
					errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Type: "security_exception", Status: 403,
						Reason: "security_exception: no permissions for [indices:data/write/bulk[s]] and User [name=signalith-server-a, backend_roles=[], requestedTenant=null]"})
				}
				return errs, nil
			})
		}},
		{"each record, 401", func(_ *ostest.Server, _ *store.Client) Bulker {
			return bulkFunc(func(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
				var errs []store.BulkItemError
				for i, d := range docs {
					errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Status: 401, Reason: "unauthorized"})
				}
				return errs, nil
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := ostest.New(t)
			c := store.New(store.Config{URL: fake.URL})
			dir := filepath.Join(t.TempDir(), "spool")
			s := NewSink(SinkOptions{Dir: dir, NodeID: "n1", Prefix: testPrefix})
			s.SetKeySource(keySource("k1"))
			var tapped []Event
			s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
			s.SetTarget(tc.refuse(fake, c), testPrefix)
			HeldRetry = 0
			defer func() { HeldRetry = time.Minute }()
			addN(s, 3, 0)
			for range 3 {
				if err := s.Flush(context.Background()); err == nil {
					t.Fatal("flush succeeded while OpenSearch refused the login")
				}
			}
			st := s.Stats()
			if st.Lost != 0 || st.Held != 0 || st.Written != 0 || st.SpooledBytes == 0 || st.LastError == "" {
				t.Fatalf("stats %+v", st)
			}
			if _, err := os.Stat(filepath.Join(dir, heldFile)); !os.IsNotExist(err) {
				t.Fatalf("records were kept apart as refused: %v", err)
			}
			for _, ev := range append(spooled(t, dir), tapped...) {
				if ev.Action == ActionRefused || ev.Action == "audit.lost" {
					t.Fatalf("%s record: %+v", ev.Action, ev)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			// The upgraded server opens the same spool and writes with a
			// login that may.
			fake.SetFault(nil)
			s2 := newTestSink(t, SinkOptions{Dir: dir, NodeID: "n1", Prefix: testPrefix})
			s2.SetKeySource(keySource("k1"))
			s2.SetTarget(c, testPrefix)
			addN(s2, 1, 3)
			if err := s2.Flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			if segs := segments(t, dir); len(segs) != 0 {
				t.Errorf("segments left %v", segs)
			}
			r, err := Verify(context.Background(), c, testPrefix, VerifyQuery{}, testKeys)
			if err != nil {
				t.Fatal(err)
			}
			if r.Records != 4 || r.OK != 4 || r.Dropped != 0 || r.Missing != 0 || r.Tampered() || s2.Stats().Lost != 0 {
				t.Fatalf("report %+v, stats %+v", r, s2.Stats())
			}
		})
	}
}

// A login OpenSearch keeps refusing is raised once as an audit.refused
// record, handed to the tap, before the spool fills.
func TestLoginRefusalIsRaised(t *testing.T) {
	LoginRefusedAlert = 0
	defer func() { LoginRefusedAlert = 15 * time.Minute }()
	refusing := bulkFunc(func(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
		var errs []store.BulkItemError
		for i, d := range docs {
			errs = append(errs, store.BulkItemError{Index: d.Index, Pos: i, Type: "security_exception", Status: 403, Reason: "no permissions"})
		}
		return errs, nil
	})
	s := newTestSink(t, SinkOptions{Dir: filepath.Join(t.TempDir(), "spool"), NodeID: "n1", Prefix: testPrefix})
	s.SetKeySource(keySource("k1"))
	var tapped []Event
	s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
	s.SetTarget(refusing, testPrefix)
	addN(s, 2, 0)
	for range 3 {
		if err := s.Flush(context.Background()); err == nil {
			t.Fatal("flush succeeded while OpenSearch refused the login")
		}
	}
	n := 0
	for _, ev := range tapped {
		if ev.Action == ActionRefused {
			n++
			if ev.Fields["since"] == "" || !strings.Contains(ev.Message, "login") {
				t.Errorf("record %+v", ev)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d audit.refused records tapped, want 1: %+v", n, tapped)
	}
	// Another kind of failure is not a login refusal.
	if isLoginRefused(errors.New("connection refused")) {
		t.Error("a connection failure counted as a login refusal")
	}
	if !isLoginRefused(&store.Error{Status: 403}) {
		t.Error("a 403 answer did not count as a login refusal")
	}
	if isLoginRefused(&store.Error{Status: 403, Body: `{"error":{"type":"cluster_block_exception"}}`}) ||
		loginRefusal(store.BulkItemError{Status: 403, Type: "cluster_block_exception"}) {
		t.Error("a write block counted as a login refusal")
	}
}
