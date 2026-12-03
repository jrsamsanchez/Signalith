// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/store"
	"github.com/jrsamsanchez/signalith/internal/syslog"
)

// gate refuses every write while down, as OpenSearch does when it is
// unreachable, and passes them to the store otherwise.
type gate struct {
	ingest.Bulker
	down atomic.Bool
}

func (g *gate) Bulk(ctx context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	if g.down.Load() {
		return nil, errors.New("dial tcp 127.0.0.1:9200: connect: connection refused")
	}
	return g.Bulker.Bulk(ctx, docs)
}

// A syslog event that arrives on time while OpenSearch refuses writes is
// kept in the spool, written when OpenSearch is back, after the run whose
// window it falls in, and still raises its finding (DET3-01, ING3-07):
// from the receiver through the spool, ingest and the scheduler to the
// finding.
func TestSpooledSyslogEventRaisesItsFinding(t *testing.T) {
	cl, eng, prefix := setup(t)
	ctx := context.Background()
	fs := findings.NewOpenSearch(cl, prefix)
	if err := fs.EnsureIndex(ctx); err != nil {
		t.Fatal(err)
	}
	lib, _, err := detect.NewLibrary(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range lib.List() {
		ids = append(ids, d.ID)
	}
	if err := lib.SetEnabled(ids, false); err != nil {
		t.Fatal(err)
	}
	marker := fmt.Sprintf("spooledmarker%d", time.Now().UnixNano())
	if err := lib.Put(&detect.Detection{ID: "spooled-event", Title: "Spooled event", Query: marker,
		Schedule: "1m", Lookback: "1m", Severity: "high", Enabled: true}); err != nil {
		t.Fatal(err)
	}

	g := &gate{Bulker: cl}
	g.down.Store(true)
	p := &ingest.Pipeline{Store: g, Prefix: prefix}
	r := syslog.New(syslog.Config{UDP: "127.0.0.1:0", FlushInterval: 100 * time.Millisecond, SpoolDir: t.TempDir()}, p, nil)
	rctx, cancel := context.WithCancel(ctx)
	defer func() {
		cancel()
		r.Wait()
	}()
	if err := r.Start(rctx); err != nil {
		t.Fatal(err)
	}
	var addr string
	for _, l := range r.Stats().Listeners {
		if l.Protocol == "udp" {
			addr = l.Address
		}
	}
	happened := time.Now().UTC()
	udp, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(udp, "<13>1 %s spoolhost app - - - %s", happened.Format(time.RFC3339Nano), marker)
	udp.Close()
	waitSpool(t, "the event is spooled", func() bool { return r.Stats().Spooled >= 1 })

	// The scheduler runs the slot the event falls in while it waits in
	// the spool: nothing to find yet.
	S := time.Minute
	slot := detect.NextSlot("spooled-event", S, detect.SlotAt("spooled-event", S, happened))
	clock := &fakeClock{t: slot.Add(-3 * time.Minute)}
	sched := &detect.Scheduler{Library: lib, Engine: eng, Findings: fs, Now: clock.Now, Settle: detect.DefaultSettle}
	for ; !clock.Now().After(slot.Add(detect.DefaultSettle)); clock.add(15 * time.Second) {
		sched.RunDue(ctx)
	}
	count := func() int {
		t.Helper()
		list, _, err := fs.Search(ctx, findings.Filter{DetectionID: "spooled-event", Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	if n := count(); n != 0 {
		t.Fatalf("%d findings before the event was written", n)
	}
	if st := sched.Status()["spooled-event"]; !st.LastSlot.Equal(slot) {
		t.Fatalf("the slot did not run: %+v", st)
	}

	// OpenSearch is back after more than the 30 seconds an event may be
	// written after its time unmarked: the spool is written, and the
	// event says when. The next runs find it.
	time.Sleep(time.Until(happened.Add(35 * time.Second)))
	g.down.Store(false)
	waitSpool(t, "the spool is written", func() bool { return p.Stats().Indexed >= 1 })
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	for end := clock.Now().Add(2 * time.Minute); clock.Now().Before(end); clock.add(15 * time.Second) {
		sched.RunDue(ctx)
	}
	if n := count(); n != 1 {
		t.Errorf("%d findings for the spooled event, want 1; status %+v", n, sched.Status()["spooled-event"])
	}
}

func waitSpool(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
