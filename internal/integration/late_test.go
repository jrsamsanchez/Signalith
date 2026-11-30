// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/ingest"
)

// fakeClock is a clock the test moves forward.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// An agent that was offline sends its buffered events when it is back:
// stamped with when they happened, minutes before the windows that ran
// meanwhile. They still raise findings, for a rule that looks at single
// events and one that counts them (DET3-01).
func TestLateEventsStillRaiseFindings(t *testing.T) {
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
	for _, d := range []*detect.Detection{
		{ID: "late-event", Title: "Late event on $host$", Query: "marker=late-event", Schedule: "1m", Lookback: "1m", Severity: "high", Enabled: true},
		{ID: "late-count", Title: "Burst on $host$", Query: "marker=late-count | stats count by host | where count>=3",
			Schedule: "1m", Lookback: "2m", Severity: "high", Enabled: true, Throttle: detect.Throttle{Fields: []string{"host"}}},
	} {
		if err := lib.Put(d); err != nil {
			t.Fatal(err)
		}
	}
	clock := &fakeClock{t: time.Now().UTC().Add(-40 * time.Minute).Truncate(time.Minute)}
	sched := &detect.Scheduler{Library: lib, Engine: eng, Findings: fs, Now: clock.Now, Settle: detect.DefaultSettle}
	p := &ingest.Pipeline{Store: cl, Prefix: prefix, Now: clock.Now}
	refresh := func() {
		t.Helper()
		if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	step := func(d time.Duration) {
		t.Helper()
		for end := clock.Now().Add(d); clock.Now().Before(end); clock.add(15 * time.Second) {
			sched.RunDue(ctx)
		}
	}
	step(3 * time.Minute)

	// The agent goes offline for ten minutes, and buffers what happens.
	off := clock.Now()
	step(10 * time.Minute)
	var evs []ingest.Event
	for _, m := range []time.Duration{1, 3, 6, 9} {
		evs = append(evs, ingest.Event{Time: off.Add(m * time.Minute), Model: "Other",
			Fields: map[string]any{"marker": "late-event", "host": "laptop" + m.String()}})
	}
	for _, s := range []time.Duration{0, 10, 20} {
		evs = append(evs, ingest.Event{Time: off.Add(2*time.Minute + s*time.Second), Model: "Other",
			Fields: map[string]any{"marker": "late-count", "host": "laptop-burst"}})
	}
	// And one event on time, as it happens.
	evs = append(evs, ingest.Event{Time: clock.Now().Add(-2 * time.Second), Model: "Other",
		Fields: map[string]any{"marker": "late-event", "host": "on-time"}})
	// Back online: the buffer arrives.
	if res, err := p.IngestEvents(ctx, evs); err != nil || len(res.Errors) > 0 {
		t.Fatalf("ingest: %v %+v", err, res)
	}
	refresh()
	step(3 * time.Minute)

	count := func(id string) int {
		t.Helper()
		list, _, err := fs.Search(ctx, findings.Filter{DetectionID: id, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	if n := count("late-event"); n != 5 {
		t.Errorf("late-event raised %d findings for 4 late events and one on time", n)
	}
	if n := count("late-count"); n != 1 {
		t.Errorf("late-count raised %d findings for a late burst", n)
	}
	// Later runs raise nothing more from the same events.
	step(5 * time.Minute)
	if n, m := count("late-event"), count("late-count"); n != 5 || m != 1 {
		t.Errorf("later runs raised more: %d and %d findings", n, m)
	}
	st, ok := sched.Status()["late-event"]
	if !ok || st.LateEvents != 4 {
		t.Errorf("late events on the rule's status: %+v", st)
	}
}
