// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/ingest"
)

// DATA-02 on a real OpenSearch: an event detection reads one page of its
// newest matches, and many newer events from one host must not push
// another host's event off it. The further searches that leave the
// groups already seen out find it, and the run reads every match.
func TestEventDetectionFindsEventsBuriedUnderOneHost(t *testing.T) {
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
	d := &detect.Detection{ID: "bury", Title: "Threat on $host$", Query: "marker=bury", Schedule: "5m", Lookback: "10m",
		Severity: "high", Enabled: true, Throttle: detect.Throttle{Fields: []string{"host", "signature"}, Window: "4h"}}
	at := time.Now().UTC().Truncate(time.Minute)
	evs := []ingest.Event{{Time: at.Add(-6 * time.Minute), Model: "Other",
		Fields: map[string]any{"marker": "bury", "host": "fileserver01", "signature": "LockBit"}},
		// The same name as the flood's host in other letter case is
		// another group, and the flood must not hide it.
		{Time: at.Add(-6 * time.Minute), Model: "Other",
			Fields: map[string]any{"marker": "bury", "host": "kiosk-07", "signature": "Eicar"}}}
	for i := range 1000 {
		evs = append(evs, ingest.Event{Time: at.Add(-5*time.Minute + time.Duration(i)*200*time.Millisecond), Model: "Other",
			Fields: map[string]any{"marker": "bury", "host": "KIOSK-07", "signature": "Eicar"}})
	}
	// A signature longer than the index keeps as a keyword: its group
	// cannot be left out, so the run pages past it.
	long := strings.Repeat("x", 9000)
	for i := range 150 {
		evs = append(evs, ingest.Event{Time: at.Add(-4*time.Minute + time.Duration(i)*100*time.Millisecond), Model: "Other",
			Fields: map[string]any{"marker": "bury", "host": "kiosk-long", "signature": long}})
	}
	// Events of the same time as the real one, of a group that cannot be
	// left out: paging orders them by time alone.
	tie := at.Add(-6 * time.Minute)
	for range 300 {
		evs = append(evs, ingest.Event{Time: tie, Model: "Other",
			Fields: map[string]any{"marker": "bury", "host": "kiosk-tie", "signature": long}})
	}
	// A host named "*" may leave out only its own events.
	for i := range 120 {
		evs = append(evs, ingest.Event{Time: at.Add(-90*time.Second + time.Duration(i)*time.Millisecond*100), Model: "Other",
			Fields: map[string]any{"marker": "bury", "host": "*", "signature": "*"}})
	}
	p := &ingest.Pipeline{Store: cl, Prefix: prefix}
	if res, err := p.IngestEvents(ctx, evs); err != nil || len(res.Errors) > 0 {
		t.Fatalf("ingest: %v %+v", err, res)
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	sched := &detect.Scheduler{Library: lib, Engine: eng, Findings: fs, Now: func() time.Time { return at }}
	res, err := sched.RunAt(ctx, d, at)
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, f := range res.Findings {
		titles = append(titles, f.Title)
	}
	got := strings.Join(titles, " | ")
	for _, want := range []string{"Threat on fileserver01", "Threat on KIOSK-07", "Threat on kiosk-07", "Threat on kiosk-long", "Threat on kiosk-tie", "Threat on *"} {
		if !strings.Contains(got, want) {
			t.Errorf("no finding %q; findings: %s", want, got)
		}
	}
	if res.Partial != "" {
		t.Errorf("every match was read, but the run says %q", res.Partial)
	}
}

// A throttle field OpenSearch stores lowercased (a wildcard field) folds
// letter case even in a term, so its groups are not left out: the run
// pages past them and raises a group that differs only in case.
func TestEventDetectionNeverMissesAFoldedGroupSilently(t *testing.T) {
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
	d := &detect.Detection{ID: "fold", Title: "Script on $host$: $script_block_text$", Query: "marker=fold", Schedule: "5m", Lookback: "10m",
		Severity: "high", Enabled: true, Throttle: detect.Throttle{Fields: []string{"host", "script_block_text"}, Window: "4h"}}
	at := time.Now().UTC().Truncate(time.Minute)
	evs := []ingest.Event{{Time: at.Add(-6 * time.Minute), Model: "Other",
		Fields: map[string]any{"marker": "fold", "host": "ws01", "script_block_text": "invoke-thing -x"}}}
	for i := range 150 {
		evs = append(evs, ingest.Event{Time: at.Add(-5*time.Minute + time.Duration(i)*time.Second), Model: "Other",
			Fields: map[string]any{"marker": "fold", "host": "ws01", "script_block_text": "Invoke-Thing -X"}})
	}
	p := &ingest.Pipeline{Store: cl, Prefix: prefix}
	if res, err := p.IngestEvents(ctx, evs); err != nil || len(res.Errors) > 0 {
		t.Fatalf("ingest: %v %+v", err, res)
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	sched := &detect.Scheduler{Library: lib, Engine: eng, Findings: fs, Now: func() time.Time { return at }}
	res, err := sched.RunAt(ctx, d, at)
	if err != nil {
		t.Fatal(err)
	}
	both := 0
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "invoke-thing -x") || strings.Contains(f.Title, "Invoke-Thing -X") {
			both++
		}
	}
	if both != 2 || res.Partial != "" {
		t.Errorf("groups differing only in case: %d of 2 raised, note %q", both, res.Partial)
	}
}
