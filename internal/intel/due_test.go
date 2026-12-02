// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A scheduled download found due before another download of the same
// feed finished (a kick for a new feed, and the loop woken by the same
// change) does not download it a second time, nor does a kick for a
// change already downloaded; Refresh still does.
func TestScheduledDownloadOnlyWhileDue(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("203.0.113.9\n"))
	}))
	defer srv.Close()
	f := newTestFeeds(t, Feed{Name: "blocklist", URL: srv.URL, Format: FormatLines, Type: "ip", Interval: 24 * time.Hour, Enabled: true})
	ctx := context.Background()
	f.RunDue(ctx)
	if hits.Load() != 1 {
		t.Fatalf("%d downloads, want 1", hits.Load())
	}
	// What RunDue does with a name it found due before that download.
	f.refreshAndLog(ctx, "blocklist")
	if hits.Load() != 1 {
		t.Fatalf("%d downloads after a stale scheduled run, want 1", hits.Load())
	}
	// A kick for the change the schedule already downloaded.
	f.mu.Lock()
	gen := f.gen["blocklist"]
	f.mu.Unlock()
	f.refreshFor(ctx, "blocklist", refreshWhen(gen))
	if hits.Load() != 1 {
		t.Fatalf("%d downloads after a kick for a downloaded change, want 1", hits.Load())
	}
	if _, err := f.Refresh(ctx, "blocklist"); err != nil || hits.Load() != 2 {
		t.Fatalf("Refresh: %v, %d downloads, want 2", err, hits.Load())
	}
}
