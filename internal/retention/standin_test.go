// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A server that stands in for a holder it takes for gone watches the
// indices before deleting. While indices it did not delete go away,
// another disk guard is at work (the holder still runs), so it deletes
// nothing and says why; days it deleted itself do not count. Once it no
// longer stands in, it forgets (STO3-03).
func TestStandInStopsWhileAnotherGuardDeletes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, Config{Days: 0})
	now := testNow
	f.m.Now = func() time.Time { return now }
	f.m.init()
	standing := true
	f.m.StandIn = func() bool { return standing }
	old := f.add("authentication", 40, GB, 1)
	older := f.add("authentication", 41, GB, 1)
	mine := f.add("authentication", 42, GB, 1)

	f.m.watchStandIn(ctx)
	if why := f.m.standInBlocked(); !strings.Contains(why, "watches first") {
		t.Fatalf("deletes before watching: %q", why)
	}
	if err := f.m.fence(ctx); err == nil {
		t.Fatal("the fence lets a delete through before watching")
	}
	// It deletes a day itself; that is not another guard.
	f.m.standInDeleted(mine)
	_ = f.mem.DeleteIndex(ctx, mine)
	now = now.Add(StandInWatch)
	f.m.watchStandIn(ctx)
	if why := f.m.standInBlocked(); why != "" {
		t.Fatalf("blocked by its own delete: %q", why)
	}
	if err := f.m.fence(ctx); err != nil {
		t.Fatal(err)
	}
	// Another guard deletes a day: it stops.
	_ = f.mem.DeleteIndex(ctx, old)
	now = now.Add(standInPoll)
	f.m.watchStandIn(ctx)
	why := f.m.standInBlocked()
	if !strings.Contains(why, "another disk guard") || !strings.Contains(why, old) {
		t.Fatalf("not stopped: %q", why)
	}
	if held := f.m.StandInHeld(); !strings.Contains(held, old) || !strings.Contains(held, "another disk guard") {
		t.Errorf("held: %q", held)
	}
	if err := f.m.fence(ctx); err == nil || !strings.Contains(err.Error(), "another disk guard") {
		t.Fatalf("fence: %v", err)
	}
	f.mem.DiskTotal = GB + GB/10 // over the guard's limit
	run, err := f.m.Run(ctx, TriggerGuard, "")
	if err != nil {
		t.Fatal(err)
	}
	if !f.exists(older) || run.Deleted != 0 {
		t.Errorf("deleted while another guard is at work: %+v", run)
	}
	// One index deleted by someone else (by hand, say) holds it off only
	// for a watch: once nothing else goes for StandInWatch, it deletes.
	for range int(StandInWatch/standInPoll) - 1 {
		now = now.Add(standInPoll)
		f.m.watchStandIn(ctx)
		if why := f.m.standInBlocked(); why == "" {
			t.Fatal("resumed too soon")
		}
	}
	now = now.Add(standInPoll)
	f.m.watchStandIn(ctx)
	if why := f.m.standInBlocked(); why != "" {
		t.Fatalf("still held off after a quiet watch: %q", why)
	}
	f.m.pauseGuard("")
	if run, err := f.m.Run(ctx, TriggerGuard, ""); err != nil || f.exists(older) {
		t.Errorf("the guard does not delete after a clean watch: %+v %v", run, err)
	}
	// No longer standing in: it forgets, and nothing blocks.
	standing = false
	f.m.watchStandIn(ctx)
	if why := f.m.standInBlocked(); why != "" {
		t.Fatalf("still blocked: %q", why)
	}
	standing = true
	f.m.watchStandIn(ctx)
	if why := f.m.standInBlocked(); !strings.Contains(why, "watches first") {
		t.Fatalf("a new stand-in does not watch again: %q", why)
	}
}
