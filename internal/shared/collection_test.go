// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package shared

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

func names(items []Item[testBody]) []string {
	var out []string
	for _, it := range items {
		out = append(out, it.Name)
	}
	return out
}

func TestCollectionCreateSaveDelete(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	b, _ := e.hub("siem-b")
	ca := NewCollection[testBody](a, "user", "users", 1)
	cb := NewCollection[testBody](b, "user", "users", 1)
	changes := 0
	cb.OnChange(func() { changes++ })
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "J. Lee"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "again"}); !errors.Is(err, store.ErrExists) {
		t.Errorf("second create: %v", err)
	}
	if _, err := cb.Create(ctx, "bob", "jlee", &testBody{Name: "from b"}); !errors.Is(err, store.ErrExists) {
		t.Errorf("create on b of an item it has not read: %v", err)
	}
	cycle(t, b)
	v, etag, ok := cb.Get("jlee")
	if !ok || v.Name != "J. Lee" || changes == 0 {
		t.Fatalf("b: %+v %v (%d changes)", v, ok, changes)
	}
	if _, err := cb.SaveIf(ctx, "bob", "jlee", &testBody{Name: "Jo Lee"}, etag); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.SaveIf(ctx, "sam", "jlee", &testBody{Name: "stale"}, etag); !errors.As(err, new(*StaleError)) {
		t.Errorf("stale save: %v", err)
	}
	cycle(t, a)
	v, etag, _ = ca.Get("jlee")
	if v.Name != "Jo Lee" {
		t.Errorf("a: %+v", v)
	}
	if _, err := ca.Delete(ctx, "sam", "jlee", etag); err != nil {
		t.Fatal(err)
	}
	if src := e.os.Source(testIndex, "user:jlee"); src["deleted"] != true || src["body"] != "" || src["mac"] == nil {
		t.Errorf("tombstone %v", src)
	}
	cycle(t, b)
	if _, _, ok := cb.Get("jlee"); ok || len(cb.List()) != 0 || len(b.Problems()) != 0 {
		t.Errorf("b after delete: %v %+v", cb.List(), b.Problems())
	}
	// A new item of the same name is written over the tombstone, even by a
	// server that never read it.
	c, _ := e.hub("siem-c")
	cc := NewCollection[testBody](c, "user", "users", 1)
	if _, err := cc.Create(ctx, "sam", "jlee", &testBody{Name: "new J. Lee"}); err != nil {
		t.Fatal(err)
	}
	cycle(t, a)
	if v, _, ok := ca.Get("jlee"); !ok || v.Name != "new J. Lee" {
		t.Errorf("a: %+v %v", v, ok)
	}
}

// U3: an item that disappears without a tombstone is kept from memory and
// reported; one with a tombstone goes, and so does the tombstone once
// housekeeping removes it.
func TestCollectionVanishedItems(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	b, _ := e.hub("siem-b")
	ca := NewCollection[testBody](a, "detection", "detections", 1)
	cb := NewCollection[testBody](b, "detection", "detections", 1)
	for _, n := range []string{"brute-force", "new-admin", "old-rule"} {
		if _, err := ca.Create(ctx, "sam", n, &testBody{Name: n}); err != nil {
			t.Fatal(err)
		}
	}
	cycle(t, b)
	if got := names(cb.List()); !slices.Equal(got, []string{"brute-force", "new-admin", "old-rule"}) {
		t.Fatalf("b: %v", got)
	}
	// Someone removes one in OpenSearch; Signalith deletes another.
	e.os.Delete(testIndex, "detection:new-admin")
	_, etag, _ := ca.Get("old-rule")
	if _, err := ca.Delete(ctx, "sam", "old-rule", etag); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	if got := names(cb.List()); !slices.Equal(got, []string{"brute-force", "new-admin"}) {
		t.Errorf("b: %v", got)
	}
	if !slices.Equal(b.Tamper(), []string{"detection:new-admin"}) {
		t.Errorf("tamper %v", b.Tamper())
	}

	// Housekeeping removes the tombstone after 30 days.
	if n, _, err := ca.Housekeep(ctx, e.clock.Now()); n != 0 || err != nil {
		t.Errorf("early housekeeping: %d %v", n, err)
	}
	e.clock.Advance(TombstoneAge + time.Hour)
	n, seq, err := ca.Housekeep(ctx, e.clock.Now())
	if n != 1 || seq == 0 || err != nil {
		t.Fatalf("housekeeping: %d %d %v", n, seq, err)
	}
	if e.os.Source(testIndex, "detection:old-rule") != nil {
		t.Error("tombstone not removed")
	}
	cycle(t, b)
	if !slices.Equal(b.Tamper(), []string{"detection:new-admin"}) {
		t.Errorf("tamper after housekeeping %v", b.Tamper())
	}
	if got := names(cb.List()); !slices.Equal(got, []string{"brute-force", "new-admin"}) {
		t.Errorf("b: %v", got)
	}
}

// An item written without a refresh is missing from a search until
// OpenSearch refreshes: a listing then does not report it removed. One
// removed for real is reported, and cleared once it is back.
func TestCollectionUnrefreshedItemIsNotRemoved(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	ca := NewCollection[testBody](a, "user", "users", 1)
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "analyst"}); err != nil {
		t.Fatal(err)
	}
	e.os.SetUnrefreshed("user:jlee")
	if _, err := ca.reload(ctx); err != nil {
		t.Fatal(err)
	}
	if got := a.Tamper(); len(got) != 0 {
		t.Errorf("unrefreshed item taken for removed: %v", got)
	}
	if v, _, _ := ca.Get("jlee"); v.Name != "analyst" {
		t.Errorf("item %+v", v)
	}
	// Reported by an older listing, but listed now: cleared.
	e.os.SetUnrefreshed()
	a.report("user:jlee", &Problem{Kind: ProblemTamper, Reason: reasonRemoved}, store.Version{})
	if _, err := ca.reload(ctx); err != nil {
		t.Fatal(err)
	}
	if got := a.Tamper(); len(got) != 0 {
		t.Errorf("listed item still reported: %v", got)
	}
	// Removed for real: reported. Back: cleared.
	src := e.os.Source(testIndex, "user:jlee")
	e.os.Delete(testIndex, "user:jlee")
	if _, err := ca.reload(ctx); err != nil {
		t.Fatal(err)
	}
	if got := a.Tamper(); !slices.Equal(got, []string{"user:jlee"}) {
		t.Fatalf("tamper %v", got)
	}
	e.os.SetUnrefreshed()
	e.os.Put(testIndex, "user:jlee", src)
	if _, err := ca.reload(ctx); err != nil {
		t.Fatal(err)
	}
	if got := a.Tamper(); len(got) != 0 {
		t.Errorf("tamper after it came back %v", got)
	}
}

func TestCollectionRefusesTamperedItems(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	ca := NewCollection[testBody](a, "user", "users", 1)
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "analyst"}); err != nil {
		t.Fatal(err)
	}
	src := e.os.Source(testIndex, "user:jlee")
	src["body"] = `{"name":"admin"}`
	e.os.Put(testIndex, "user:jlee", src)
	// A forged item, never written by Signalith.
	other, _ := NewClusterKey()
	e.putSigned(other, "user:mallory", "user", 1, 1, `{"name":"admin"}`, nil)
	if _, err := a.Bump(ctx, "users"); err != nil {
		t.Fatal(err)
	}
	cycle(t, a)
	if v, _, _ := ca.Get("jlee"); v.Name != "analyst" {
		t.Errorf("changed item used: %+v", v)
	}
	if _, _, ok := ca.Get("mallory"); ok {
		t.Error("forged item used")
	}
	if got := a.Tamper(); !slices.Equal(got, []string{"user:jlee", "user:mallory"}) {
		t.Errorf("tamper %v", got)
	}
}

// An item made again after its tombstone was housekept is not taken for
// a rollback by a server that saw the tombstone, nor by the writer after
// a restart from its cache.
func TestCollectionItemMadeAgainAfterHousekeeping(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	b, _ := e.hub("siem-b")
	ca := NewCollection[testBody](a, "user", "users", 1)
	cb := NewCollection[testBody](b, "user", "users", 1)
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "J. Lee"}); err != nil {
		t.Fatal(err)
	}
	_, etag, _ := ca.Get("jlee")
	if _, err := ca.SaveIf(ctx, "sam", "jlee", &testBody{Name: "Jo Lee"}, etag); err != nil {
		t.Fatal(err)
	}
	_, etag, _ = ca.Get("jlee")
	if _, err := ca.Delete(ctx, "sam", "jlee", etag); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	e.clock.Advance(TombstoneAge + time.Hour)
	if n, _, err := ca.Housekeep(ctx, e.clock.Now()); n != 1 || err != nil {
		t.Fatalf("housekeeping: %d %v", n, err)
	}
	cycle(t, b)
	snap := a.Snapshot()
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "another J. Lee"}); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	if v, _, ok := cb.Get("jlee"); !ok || v.Name != "another J. Lee" || len(b.Problems()) != 0 {
		t.Errorf("b: %+v %v, problems %+v", v, ok, b.Problems())
	}
	// The writer, restarted from a cache written before it made the item
	// again.
	a2, _ := e.hub("siem-a")
	ca2 := NewCollection[testBody](a2, "user", "users", 1)
	a2.Restore(snap)
	cycle(t, a2)
	if v, _, ok := ca2.Get("jlee"); !ok || v.Name != "another J. Lee" || len(a2.Problems()) != 0 {
		t.Errorf("a after a restart: %+v %v, problems %+v", v, ok, a2.Problems())
	}
}

// V1: Mutate on two servers at once keeps every change, one revision
// each; MutateIf from an old ETag is refused naming who changed it; a
// missing or deleted item is not found.
func TestCollectionMutateUnderContention(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	b, _ := e.hub("siem-b")
	ca := NewCollection[testBody](a, "user", "users", 1)
	cb := NewCollection[testBody](b, "user", "users", 1)
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "J. Lee"}); err != nil {
		t.Fatal(err)
	}
	_, old, _ := ca.Get("jlee")
	const each = 50
	var wg sync.WaitGroup
	errs := make(chan error, 2*each)
	for i, c := range []*Collection[testBody]{ca, cb} {
		for n := range each {
			wg.Go(func() {
				_, err := c.Mutate(ctx, "sam", "jlee", func(v *testBody) error {
					v.Items = append(v.Items, fmt.Sprintf("%d-%d", i, n))
					return nil
				})
				if err != nil {
					errs <- err
				}
			})
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	cycle(t, a)
	cycle(t, b)
	for _, c := range []*Collection[testBody]{ca, cb} {
		v, _, ok := c.Get("jlee")
		if !ok || len(v.Items) != 2*each || v.Name != "J. Lee" {
			t.Errorf("%d items, %v", len(v.Items), ok)
		}
		seen := map[string]bool{}
		for _, it := range v.Items {
			seen[it] = true
		}
		if len(seen) != 2*each {
			t.Errorf("%d distinct items", len(seen))
		}
	}
	src := e.os.Source(testIndex, "user:jlee")
	if rev, _ := src["rev"].(json.Number).Int64(); rev != 1+2*each {
		t.Errorf("stored rev %v", src["rev"])
	}

	// A page that read the item before all of that.
	_, err := cb.MutateIf(ctx, "bob", "jlee", old, func(v *testBody) error {
		v.Name = "stale"
		return nil
	})
	var se *StaleError
	if !errors.As(err, &se) || se.By != "sam" || se.Node == "" {
		t.Errorf("stale MutateIf: %v", err)
	}
	_, etag, _ := cb.Get("jlee")
	if _, err := cb.MutateIf(ctx, "bob", "jlee", etag, func(v *testBody) error {
		v.Name = "Jo Lee"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// fn refusing changes nothing.
	refused := errors.New("no")
	_, etag, _ = cb.Get("jlee")
	if _, err := cb.MutateIf(ctx, "bob", "jlee", etag, func(*testBody) error { return refused }); !errors.Is(err, refused) {
		t.Errorf("refused MutateIf: %v", err)
	}
	if _, err := ca.Mutate(ctx, "sam", "jlee", func(*testBody) error { return refused }); !errors.Is(err, refused) {
		t.Errorf("refused Mutate: %v", err)
	}
	cycle(t, a)
	if v, _, _ := ca.Get("jlee"); v.Name != "Jo Lee" || len(v.Items) != 2*each {
		t.Errorf("a: %q, %d items", v.Name, len(v.Items))
	}

	// Missing, and deleted on the other server.
	if _, err := ca.Mutate(ctx, "sam", "nobody", func(*testBody) error { return nil }); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Mutate of a missing item: %v", err)
	}
	if _, err := ca.MutateIf(ctx, "sam", "nobody", "", func(*testBody) error { return nil }); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("MutateIf of a missing item: %v", err)
	}
	_, etag, _ = cb.Get("jlee")
	if _, err := cb.Delete(ctx, "bob", "jlee", etag); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Mutate(ctx, "sam", "jlee", func(*testBody) error { return nil }); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Mutate of a deleted item: %v", err)
	}
}

// A change refused on this server's copy is worked out again on the
// latest one when another server changed the item a moment ago, before
// the watcher brought it here: behind a load balancer, the next request
// of the same person often lands on the other server.
func TestCollectionMutateChecksTheLatestBeforeRefusing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	b, _ := e.hub("siem-b")
	ca := NewCollection[testBody](a, "user", "users", 1)
	cb := NewCollection[testBody](b, "user", "users", 1)
	if _, err := ca.Create(ctx, "sam", "jlee", &testBody{Name: "J. Lee"}); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	if _, err := ca.Mutate(ctx, "sam", "jlee", func(v *testBody) error {
		v.Name = "set-up under way"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// b has not polled since.
	if v, _, _ := cb.Get("jlee"); v.Name != "J. Lee" {
		t.Fatalf("b already has the change: %q", v.Name)
	}
	errNotStarted := errors.New("no set-up under way")
	finish := func(v *testBody) error {
		if v.Name != "set-up under way" {
			return errNotStarted
		}
		v.Name = "done"
		return nil
	}
	if _, err := cb.Mutate(ctx, "sam", "jlee", finish); err != nil {
		t.Fatalf("b refused a change the latest copy allows: %v", err)
	}
	if v, _, _ := cb.Get("jlee"); v.Name != "done" {
		t.Errorf("b: %q", v.Name)
	}
	// A refusal that holds for the latest copy too is given.
	if _, err := cb.Mutate(ctx, "sam", "jlee", finish); !errors.Is(err, errNotStarted) {
		t.Errorf("refusal on the latest copy: %v", err)
	}
}

// After an admin accepted a snapshot restore (RestoreRev), an item gone
// from OpenSearch that was last written below the restore's revision went
// with the restore: it is let go, not kept as tampered with. One written
// after the restore and then removed in OpenSearch is still tamper.
func TestCollectionLetsGoWhatARestoreTookAway(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	b, _ := e.hub("siem-b")
	ca := NewCollection[testBody](a, "user", "users", 1)
	cb := NewCollection[testBody](b, "user", "users", 1)
	for _, n := range []string{"before", "after"} {
		if _, err := ca.Create(ctx, "sam", n, &testBody{Name: n}); err != nil {
			t.Fatal(err)
		}
	}
	cycle(t, b)
	_, _, _ = cb.Get("after")
	// The restore took "after" away; accept-restore wrote at rev 100.
	e.os.Delete(testIndex, "user:after")
	b.SetRestoreRev(100)
	cycle(t, b)
	if got := names(cb.List()); !slices.Equal(got, []string{"before"}) {
		t.Errorf("b after the accepted restore: %v", got)
	}
	if len(b.Tamper()) != 0 {
		t.Errorf("tamper after an accepted restore: %v", b.Tamper())
	}
	// Written after the restore (above rev 100), then removed outside
	// Signalith: tamper, kept from memory.
	b.SetRestoreRev(1)
	if _, err := ca.Create(ctx, "sam", "later", &testBody{Name: "later"}); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	e.os.Delete(testIndex, "user:later")
	// Another write bumps the watch document, so b lists users again.
	if _, err := ca.Create(ctx, "sam", "other", &testBody{Name: "other"}); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	if got := names(cb.List()); !slices.Contains(got, "later") || !slices.Equal(b.Tamper(), []string{"user:later"}) {
		t.Errorf("an item removed outside Signalith after the restore: %v, tamper %v", got, b.Tamper())
	}
}

// After an accepted restore, every surviving item is rewritten at the
// restore's rev, so one deleted outside Signalith later is not below it:
// it is still tamper, kept in memory, not let go as restored away.
func TestCollectionDeleteAfterRestoreIsTamper(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, _ := e.hub("siem-a")
	b, _ := e.hub("siem-b")
	ca := NewCollection[testBody](a, "user", "users", 1)
	cb := NewCollection[testBody](b, "user", "users", 1)
	for _, n := range []string{"kept", "after"} {
		if _, err := ca.Create(ctx, "sam", n, &testBody{Name: n}); err != nil {
			t.Fatal(err)
		}
	}
	cycle(t, b)
	e.os.Delete(testIndex, "user:after")
	rev, err := a.acceptRestore(ctx, "sam", 0)
	if err != nil {
		t.Fatal(err)
	}
	b.SetRestoreRev(rev)
	if err := a.BumpWatches(ctx); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	if got := names(cb.List()); !slices.Equal(got, []string{"kept"}) || len(b.Tamper()) != 0 {
		t.Fatalf("after the accepted restore: %v, tamper %v", got, b.Tamper())
	}
	e.os.Delete(testIndex, "user:kept")
	if _, err := ca.Create(ctx, "sam", "other", &testBody{Name: "other"}); err != nil {
		t.Fatal(err)
	}
	cycle(t, b)
	if got := names(cb.List()); !slices.Contains(got, "kept") || !slices.Equal(b.Tamper(), []string{"user:kept"}) {
		t.Errorf("an item deleted outside Signalith after the restore: %v, tamper %v", got, b.Tamper())
	}
}
