// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration && linux

package integration

// The shared settings put back from an older backup while two servers run
// (opensearch-failover.md, "Restoring a snapshot on purpose"): the servers
// refuse the older settings until an admin runs `signalith cluster
// accept-restore`, then every server uses them within seconds and edits
// work again.

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/shared"
)

func TestClusterAcceptRestore(t *testing.T) {
	t.Parallel()
	h := newClusterHarness(t)
	a := h.startLeader("siem-a", serverOptions{})
	b := h.start("siem-b", serverOptions{})
	waitSettled(t, a, b)
	waitShared(t, a, b)
	a.addUser("before", "analyst", "Quiet-river-stone-8812")
	waitUntil(t, 30*time.Second, "siem-b lists the user added before the backup", func() bool { return b.hasUser("before") })

	// The backup: every shared settings document as it is now.
	ctx := context.Background()
	index := shared.ConfigIndex(h.prefix)
	_ = h.os.Do(ctx, http.MethodPost, "/"+index+"/_refresh", nil, nil)
	backup, err := h.os.SearchDocs(ctx, index, nil)
	if err != nil || len(backup) == 0 {
		t.Fatalf("reading the shared settings for the backup: %d documents, %v", len(backup), err)
	}

	// Changes after the backup.
	a.addUser("after", "analyst", "Amber-field-cloud-5531")
	waitUntil(t, 30*time.Second, "siem-b lists the user added after the backup", func() bool { return b.hasUser("after") })

	// The restore: the index replaced with the backup's documents, as a
	// snapshot restore replaces it.
	if err := h.os.DeleteIndex(ctx, index); err != nil {
		t.Fatal(err)
	}
	for _, d := range backup {
		if err := h.os.Do(ctx, http.MethodPut, "/"+index+"/_doc/"+url.PathEscape(d.ID)+"?refresh=true", d.Source, nil); err != nil {
			t.Fatalf("putting back %s: %v", d.ID, err)
		}
	}
	// Without accept-restore, the older settings are refused: the user
	// added after the backup stays on both servers.
	time.Sleep(10 * time.Second)
	if !a.hasUser("after") || !b.hasUser("after") {
		t.Fatal("a server took the older settings without accept-restore")
	}

	if out, err := b.cli("", "cluster", "accept-restore", "-yes"); err != nil {
		t.Fatalf("accept-restore: %v\n%s", err, out)
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		ma, mb := a.mode(), b.mode()
		aa, ba, ab, bb := a.hasUser("after"), b.hasUser("after"), a.hasUser("before"), b.hasUser("before")
		if ma == "member" && mb == "member" && !aa && !ba && ab && bb {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("60 s after accept-restore: modes %q %q; user made after the backup on siem-a %v, siem-b %v; before it %v %v", ma, mb, aa, ba, ab, bb)
		}
		time.Sleep(time.Second)
	}
	// The account made after the backup is gone for good: it cannot sign
	// in on either server, nor after a restart, which first reads the
	// server's own copy of the shared settings (cache.enc), made before
	// the restore.
	for _, s := range []*testServer{a, b} {
		if c, code := s.signIn("after", "Amber-field-cloud-5531"); c != nil {
			t.Errorf("the account made after the backup signs in on %s after the restore (%d)", s.name, code)
		}
	}
	b.stop()
	b.start()
	waitUntil(t, 60*time.Second, "siem-b is a member after its restart", func() bool { return b.mode() == "member" })
	for range 10 {
		if b.hasUser("after") {
			t.Fatal("after its restart siem-b lists the account made after the backup again")
		}
		time.Sleep(time.Second)
	}

	// Edits work again on either server, and reach the other.
	b.addUser("later", "analyst", "Copper-lake-wind-9074")
	waitUntil(t, 30*time.Second, "siem-a lists the user added after the restore", func() bool { return a.hasUser("later") })
	if v, ok := a.view(); !ok || !v.Lease.Mine {
		t.Error("siem-a no longer runs the jobs after the restore")
	}
}
