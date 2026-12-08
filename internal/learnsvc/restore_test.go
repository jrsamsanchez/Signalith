// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
)

// A backup of one server is restored onto a second, freshly built one, the
// way the setup page and the root helper do it: the counts are as before,
// stored addresses still open, a delete link from an old learner mail still
// works, an address deleted on the first server stays deleted, and the
// owner's passkeys and backup key are gone so that both are set again.
func TestRestoreOnASecondServer(t *testing.T) {
	ctx := context.Background()
	first := newRig(t)
	first.st.SetState(ctx, "owner_email", []byte("owner@example.org"))

	// Three learners: one verified, one who never confirmed, one who left.
	mails := map[string]string{}
	for _, addr := range []string{"kept@example.org", "pending@example.org", "gone@example.org"} {
		if err := first.enrol(t, addr, "192.0.2.0/24"); err != nil {
			t.Fatal(err)
		}
		if first.drain(t) != 1 {
			t.Fatalf("no verification mail for %s", addr)
		}
		mails[addr] = first.sender.last(t).Body
	}
	for _, addr := range []string{"kept@example.org", "gone@example.org"} {
		if _, err := first.gate.Verify(ctx, tokenIn(t, mails[addr], "/verify/#t=")); err != nil {
			t.Fatal(err)
		}
	}
	if err := first.gate.Leave(ctx, "delete", tokenIn(t, mails["gone@example.org"], "/leave/#delete=")); err != nil {
		t.Fatal(err)
	}
	// The owner had finished setup with a passkey on the first server.
	if _, err := first.st.db.Exec(`INSERT INTO passkeys (id, name, cred, created) VALUES (x'01', 'phone', x'00', 1)`); err != nil {
		t.Fatal(err)
	}
	first.st.SetState(ctx, "setup_done", []byte("1"))
	recovery, _ := age.GenerateX25519Identity()
	if err := SetBackupKey(ctx, first.st, first.keys, first.now, recovery.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	before, err := first.st.Counts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.Verified != 1 || before.Unverified != 1 || before.Deleted != 1 {
		t.Fatalf("counts on the first server: %+v", before)
	}
	backup, err := MakeBackup(ctx, first.st, filepath.Join(first.dir, "keys"), first.dir, first.now)
	if err != nil {
		t.Fatal(err)
	}

	// The second server: its own new keys, an empty database, no passkey.
	second := newRig(t)
	second.now = first.now.Add(2 * time.Hour)
	requests := filepath.Join(second.dir, "requests")
	setup := &Setup{Store: second.st, Keys: second.keys, Owner: &Owner{Store: second.st, Keys: second.keys, RPID: "learn.example", Origin: "https://learn.example"}, CodeFile: filepath.Join(second.dir, "setup-code"), Requests: requests}
	other, _ := age.GenerateX25519Identity()
	if err := setup.Restore(ctx, backup, other.String(), false); err == nil {
		t.Fatal("a wrong recovery code was accepted")
	}
	if err := setup.Restore(ctx, backup[:len(backup)-9], recovery.String(), false); err == nil {
		t.Fatal("a cut-off backup was accepted")
	}
	if _, err := os.Lstat(filepath.Join(requests, "restore")); err == nil {
		t.Fatal("a refused restore still left a request for the root helper")
	}
	if err := setup.Restore(ctx, backup, recovery.String(), false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(requests, "restore"))
	if err != nil {
		t.Fatal(err)
	}

	// What the root helper does with the request: unpack the database and
	// the keys into place; the service then starts once with AfterRestore.
	second.st.Close()
	live := filepath.Join(second.dir, "live")
	os.MkdirAll(live, 0o700)
	if err := Unpack(raw, filepath.Join(live, "learn.db"), live); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadKeys(live)
	if err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(filepath.Join(live, "learn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := AfterRestore(ctx, st, keys, second.now); err != nil {
		t.Fatal(err)
	}

	after, err := st.Counts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	after.Queued, before.Queued = 0, 0
	if after != before {
		t.Fatalf("counts changed across the restore: before %+v, after %+v", before, after)
	}
	rows, err := st.db.Query(`SELECT enc, lookup FROM addresses`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for rows.Next() {
		var enc, lookup []byte
		rows.Scan(&enc, &lookup)
		a, err := keys.OpenEmail(enc, lookup)
		if err != nil {
			t.Fatalf("a restored address does not open: %v", err)
		}
		got[a] = true
	}
	rows.Close()
	if !got["kept@example.org"] || !got["pending@example.org"] || got["gone@example.org"] || len(got) != 2 {
		t.Fatalf("restored addresses: %v", got)
	}

	// The owner starts over: no passkey, setup not done, no backup key.
	var passkeys int
	st.db.QueryRow(`SELECT count(*) FROM passkeys`).Scan(&passkeys)
	owner := &Owner{Store: st, Keys: keys, RPID: "learn.example", Origin: "https://learn.example"}
	again := &Setup{Store: st, Keys: keys, Owner: owner, CodeFile: filepath.Join(live, "setup-code"), Requests: requests}
	if passkeys != 0 || again.Done(ctx) {
		t.Fatalf("after a restore %d passkeys are left, setup done = %v", passkeys, again.Done(ctx))
	}
	if v, ok, _ := st.GetState(ctx, "backup_recipient"); ok && len(v) > 0 {
		t.Fatal("the old backup key survived the restore")
	}
	if st.OwnerAddress(ctx) != "owner@example.org" {
		t.Fatalf("owner address after restore = %q", st.OwnerAddress(ctx))
	}

	// Links mailed by the first server still work on the second.
	gate := &Gate{Store: st, Keys: keys, Now: func() time.Time { return second.now }}
	if err := gate.Leave(ctx, "delete", tokenIn(t, mails["gone@example.org"], "/leave/#delete=")); err != ErrLink {
		t.Fatalf("a delete link that was already used worked again after the restore: %v", err)
	}
	if err := gate.Leave(ctx, "delete", tokenIn(t, mails["kept@example.org"], "/leave/#delete=")); err != nil {
		t.Fatalf("a delete link from an old mail fails after the restore: %v", err)
	}
	c, _ := st.Counts(ctx)
	if c.Verified != 0 || c.Deleted != 2 {
		t.Fatalf("counts after a delete on the second server: %+v", c)
	}
}
