// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// GET /v1/lists: both lists, sorted, unique, lowercase hex, revoked a
// subset of issued, with the badge_list rule's complete flag; served while
// paused, limited per network, never with CORS.
func TestListsRoute(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	get := func(ip string) (int, string, BadgeLists) {
		t.Helper()
		w, _ := f.do("GET", "/v1/lists", nil, ip)
		var l BadgeLists
		if w.Code == 200 {
			dec := json.NewDecoder(strings.NewReader(w.Body.String()))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&l); err != nil {
				t.Fatalf("lists answer %s: %v", w.Body, err)
			}
		}
		if v := w.Header().Get("Access-Control-Allow-Origin"); v != "" {
			t.Fatalf("/v1/lists has CORS %q", v)
		}
		return w.Code, w.Body.String(), l
	}

	// Before any badge key: empty lists, not known to be complete.
	code, body, l := get("192.0.2.10")
	if code != 200 || body != `{"issued":[],"revoked":[],"complete":false}`+"\n" {
		t.Fatalf("empty lists: %d %s", code, body)
	}
	f.on("badge")
	if _, _, l = get("192.0.2.10"); !l.Complete || len(l.Issued) != 0 {
		t.Fatalf("first server: %+v", l)
	}

	// Badges inserted out of order come back sorted; revoked ones stay on
	// the issued list too.
	var want []string
	for _, b := range []byte{0xf0, 0x0a, 0x7c, 0xab} {
		h := strings.Repeat(hex.EncodeToString([]byte{b}), 32)
		raw, _ := hex.DecodeString(h)
		if _, err := f.st.db.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, raw, f.now.Unix()); err != nil {
			t.Fatal(err)
		}
		want = append(want, h)
	}
	if err := f.final.Revoke(ctx, want[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.final.Revoke(ctx, want[2]); err != nil {
		t.Fatal(err)
	}
	_, _, l = get("192.0.2.10")
	if strings.Join(l.Issued, ",") != strings.Join([]string{want[1], want[2], want[3], want[0]}, ",") {
		t.Fatalf("issued %v", l.Issued)
	}
	if strings.Join(l.Revoked, ",") != strings.Join([]string{want[2], want[0]}, ",") {
		t.Fatalf("revoked %v", l.Revoked)
	}

	// Served while paused.
	if err := f.st.SetState(ctx, "paused", []byte("by the owner")); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := get("192.0.2.10"); code != 200 {
		t.Fatalf("paused: %d %s", code, body)
	}

	// A restore: the same lists, not complete, once setup is done again
	// (until then only the setup page answers, so the workflow fails).
	if err := AfterRestore(ctx, f.st, f.keys, f.now); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := get("192.0.2.10"); code != 503 {
		t.Fatalf("before setup is done again: %d", code)
	}
	if err := f.st.SetState(ctx, "setup_done", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if code, body, l = get("192.0.2.10"); l.Complete || len(l.Issued) != 4 {
		t.Fatalf("after a restore: %d %s", code, body)
	}

	// No query; limited per network (30 an hour), other networks unaffected.
	if w, _ := f.do("GET", "/v1/lists?h=1", nil, "192.0.2.10"); w.Code != 400 {
		t.Fatalf("with a query: %d", w.Code)
	}
	for i := 0; i < 40; i++ {
		f.do("GET", "/v1/lists", nil, "203.0.113.5")
	}
	if code, _, _ := get("203.0.113.6"); code != 429 {
		t.Fatalf("41st request from one network: %d", code)
	}
	if code, _, _ := get("198.51.100.7"); code != 200 {
		t.Fatalf("another network: %d", code)
	}
}

// Past listsMax badges the route refuses rather than send an answer the
// workflow and the badge page would refuse anyway.
func TestListsCap(t *testing.T) {
	f := newFinalRig(t)
	tx, err := f.st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 32)
	for i := 0; i <= listsMax; i++ {
		b[0], b[1], b[2] = byte(i>>16), byte(i>>8), byte(i)
		if _, err := tx.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, 1)`, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if w, _ := f.do("GET", "/v1/lists", nil, "192.0.2.10"); w.Code != 503 {
		t.Fatalf("over the cap: %d", w.Code)
	}
	f.st.db.Exec(`DELETE FROM badges WHERE hash = ?`, b)
	if w, _ := f.do("GET", "/v1/lists", nil, "192.0.2.10"); w.Code != 200 || w.Body.Len() > 4<<20 {
		t.Fatalf("at the cap: %d, %d bytes", w.Code, w.Body.Len())
	}
}
