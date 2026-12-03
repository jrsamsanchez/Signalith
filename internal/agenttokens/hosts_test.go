// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package agenttokens

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
)

func TestHostKeyFormat(t *testing.T) {
	re := regexp.MustCompile(`^` + strings.TrimSuffix(strings.TrimPrefix(HostScannerPattern, `\b`), `\b`) + `$`)
	k, err := newHostKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k) != Length || !re.MatchString(k) || !IsHostKey(k) || IsToken(k) {
		t.Fatalf("bad key %q", k)
	}
	for _, bad := range []string{"", "sgh_", "sgl_" + k[4:], "sgh_" + strings.Repeat("A", 52), "sgh_" + strings.Repeat("a", 51)} {
		if IsHostKey(bad) {
			t.Errorf("%q is a key", bad)
		}
	}
}

// EnrolledShort finds a computer with a key by the short name of its
// longer one (ING-03).
func TestEnrolledShort(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	r := newReg(t, fake.URL, "n1")
	line, _, err := r.Create(ctx, "Servers", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"web-01", "Db-01.corp.example"} {
		if _, _, err := r.Enroll(ctx, line.ID, h, "10.0.0.5", ""); err != nil {
			t.Fatal(err)
		}
	}
	if !r.EnrolledShort("DB-01") || r.EnrolledShort("db") || r.EnrolledShort("web-01") || r.Enrolled("db-01") {
		t.Error("EnrolledShort")
	}
}

func TestEnrollCheckRevokeRelease(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	defer func(d time.Duration) { missCheck = d }(missCheck)
	missCheck = 0
	r := newReg(t, fake.URL, "n1")
	line, lineSecret, err := r.Create(ctx, "Web servers", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	k, key, err := r.Enroll(ctx, line.ID, "Web-01", "10.0.0.5", "")
	if err != nil {
		t.Fatal(err)
	}
	if k.Host != "web-01" || k.TokenID != line.ID || k.TokenName != "Web servers" || k.Status != StateActive || k.EnrolledFrom != "10.0.0.5" || !IsHostKey(key) {
		t.Fatalf("enrolled %+v %q", k, key)
	}
	// Only the fingerprint is stored.
	raw, _ := json.Marshal(fake.Source("tt_runtime", hostDocID("web-01")))
	if strings.Contains(string(raw), key[4:]) {
		t.Fatalf("stored: %s", raw)
	}
	id, res := r.Check(key)
	if res != Valid || id.ID != line.ID || id.Name != "Web servers" || id.Purpose != PurposeAgent || id.Host != "web-01" || id.HostKey != k.ID {
		t.Fatalf("check %+v %v", id, res)
	}
	if !r.Enrolled("WEB-01") || r.Enrolled("web-02") {
		t.Error("Enrolled")
	}
	if !r.Active(k.ID) {
		t.Error("key not active")
	}
	if l, ok := r.Lookup(k.ID); !ok || l.ID != line.ID || l.Host != "web-01" {
		t.Errorf("lookup %+v", l)
	}
	forged := key[:len(key)-1] + map[bool]string{true: "b", false: "a"}[key[len(key)-1] == 'a']
	if _, res := r.Check(forged); res != Unknown {
		t.Errorf("forged: %v", res)
	}
	// The line's token still works, and is still the line's.
	if id, res := r.Check(lineSecret); res != Valid || id.Host != "" {
		t.Fatalf("line %+v %v", id, res)
	}

	// The name has one key: no second one, from any server.
	_, _, err = r.Enroll(ctx, line.ID, "web-01", "10.0.0.9", "")
	wantCode(t, err, CodeHostEnrolled)
	r2 := newReg(t, fake.URL, "n2")
	if err := r2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, res := r2.Check(key); res != Valid {
		t.Fatalf("other server: %v", res)
	}
	_, _, err = r2.Enroll(ctx, line.ID, "web-01", "10.0.0.9", "")
	wantCode(t, err, CodeHostEnrolled)

	// Revoked: refused, and the name stays taken.
	var hooked []string
	r.OnRevoke(func(_ context.Context, id string) (int, error) {
		hooked = append(hooked, id)
		return 1, nil
	})
	rk, n, err := r.RevokeHost(ctx, "web-01", "sam")
	if err != nil || rk.Status != StateRevoked || rk.RevokedBy != "sam" || n != 1 || len(hooked) != 1 || hooked[0] != k.ID {
		t.Fatalf("revoke %+v %d %v %v", rk, n, err, hooked)
	}
	if _, res := r.Check(key); res != Revoked {
		t.Fatalf("after revoke: %v", res)
	}
	if r.Active(k.ID) {
		t.Error("active after revoke")
	}
	_, _, err = r.Enroll(ctx, line.ID, "web-01", "10.0.0.9", "")
	wantCode(t, err, CodeHostRevoked)
	if err := r2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, res := r2.Check(key); res != Revoked {
		t.Fatalf("other server after revoke: %v", res)
	}

	// Released: the key is unknown and the name enrolls again.
	if _, _, err := r.ReleaseHost(ctx, "web-01", "sam"); err != nil {
		t.Fatal(err)
	}
	if _, res := r.Check(key); res != Unknown || r.Enrolled("web-01") {
		t.Fatalf("after release: %v", res)
	}
	k2, key2, err := r.Enroll(ctx, line.ID, "web-01", "10.0.0.9", "")
	if err != nil || key2 == key || k2.ID == k.ID {
		t.Fatalf("enroll again: %+v %v", k2, err)
	}
	_, _, err = r.ReleaseHost(ctx, "nobody", "sam")
	wantCode(t, err, CodeNotFound)

	// Installed again with another line: holding its key, the computer
	// moves to the new line; without it, it is refused.
	line2, _, err := r.Create(ctx, "Web servers (new)", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = r.Enroll(ctx, line2.ID, "web-01", "", key)
	wantCode(t, err, CodeHostEnrolled)
	hooked = nil
	k3, key3, err := r.Enroll(ctx, line2.ID, "web-01", "", key2)
	if err != nil || k3.TokenID != line2.ID {
		t.Fatalf("moved: %+v %v", k3, err)
	}
	if _, res := r.Check(key2); res != Unknown {
		t.Errorf("old key after the move: %v", res)
	}
	if id, res := r.Check(key3); res != Valid || id.ID != line2.ID || len(hooked) != 1 || hooked[0] != k2.ID {
		t.Errorf("new key: %+v %v %v", id, res, hooked)
	}
	// Revoking line2 frees the name.
	if _, _, err := r.Revoke(ctx, line2.ID, "sam"); err != nil {
		t.Fatal(err)
	}
	k2, key2, err = r.Enroll(ctx, line.ID, "web-01", "", "")
	if err != nil {
		t.Fatal(err)
	}

	// Revoking the line cuts off its keys (they are deleted, see
	// TestRevokeLineFreesItsNames), and removes their osquery hosts.
	hooked = nil
	if _, _, err := r.Revoke(ctx, line.ID, "sam"); err != nil {
		t.Fatal(err)
	}
	if _, res := r.Check(key2); res != Unknown {
		t.Fatalf("after line revoke: %v", res)
	}
	if len(hooked) != 2 || hooked[0] != line.ID || hooked[1] != k2.ID {
		t.Errorf("line revoke hooks %v", hooked)
	}
	_, _, err = r.Enroll(ctx, line.ID, "web-02", "", "")
	wantCode(t, err, CodeRevoked)
}

func TestEnrollLoadsWithHosts(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	r := newReg(t, fake.URL, "n1")
	line, _, err := r.Create(ctx, "Agents", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"b", "a", "c"} {
		if _, _, err := r.Enroll(ctx, line.ID, h, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	r2 := newReg(t, fake.URL, "n2")
	if err := r2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	hosts := r2.Hosts()
	if len(hosts) != 3 || hosts[0].Host != "a" || hosts[2].Host != "c" {
		t.Fatalf("hosts %+v", hosts)
	}
	_, _, err = r2.Enroll(ctx, line.ID, "", "", "")
	wantCode(t, err, CodeNameInvalid)
}

// SEC-576-2: a server that has not read a key made on another server yet
// reads the keys again instead of refusing it, and a computer whose name
// was released enrolls again while showing its old key.
func TestHostKeyFromAnotherServer(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	defer func(d time.Duration) { missCheck = d }(missCheck)
	missCheck = 0
	a, b := newReg(t, fake.URL, "n1"), newReg(t, fake.URL, "n2")
	line, _, err := a.Create(ctx, "Agents", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Load(ctx); err != nil {
		t.Fatal(err)
	}
	_, key, err := a.Enroll(ctx, line.ID, "web-01", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if id, res := b.Check(key); res != Valid || id.Host != "web-01" {
		t.Fatalf("other server: %+v %v", id, res)
	}
	if _, res := b.Check("sgh_" + strings.Repeat("a", 52)); res != Unknown {
		t.Errorf("unknown key: %v", res)
	}
	if _, _, err := a.ReleaseHost(ctx, "web-01", "sam"); err != nil {
		t.Fatal(err)
	}
	if _, key2, err := b.Enroll(ctx, line.ID, "web-01", "", key); err != nil || key2 == key {
		t.Fatalf("enroll after release with the old key: %v", err)
	}
}

// ING-205: a key nobody made costs one small request (the watched
// document's version), not a read of every token and key, and within
// missCheck of the last look not even that.
func TestUnknownHostKeyCostsOneLook(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	defer func(d time.Duration) { missCheck = d }(missCheck)
	missCheck = 0
	a, b := newReg(t, fake.URL, "n1"), newReg(t, fake.URL, "n2")
	line, _, err := a.Create(ctx, "Agents", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Enroll(ctx, line.ID, "web-01", "", ""); err != nil {
		t.Fatal(err)
	}
	random := func() string {
		k, err := newHostKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	// The first look reads everything, as b has not seen the watched
	// document yet; the next ones only look at its version.
	if err := b.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, res := b.Check(random()); res != Unknown {
		t.Fatalf("first: %v", res)
	}
	fake.Requests()
	for range 5 {
		if _, res := b.Check(random()); res != Unknown {
			t.Fatalf("unknown key: %v", res)
		}
	}
	for _, req := range fake.Requests() {
		if !strings.Contains(req, "/_mget") {
			t.Errorf("unknown key made %s", req)
		}
	}
	// Within missCheck of a look: "try again", and nothing asked.
	missCheck = time.Hour
	if _, res := b.Check(random()); res != NotLoaded {
		t.Errorf("within missCheck: %v", res)
	}
	if reqs := fake.Requests(); len(reqs) != 0 {
		t.Errorf("within missCheck: %v", reqs)
	}
}

// ING-204: a server that read the keys a moment ago still finds a key
// made on another server since, and is never sure a key is unknown
// without looking after it was sent: it says "try again" instead.
func TestNewHostKeyRightAfterARead(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	defer func(d time.Duration) { missCheck = d }(missCheck)
	missCheck = 0
	a, b := newReg(t, fake.URL, "n1"), newReg(t, fake.URL, "n2")
	line, _, err := a.Create(ctx, "Agents", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	// b reads everything as Run does, just before the key is made.
	w, err := b.readWatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.loadSince(ctx, w); err != nil {
		t.Fatal(err)
	}
	if _, res := b.Check("sgh_" + strings.Repeat("b", 52)); res != Unknown {
		t.Fatalf("unknown key: %v", res)
	}
	_, key, err := a.Enroll(ctx, line.ID, "web-01", "", "")
	if err != nil {
		t.Fatal(err)
	}
	// Within missCheck of b's last look the key is not refused for good.
	missCheck = time.Hour
	if _, res := b.Check(key); res != NotLoaded {
		t.Fatalf("within missCheck: %v", res)
	}
	missCheck = 0
	if id, res := b.Check(key); res != Valid || id.Host != "web-01" {
		t.Fatalf("after a look: %+v %v", id, res)
	}
}

// ING-203: revoking a line deletes its computers' keys, so a line token
// that leaked cannot keep names taken, or fill MaxHosts, once revoked.
func TestRevokeLineFreesItsNames(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	a, b := newReg(t, fake.URL, "n1"), newReg(t, fake.URL, "n2")
	leaked, _, err := a.Create(ctx, "Leaked", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	good, _, err := a.Create(ctx, "Good", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Enroll(ctx, good.ID, "db-01", "", ""); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, h := range []string{"web-01", "web-02"} {
		_, k, err := a.Enroll(ctx, leaked.ID, h, "", "")
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	// One more, made on the other server.
	if _, _, err := b.Enroll(ctx, leaked.ID, "web-03", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Revoke(ctx, leaked.ID, "sam"); err != nil {
		t.Fatal(err)
	}
	if hosts := a.Hosts(); len(hosts) != 1 || hosts[0].Host != "db-01" {
		t.Fatalf("hosts after the line's revoke: %+v", hosts)
	}
	for _, h := range []string{"web-01", "web-02", "web-03"} {
		if fake.Source("tt_runtime", hostDocID(h)) != nil {
			t.Errorf("%s still stored", h)
		}
		if a.Enrolled(h) {
			t.Errorf("%s still taken", h)
		}
	}
	if _, res := a.Check(keys[0]); res != Unknown {
		t.Errorf("key of the revoked line: %v", res)
	}
	// The names are free for the good line, and other servers see it.
	if _, _, err := b.Enroll(ctx, good.ID, "web-01", "", ""); err != nil {
		t.Fatal(err)
	}
	// Revoking it again changes nothing.
	if _, _, err := a.Revoke(ctx, leaked.ID, "sam"); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if len(a.Hosts()) != 2 {
		t.Errorf("hosts %+v", a.Hosts())
	}
}

// Revoking a line removes only its active keys: a key an admin revoked by
// itself keeps its name taken, and a computer that moved to another line
// keeps its new key.
func TestRevokeLineKeepsRevokedAndMovedKeys(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	a, b := newReg(t, fake.URL, "n1"), newReg(t, fake.URL, "n2")
	leaked, _, err := a.Create(ctx, "Leaked", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	good, _, err := a.Create(ctx, "Good", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Enroll(ctx, leaked.ID, "blocked-01", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.RevokeHost(ctx, "blocked-01", "sam"); err != nil {
		t.Fatal(err)
	}
	_, old, err := a.Enroll(ctx, leaked.ID, "moved-01", "", "")
	if err != nil {
		t.Fatal(err)
	}
	// The computer moves to the good line on the other server.
	_, moved, err := b.Enroll(ctx, good.ID, "moved-01", "", old)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Revoke(ctx, leaked.ID, "sam"); err != nil {
		t.Fatal(err)
	}
	if fake.Source("tt_runtime", hostDocID("blocked-01")) == nil {
		t.Error("the key an admin revoked by itself was deleted with the line")
	}
	if _, _, err := b.Enroll(ctx, good.ID, "blocked-01", "", ""); err == nil {
		t.Error("the name an admin revoked became free when its line was revoked")
	}
	if fake.Source("tt_runtime", hostDocID("moved-01")) == nil {
		t.Fatal("the key of a computer that moved to another line was deleted")
	}
	if _, res := a.Check(moved); res == Unknown {
		t.Errorf("the moved computer's new key: %v", res)
	}
}

// A computer installed again lost its key: its new enrollment is
// refused, and noted on the key that holds the name, for the Endpoints
// page (INS3-09). The name is never released by it.
func TestNoteRefused(t *testing.T) {
	fake := ostest.New(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	r := newReg(t, fake.URL, "n1")
	r.Now = func() time.Time { return now }
	line, _, err := r.Create(ctx, "Web servers", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := r.Create(ctx, "Other servers", PurposeAgent, "sam")
	if err != nil {
		t.Fatal(err)
	}
	k, key, err := r.Enroll(ctx, line.ID, "web-01", "10.0.0.5", "")
	if err != nil {
		t.Fatal(err)
	}
	if k.Refused != nil {
		t.Fatalf("refused before any refusal: %+v", k.Refused)
	}
	_, _, err = r.Enroll(ctx, other.ID, "web-01", "10.0.0.9", "")
	wantCode(t, err, CodeHostEnrolled)
	if err := r.NoteRefused(ctx, "WEB-01", "10.0.0.9", other.ID); err != nil {
		t.Fatal(err)
	}
	h, _ := r.Host("web-01")
	if f := h.Refused; f == nil || !f.At.Equal(now) || f.From != "10.0.0.9" || f.TokenID != other.ID || f.TokenName != "Other servers" {
		t.Fatalf("refused %+v", h.Refused)
	}
	// The key still works and the name stays held.
	if _, res := r.Check(key); res != Valid || !r.Enrolled("web-01") {
		t.Fatalf("check %v", res)
	}
	// Another server reads it from OpenSearch.
	r2 := newReg(t, fake.URL, "n2")
	if err := r2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if h, _ := r2.Host("web-01"); h.Refused == nil || h.Refused.From != "10.0.0.9" {
		t.Fatalf("other server: %+v", h.Refused)
	}
	// The same refusal is written again only after refusedEvery.
	now = now.Add(time.Minute)
	if err := r.NoteRefused(ctx, "web-01", "10.0.0.9", other.ID); err != nil {
		t.Fatal(err)
	}
	if h, _ := r.Host("web-01"); !h.Refused.At.Equal(now.Add(-time.Minute)) {
		t.Fatalf("written again within refusedEvery: %v", h.Refused.At)
	}
	if err := r.NoteRefused(ctx, "web-01", "10.0.0.10", other.ID); err != nil {
		t.Fatal(err)
	}
	if h, _ := r.Host("web-01"); h.Refused.From != "10.0.0.10" || !h.Refused.At.Equal(now) {
		t.Fatalf("new address: %+v", h.Refused)
	}
	// The same computer, with its key, replaces it: the note goes.
	if k, _, err := r.Enroll(ctx, other.ID, "web-01", "10.0.0.5", key); err != nil || k.Refused != nil {
		t.Fatalf("replaced %+v %v", k, err)
	}
	// A name with no key, and a released one, are left alone.
	if err := r.NoteRefused(ctx, "web-02", "10.0.0.9", other.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ReleaseHost(ctx, "web-01", "sam"); err != nil {
		t.Fatal(err)
	}
	if err := r.NoteRefused(ctx, "web-01", "10.0.0.9", other.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Host("web-01"); ok || fake.Source("tt_runtime", hostDocID("web-01")) != nil {
		t.Fatal("a released name was written again")
	}
}
