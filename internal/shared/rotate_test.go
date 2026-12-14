// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package shared

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/securefile"
)

// rotationCluster is three members on the fake: siem-a runs the
// background jobs, siem-b is live, and siem-c is the one a test takes
// offline or removes.
type rotationCluster struct {
	t       *testing.T
	e       *testEnv
	a, b, c *testServer
	peers   peerList
	// cOffline is how long siem-c's heartbeat has been stopped, 0 while
	// it is live.
	cOffline time.Duration
}

func rotationImporters() []Importer {
	return []Importer{{Name: ImportUsers, MinLevel: LevelSharedUsers}, {Name: ImportDirectory, MinLevel: LevelSharedUsers},
		{Name: ImportSettings, MinLevel: LevelSharedSettings}}
}

func newRotationCluster(t *testing.T) *rotationCluster {
	t.Helper()
	rc := &rotationCluster{t: t, e: newEnv(t)}
	opts := func(key *ClusterKey) func(o *RuntimeOptions) {
		return func(o *RuntimeOptions) {
			o.Peers = rc.peers.get
			o.Importers = rotationImporters()
			if key != nil {
				o.KeyFile = writeKeyFile(t, key)
			}
		}
	}
	rc.a = rc.e.server("siem-a", opts(nil))
	rc.a.holds.Store(true)
	rc.a.step()
	rc.a.wantMode(ModeMember)
	k := rc.a.key()
	rc.b = rc.e.server("siem-b", opts(k))
	rc.c = rc.e.server("siem-c", opts(k))
	for range 2 {
		rc.b.step()
		rc.c.step()
		rc.a.step()
	}
	kr, _ := rc.a.rt.Keyring().Get()
	for _, id := range []string{"n_siem-a", "n_siem-b", "n_siem-c"} {
		if _, ok := kr.Members[id]; !ok {
			t.Fatalf("%s is not in the keyring: %+v", id, kr.Members)
		}
	}
	if !rc.a.rt.KeyRotation() {
		t.Fatal("key rotation is off at the level a new cluster starts at")
	}
	rc.heartbeats()
	return rc
}

func peerOf(s *testServer) Peer {
	st := s.rt.Status()
	return Peer{NodeID: s.rt.opts.Self.NodeID, Name: s.rt.opts.Self.Name, Live: true, LevelMax: LevelMax,
		KeyIDs: st.KeyIDs, ClusterKID: st.ClusterKID}
}

// heartbeats sets the peers from each server's status.
func (rc *rotationCluster) heartbeats() {
	c := peerOf(rc.c)
	if rc.cOffline > 0 {
		c.Live, c.SeenAgo = false, rc.cOffline
	}
	rc.peers.set(peerOf(rc.a), peerOf(rc.b), c)
}

// rotate runs a key rotation on siem-a while siem-b (and siem-c while it
// is live) run their loops and heartbeats.
func (rc *rotationCluster) rotate(o RotateOptions) (*RotateResult, error) {
	rc.t.Helper()
	o.Poll, o.MemberWait = time.Second, time.Minute
	type out struct {
		res *RotateResult
		err error
	}
	done := make(chan out, 1)
	go func() {
		res, err := rc.a.rt.RotateKey(context.Background(), o)
		done <- out{res, err}
	}()
	for range 500 {
		rc.b.step()
		if rc.cOffline == 0 {
			rc.c.step()
		}
		rc.heartbeats()
		select {
		case r := <-done:
			return r.res, r.err
		case <-time.After(5 * time.Millisecond):
		}
		if rc.e.clock.Waiting() > 0 {
			rc.e.clock.Advance(time.Second)
		}
	}
	rc.t.Fatal("the key rotation did not end")
	return nil, nil
}

// R1: a rotation hands the new key to every live member, makes it the one
// that signs, signs every shared document again and retires the old key;
// a member that was offline catches up from its copy when it is back.
func TestKeyRotation(t *testing.T) {
	rc := newRotationCluster(t)
	old := rc.a.key().ID()
	rc.cOffline = OfflineSkip + time.Minute
	rc.heartbeats()
	// siem-c's entry is as a version before post-quantum sealing wrote it:
	// its copy is sealed with X25519, which that version opens.
	if _, err := rc.a.rt.Keyring().Mutate(context.Background(), "test", func(b *KeyringBody) error {
		m := b.Members["n_siem-c"]
		m.NodePQPub = ""
		b.Members["n_siem-c"] = m
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var steps []string
	res, err := rc.rotate(RotateOptions{By: "admin", Reason: "rotate-key",
		Progress: func(step string, done, total int) { steps = append(steps, step) }})
	if err != nil {
		t.Fatal(err)
	}
	if res.From != old || res.KID == old || !slices.Equal(res.Skipped, []string{"siem-c"}) || res.Resigned == 0 {
		t.Fatalf("result = %+v", res)
	}
	if len(steps) != len(rotationSteps)+1 {
		t.Errorf("progress = %v", steps)
	}
	kr, _ := rc.a.rt.Keyring().Get()
	if kr.Active != res.KID || len(kr.Keys) != 1 || kr.Keys[0].KID != res.KID {
		t.Fatalf("keyring active %s, keys %+v", kr.Active, kr.Keys)
	}
	if n, _ := kr.Rotation(); n != nil {
		t.Errorf("the rotation is still in progress: %+v", n)
	}
	if kr.CatchUp == nil || kr.CatchUp.KID != res.KID || len(kr.CatchUp.Copies) != 3 {
		t.Fatalf("catch up = %+v", kr.CatchUp)
	}
	for id, want := range map[string]string{"n_siem-a": sealPrefixPQ, "n_siem-b": sealPrefixPQ, "n_siem-c": sealPrefix} {
		if c := kr.CatchUp.Copies[id]; !strings.HasPrefix(c.Sealed, want) {
			t.Errorf("%s's copy is sealed %.3s, want %s", id, c.Sealed, want)
		}
	}
	env, _ := clusterBody(t, rc.e)
	if macKID(env.MAC) != res.KID {
		t.Errorf("the cluster document is signed with %s", macKID(env.MAC))
	}
	rc.a.step()
	rc.b.step()
	for _, s := range []*testServer{rc.a, rc.b} {
		s.wantMode(ModeMember)
		if s.key().ID() != res.KID || slices.Contains(s.rt.Hub().Keys().IDs(), old) {
			t.Errorf("%s signs with %s and accepts %v", s.rt.opts.Self.Name, s.key().ID(), s.rt.Hub().Keys().IDs())
		}
		// The retired key still passes the cookie check while the
		// copies are kept.
		if s.rt.Hub().Keys().CookieKey(old) == nil {
			t.Errorf("%s no longer checks cookies made with the retired key", s.rt.opts.Self.Name)
		}
	}
	if st := rc.a.rt.Rotation(); !st.On || st.Active != res.KID || st.InProgress != nil || st.CatchUpUntil == "" {
		t.Errorf("rotation status = %+v", st)
	}

	// siem-c is back with only the old key.
	rc.cOffline = 0
	for range 3 {
		rc.c.step()
	}
	rc.c.wantMode(ModeMember)
	if rc.c.key().ID() != res.KID {
		t.Fatalf("siem-c signs with %s after catching up", rc.c.key().ID())
	}
	mustContain(t, "log", rc.c.logs.String(), "caught up with a rotation of the cluster key")
}

// R2: a removed server gets no copy of the new key: once the rotation is
// done its copy of the old key opens nothing, and it never adds itself
// back to the keyring.
func TestKeyRotationAfterRemove(t *testing.T) {
	rc := newRotationCluster(t)
	rc.cOffline = OfflineSkip + time.Minute
	rc.heartbeats()
	rec, err := rc.a.rt.RemoveMember(context.Background(), "n_siem-c", "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Name != "siem-c" || rec.Fingerprint == "" {
		t.Errorf("removed = %+v", rec)
	}
	res, err := rc.rotate(RotateOptions{By: "admin", Reason: "remove siem-c"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("skipped %v: a removed server is not waited for", res.Skipped)
	}
	if _, err := rc.a.rt.MarkRotated(context.Background(), res.KID, "n_siem-c"); err != nil {
		t.Fatal(err)
	}
	kr, _ := rc.a.rt.Keyring().Get()
	if _, ok := kr.CatchUp.Copies["n_siem-c"]; ok {
		t.Fatal("the removed server got a copy of the new key")
	}
	if rm := rc.a.rt.Removed(); len(rm) != 1 || !rm[0].Rotated {
		t.Errorf("removed list = %+v", rm)
	}

	rc.cOffline = 0
	for range 3 {
		rc.c.step()
	}
	rc.c.wantMode(ModeKeyMissing)
	if why := rc.c.rt.NotEligible(); why == "" {
		t.Error("the removed server may run the background jobs")
	}
	if slices.Contains(rc.c.rt.Hub().Keys().IDs(), res.KID) {
		t.Fatal("the removed server holds the new key")
	}
	kr, _ = rc.a.rt.Keyring().Get()
	if _, ok := kr.Members["n_siem-c"]; ok {
		t.Error("the removed server added itself back to the keyring")
	}

	// The last member cannot be removed.
	if _, err := rc.a.rt.RemoveMember(context.Background(), "n_siem-b", "", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := rc.a.rt.RemoveMember(context.Background(), "n_siem-a", "", "admin"); !errors.Is(err, ErrLastMember) {
		t.Errorf("removing the last member: %v", err)
	}
}

// R3: a resealer that fails stops the rotation before the old key is
// retired, so everything sealed with it still opens; asked again, the
// rotation goes on from where it stopped.
func TestKeyRotationResealerFails(t *testing.T) {
	rc := newRotationCluster(t)
	old := rc.a.key().ID()
	var fail atomic.Bool
	fail.Store(true)
	var runs atomic.Int32
	rs := func(context.Context) error {
		runs.Add(1)
		if fail.Load() {
			return errors.New("cannot reach OpenSearch")
		}
		return nil
	}
	res, err := rc.rotate(RotateOptions{By: "admin", Resealers: []Resealer{rs}})
	if err == nil {
		t.Fatal("the rotation finished although a resealer failed")
	}
	kr, _ := rc.a.rt.Keyring().Get()
	n, _ := kr.Rotation()
	if n == nil || n.Phase != PhaseResign || kr.Active != res.KID || !slices.Contains(kr.KIDs(), old) {
		t.Fatalf("keyring after the failure: active %s, keys %v, next %+v", kr.Active, kr.KIDs(), n)
	}
	if st := rc.a.rt.Rotation(); st.InProgress == nil || st.InProgress.Copies != nil {
		t.Errorf("status shows %+v", st.InProgress)
	}

	fail.Store(false)
	again, err := rc.rotate(RotateOptions{By: "admin", Resealers: []Resealer{rs}})
	if err != nil {
		t.Fatal(err)
	}
	if again.KID != res.KID || runs.Load() != 3 {
		t.Errorf("the second run rotated to %s (first %s), resealer ran %d times", again.KID, res.KID, runs.Load())
	}
	kr, _ = rc.a.rt.Keyring().Get()
	if slices.Contains(kr.KIDs(), old) {
		t.Error("the old key is still listed")
	}
}

// A copy of the new key is opened only with a proof made with the old
// key, and only by the member it was sealed to.
func TestKeyCopyProof(t *testing.T) {
	old, _ := NewClusterKey()
	k, _ := NewClusterKey()
	forger, _ := NewClusterKey()
	nk, _ := NewNodeKey()
	m := KeyringMember{Name: "siem-b", NodePub: nk.PublicText(), NodePQPub: nk.PQPublicText()}
	c, err := sealCopy(k, old, "n_siem-b", m, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.Sealed, sealPrefixPQ) {
		t.Errorf("copy sealed %.3s at the post-quantum level", c.Sealed)
	}
	// Below LevelPQSeal the copy is sealed with X25519, which it opens too.
	if below, err := sealCopy(k, old, "n_siem-b", m, false); err != nil || !strings.HasPrefix(below.Sealed, sealPrefix) {
		t.Errorf("copy below the level: %.3s, %v", below.Sealed, err)
	} else if got, err := openCopy(nk, "n_siem-b", k.ID(), below, old); err != nil || got.ID() != k.ID() {
		t.Errorf("open below the level = %v", err)
	}
	got, err := openCopy(nk, "n_siem-b", k.ID(), c, old)
	if err != nil || got.ID() != k.ID() {
		t.Fatalf("open = %v, %v", got, err)
	}
	if _, err := openCopy(nk, "n_siem-b", k.ID(), c, forger); err == nil {
		t.Error("opened a copy whose proof another key made")
	}
	forged, _ := sealCopy(forger, forger, "n_siem-b", m, true)
	if _, err := openCopy(nk, "n_siem-b", forger.ID(), forged, old); err == nil {
		t.Error("opened a copy of a key slipped in without the old key")
	}
	if _, err := openCopy(nk, "n_siem-c", k.ID(), c, nil); err == nil {
		t.Error("another member opened the copy")
	}
}

func TestReseal(t *testing.T) {
	old, _ := NewClusterKey()
	k, _ := NewClusterKey()
	sealed, err := old.SecretsKey().Seal("feeds.token", "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	keys := NewKeySet(k, old)
	again, err := Reseal(keys, "feeds.token", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if again == sealed {
		t.Fatal("the value was not sealed again")
	}
	if plain, err := k.SecretsKey().Open("feeds.token", again); err != nil || plain != "s3cret" {
		t.Fatalf("open with the new key = %q, %v", plain, err)
	}
	if same, err := Reseal(keys, "feeds.token", again); err != nil || same != again {
		t.Errorf("a value sealed with the active key changed: %v", err)
	}
	if empty, err := Reseal(keys, "feeds.token", ""); err != nil || empty != "" {
		t.Errorf("an empty value: %q, %v", empty, err)
	}
	if _, err := Reseal(NewKeySet(k), "feeds.token", sealed); err == nil {
		t.Error("resealed a value sealed with a key it does not have")
	}
	if _, err := Reseal(keys, "other.field", sealed); err == nil {
		t.Error("resealed a value under another field")
	}
}

// R4: a copy of the old key, such as a removed server's, cannot hand the
// members a key of its own once the rotation retired it: a catch-up offer
// is opened only with a key the member still accepts, though it keeps the
// retired one on disk.
func TestCatchUpRefusesARetiredKey(t *testing.T) {
	rc := newRotationCluster(t)
	old := rc.a.key()
	res, err := rc.rotate(RotateOptions{By: "admin", Reason: "rotate-key"})
	if err != nil {
		t.Fatal(err)
	}
	rc.b.step()
	if rc.b.key().ID() != res.KID {
		t.Fatalf("siem-b signs with %s", rc.b.key().ID())
	}

	// The holder of the old key offers siem-b a key of its own, with a
	// proof made with the old key, in a keyring that key signs.
	forged, _ := NewClusterKey()
	src := rc.e.os.Source(testIndex, KeyringDocID)
	raw, _ := json.Marshal(src)
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	var kr KeyringBody
	if err := json.Unmarshal([]byte(env.Body), &kr); err != nil {
		t.Fatal(err)
	}
	cp, err := sealCopy(forged, old, "n_siem-b", kr.Members["n_siem-b"], true)
	if err != nil {
		t.Fatal(err)
	}
	kr.CatchUp = &CatchUp{KID: forged.ID(), From: old.ID(), Copies: map[string]KeyCopy{"n_siem-b": cp},
		Until: rc.e.clock.Now().Add(time.Hour).Format(time.RFC3339Nano)}
	body, _ := json.Marshal(&kr)
	rc.e.putSigned(forged, KeyringDocID, env.Kind, env.Format, env.Rev+1, string(body), nil)

	for range 3 {
		rc.b.step()
	}
	if rc.b.key().ID() == forged.ID() || slices.Contains(rc.b.rt.Hub().Keys().IDs(), forged.ID()) {
		t.Fatal("siem-b took a key offered with the retired one")
	}
	keys, _ := rc.b.rt.readKeys()
	if keys.get(forged.ID()) != nil {
		t.Fatal("siem-b kept a key offered with the retired one")
	}
}

// R5: signing every document again with the new key leaves one no
// cluster key signed refused: a document planted in OpenSearch does not
// turn valid with a rotation.
func TestRotationDoesNotSignForgedDocuments(t *testing.T) {
	rc := newRotationCluster(t)
	env := &Envelope{Kind: "user", ID: "user:mallory", Format: 1, Rev: 99, UpdatedAt: "2026-10-12T09:00:00Z",
		UpdatedBy: By{User: "sam", Node: "siem-z"}, Body: `{"name":"mallory","role":"admin"}`, MAC: "m1:bogus:AAAA"}
	rc.e.os.Put(testIndex, env.ID, sourceOf(t, env, nil))

	res, err := rc.rotate(RotateOptions{By: "admin", Reason: "rotate-key"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rc.e.os.Source(testIndex, env.ID))
	var got Envelope
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.MAC != env.MAC {
		t.Fatalf("the planted document was signed again: %s", got.MAC)
	}
	if err := Verify(NewKeySet(rc.a.key()), env.ID, &got); err == nil {
		t.Fatal("the planted document verifies under the new key")
	}
	if res.Resigned == 0 {
		t.Error("nothing was signed again")
	}
	mustContain(t, "log", rc.a.logs.String(), "user:mallory")
}

// The resealers run a last time right before the old key is retired, so
// a value sealed with it after their first pass still opens afterwards.
func TestKeyRotationResealsBeforeRetiring(t *testing.T) {
	rc := newRotationCluster(t)
	var step atomic.Value
	var at []string
	rs := func(context.Context) error {
		at = append(at, step.Load().(string))
		return nil
	}
	_, err := rc.rotate(RotateOptions{By: "admin", Resealers: []Resealer{rs},
		Progress: func(s string, done, total int) { step.Store(s) }})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(at, []string{rotationSteps[3], rotationSteps[4]}) {
		t.Errorf("the resealers ran at %q", at)
	}
}

// A server removed during a rotation that had made it a copy may hold
// the new key: that rotation does not count as rotating it away, and a
// later one does.
func TestKeyRotationRemoveDuring(t *testing.T) {
	rc := newRotationCluster(t)
	ctx := context.Background()
	var fail atomic.Bool
	fail.Store(true)
	rs := func(context.Context) error {
		if fail.Load() {
			return errors.New("cannot reach OpenSearch")
		}
		return nil
	}
	// The rotation stops after every member, siem-c too, has the new key.
	first, err := rc.rotate(RotateOptions{By: "admin", Resealers: []Resealer{rs}})
	if err == nil {
		t.Fatal("the rotation finished although a resealer failed")
	}
	if !slices.Contains(rc.c.rt.Hub().Keys().IDs(), first.KID) {
		t.Fatal("siem-c did not pick up the new key")
	}
	rc.cOffline = OfflineSkip + time.Minute
	rc.heartbeats()
	rec, err := rc.a.rt.RemoveMember(ctx, "n_siem-c", "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if rec.During != first.KID {
		t.Errorf("removed = %+v", rec)
	}
	fail.Store(false)
	res, err := rc.rotate(RotateOptions{By: "admin", Resealers: []Resealer{rs}})
	if err != nil || res.KID != first.KID {
		t.Fatalf("finishing the rotation: %+v %v", res, err)
	}
	if err := rc.a.rt.MarkAllRotated(ctx, res.KID); err != nil {
		t.Fatal(err)
	}
	left, err := rc.a.rt.MarkRotated(ctx, res.KID, "n_siem-c")
	if err != nil || !slices.Equal(left, []string{"n_siem-c"}) {
		t.Fatalf("left %v %v", left, err)
	}
	if rm := rc.a.rt.Removed(); len(rm) != 1 || rm[0].Rotated {
		t.Fatalf("marked rotated by the rotation it may hold the key of: %+v", rm)
	}

	again, err := rc.rotate(RotateOptions{By: "admin", Resealers: []Resealer{rs}})
	if err != nil || again.KID == first.KID {
		t.Fatalf("the next rotation: %+v %v", again, err)
	}
	if left, err := rc.a.rt.MarkRotated(ctx, again.KID, "n_siem-c"); err != nil || len(left) != 0 {
		t.Fatalf("left %v %v", left, err)
	}
	if rm := rc.a.rt.Removed(); len(rm) != 1 || !rm[0].Rotated {
		t.Errorf("removed list = %+v", rm)
	}
}

// A cluster document signed with the key a rotation retired (often
// rotated away because it leaked) does not take a member back to that
// key, though the member still keeps it in its state folder.
func TestRetiredKeyDoesNotTakeTheClusterBack(t *testing.T) {
	rc := newRotationCluster(t)
	old := rc.a.key()
	res, err := rc.rotate(RotateOptions{By: "admin", Reason: "rotate-key"})
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := rc.a.rt.readKeys()
	if keys.get(old.ID()) == nil {
		t.Fatal("siem-a no longer keeps the old key; the test needs it")
	}
	raw, _ := json.Marshal(rc.e.os.Source(testIndex, ClusterDocID))
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	rc.e.putSigned(old, ClusterDocID, env.Kind, env.Format, env.Rev+1, env.Body, nil)

	for range 4 {
		rc.a.step()
	}
	if got := rc.a.key().ID(); got != res.KID {
		t.Errorf("siem-a signs with %s, not the new key %s", got, res.KID)
	}
	if m, why := rc.a.rt.Mode(); m != ModeKeyMissing {
		t.Errorf("mode %v (%s)", m, why)
	}
}

// A server restarted without its copy of the shared settings does not
// join a cluster document signed with a key a rotation it saw finish
// retired, though it keeps that key on disk.
func TestRestartRefusesARetiredKey(t *testing.T) {
	rc := newRotationCluster(t)
	old := rc.a.key()
	if _, err := rc.rotate(RotateOptions{By: "admin", Reason: "rotate-key"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rc.a.step()
	}
	if !rc.a.rt.isRetired(old.ID()) {
		t.Fatal("siem-a did not mark the old key retired")
	}
	if rc.a.rt.isRetired(rc.a.key().ID()) {
		t.Fatal("siem-a marked the key it signs with retired")
	}
	env, _ := clusterBody(t, rc.e)
	rc.e.putSigned(old, ClusterDocID, env.Kind, env.Format, env.Rev+1, env.Body, nil)

	if err := os.Remove(CachePath(rc.a.dir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	rt := NewRuntime(rc.a.rt.opts)
	rt.Use(rc.e.c, testPrefix, rc.a.master)
	rt.step(context.Background(), false)
	if m, why := rt.Mode(); m != ModeKeyMissing {
		t.Errorf("mode %v (%s)", m, why)
	}
	if k := rt.Hub().Keys().Active(); k != nil && k.ID() == old.ID() {
		t.Error("the restarted server signs with the retired key")
	}
}

// A keyring the server verified that lists a marked key unmarks it: a
// keyring forged with a key before its rotation cannot keep the new key
// marked for good.
func TestKeyringUnmarksAListedKey(t *testing.T) {
	rc := newRotationCluster(t)
	k := rc.a.key()
	p := retiredPath(rc.a.dir, k.ID())
	if err := securefile.MkdirPrivate(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteFile(p, nil); err != nil {
		t.Fatal(err)
	}
	rc.a.rt.mu.Lock()
	rc.a.rt.retiredSig = ""
	rc.a.rt.mu.Unlock()
	rc.a.step()
	if rc.a.rt.isRetired(k.ID()) {
		t.Fatal("the key the keyring lists is still marked retired")
	}
}

// A member restarted after a rotation starts from its cache.enc, which
// brings back only the active key: the key the rotation retired must
// still pass the session cookie check once it reads the keyring, or
// everyone signed in before the rotation is refused on that server.
func TestRestartAfterRotationKeepsCookieKey(t *testing.T) {
	rc := newRotationCluster(t)
	old := rc.a.key().ID()
	res, err := rc.rotate(RotateOptions{By: "admin", Reason: "rotate-key"})
	if err != nil {
		t.Fatal(err)
	}
	rc.b.step()
	if rc.b.rt.Hub().Keys().CookieKey(old) == nil {
		t.Fatal("siem-b does not check cookies made with the retired key before its restart")
	}
	if err := rc.b.rt.FlushCache(); err != nil {
		t.Fatal(err)
	}
	again := NewRuntime(RuntimeOptions{StateDir: rc.b.dir, Self: Self{NodeID: "n_siem-b", Name: "siem-b"},
		Clock: rc.e.clock, Importers: rotationImporters(), Log: rc.b.rt.log})
	again.Use(rc.e.c, testPrefix, rc.b.master)
	for range 3 {
		again.step(context.Background(), false)
	}
	if m, _ := again.Mode(); m != ModeMember {
		t.Fatalf("siem-b after its restart: %s", m)
	}
	ks := again.Hub().Keys()
	if ks.Active() == nil || ks.Active().ID() != res.KID {
		t.Fatalf("siem-b signs with %v after its restart", ks.Active())
	}
	if ks.CookieKey(old) == nil {
		t.Error("siem-b no longer checks cookies made with the retired key after its restart: everyone signed in before the rotation is refused there")
	}
}

// Once the catch-up copies are no longer kept, the key the rotation
// retired stops passing the session cookie check.
func TestRetiredCookieKeyLetGoAfterCatchUp(t *testing.T) {
	rc := newRotationCluster(t)
	old := rc.a.key().ID()
	if _, err := rc.rotate(RotateOptions{By: "admin", Reason: "rotate-key"}); err != nil {
		t.Fatal(err)
	}
	rc.b.step()
	if rc.b.rt.Hub().Keys().CookieKey(old) == nil {
		t.Fatal("the retired key does not pass the cookie check during catch-up")
	}
	rc.e.clock.Advance(CatchUpFor + time.Minute)
	rc.b.step()
	if rc.b.rt.Hub().Keys().CookieKey(old) != nil {
		t.Error("the retired key still passes the cookie check after the catch-up copies are dropped")
	}
}
