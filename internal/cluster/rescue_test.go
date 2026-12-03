// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
	"github.com/jrsamsanchez/signalith/internal/retention"
)

// flag is a bool the test changes while leases read it.
type flag struct{ v atomic.Bool }

func (f *flag) set(v bool) { f.v.Store(v) }
func (f *flag) get() bool  { return f.v.Load() }

// rescuer makes n a standby that may stand in for a frozen holder: refused
// says whether OpenSearch refuses its writes, and gone whether Rescue
// says the holder is gone.
func rescuer(n *simNode) (refused, gone *flag) {
	refused, gone = &flag{}, &flag{}
	n.l.WritesRefused = refused.get
	n.l.Rescue = func(LeaseDoc) (bool, string) {
		if gone.get() {
			return true, ""
		}
		return false, "siem-a still answers at https://siem-a:8443"
	}
	return refused, gone
}

// The holder dies while OpenSearch refuses writes: once the lease has
// stood unchanged for the takeover time and Rescue says the holder is
// gone, a standby runs the disk guard in its place without touching the
// lease, its fence check passes, and the guard deletes. Once writes work
// again, it stops, and takes the lease over with a new epoch.
func TestStandbyRunsTheGuardForAGoneFrozenHolder(t *testing.T) {
	s := newSim(t)
	a, b := s.add("n_a", nil), s.add("n_b", nil)
	aGuard, bNormal, bGuard := &probe{}, &probe{}, &probe{}
	a.l.SetJobs([]Job{aGuard.job("retention", true)})
	b.l.SetJobs([]Job{bNormal.job("detections", false), bGuard.job("retention", true)})
	refused, gone := rescuer(b)
	s.run(time.Second)
	if !a.l.Holding() {
		t.Fatal("a does not hold the lease")
	}
	s.os.Block(true)
	refused.set(true)
	s.run(15 * time.Second)
	if !a.l.Frozen() {
		t.Fatalf("a not frozen: %+v", a.l.View())
	}
	// a crashes; b cannot tell yet that it is gone.
	a.paused = true
	s.run(time.Minute)
	if b.l.Rescuing() || b.l.Frozen() {
		t.Fatal("b stands in for a holder that answers")
	}
	if err := b.l.Check(context.Background()); err == nil {
		t.Fatal("b passes the fence check")
	}
	if v := b.l.View(); v.Unheard < time.Minute || v.RescueWhy == "" || v.Unchanged > 5*time.Second {
		t.Errorf("view %+v", v)
	}
	// Now Rescue says a is gone.
	gone.set(true)
	s.run(3 * time.Second)
	if !b.l.Rescuing() || !b.l.Frozen() || b.l.Holding() || b.l.Valid() || b.l.Epoch() != 0 {
		t.Fatalf("b does not stand in: %+v", b.l.View())
	}
	eventually(t, "b's guard", func() bool { _, r := bGuard.state(); return r == 1 })
	if st, _ := bNormal.state(); st != 0 {
		t.Error("b started a job that is not an emergency job")
	}
	if d := s.lease(); d.Holder != "n_a" || d.Epoch != 1 {
		t.Fatalf("the lease moved: %+v", d)
	}
	if err := b.l.Check(context.Background()); err != nil {
		t.Fatalf("fence check while standing in: %v", err)
	}
	mem, m, oldest, newest := guardFixture(t, b.l.Check)
	run, err := m.Run(context.Background(), retention.TriggerGuard, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, kept := mem.Index(oldest); kept || run.Deleted == 0 {
		t.Errorf("the guard did not delete the oldest day: %v", mem.Calls)
	}
	if _, _, kept := mem.Index(newest); !kept {
		t.Error("the guard deleted the newest day")
	}
	// It goes on as long as the lease stays unchanged.
	s.run(3 * time.Minute)
	if !b.l.Rescuing() {
		t.Fatal("the rescue stopped")
	}
	// Writes work again: b stops at once, then takes the lease over as
	// usual, after the takeover time and with a new epoch.
	s.os.Block(false)
	refused.set(false)
	s.run(3 * time.Second)
	if b.l.Rescuing() {
		t.Fatal("still standing in once writes work")
	}
	eventually(t, "b's guard to stop", func() bool { _, r := bGuard.state(); return r == 0 })
	if b.l.Holding() {
		t.Fatal("b took the lease without waiting the takeover time")
	}
	s.run(time.Minute)
	if d := s.lease(); d.Holder != "n_b" || d.Epoch != 2 || !b.l.Valid() {
		t.Fatalf("after writes came back: %+v", d)
	}
	eventually(t, "b's jobs", func() bool { _, n := bNormal.state(); _, g := bGuard.state(); return n == 1 && g == 1 })
}

// A standby stands in only after the lease stood unchanged for the
// takeover time, counted from the holder's last renewal it saw, however
// soon Rescue says the holder is gone.
func TestRescueWaitsTheTakeoverTime(t *testing.T) {
	s := newSim(t)
	a, b := s.add("n_a", nil), s.add("n_b", nil)
	refused, gone := rescuer(b)
	gone.set(true)
	s.run(25 * time.Second) // a renewed at 0, 10 and 20 seconds.
	s.os.Block(true)
	refused.set(true)
	a.paused = true
	s.run(20 * time.Second) // 45 seconds: 25 since the last renewal.
	if b.l.Rescuing() {
		t.Fatal("stood in before the takeover time")
	}
	s.run(10 * time.Second)
	if !b.l.Rescuing() {
		t.Fatalf("did not stand in after the takeover time: %+v", b.l.View())
	}
}

// A rescue stops when Rescue no longer says the holder is gone, and when
// this server cannot confirm the lease for the fence time (it stopped
// reading it): its fence check fails from then on.
func TestRescueStops(t *testing.T) {
	s := newSim(t)
	a, b := s.add("n_a", nil), s.add("n_b", nil)
	guard := &probe{}
	b.l.SetJobs([]Job{guard.job("retention", true)})
	refused, gone := rescuer(b)
	s.run(time.Second)
	s.os.Block(true)
	refused.set(true)
	a.paused = true
	gone.set(true)
	s.run(45 * time.Second)
	if !b.l.Rescuing() {
		t.Fatal("no rescue")
	}
	eventually(t, "the guard", func() bool { _, r := guard.state(); return r == 1 })
	gone.set(false)
	if err := b.l.Check(context.Background()); err == nil {
		t.Error("fence check passes once the holder answers again")
	}
	s.run(3 * time.Second)
	if b.l.Rescuing() || b.l.View().RescueWhy == "" {
		t.Fatalf("rescue goes on: %+v", b.l.View())
	}
	eventually(t, "the guard to stop", func() bool { _, r := guard.state(); return r == 0 })

	gone.set(true)
	s.run(3 * time.Second)
	if !b.l.Rescuing() {
		t.Fatal("no second rescue")
	}
	eventually(t, "the guard again", func() bool { st, r := guard.state(); return st == 2 && r == 1 })
	// b stops reading the lease (its loop hangs): the fence timer ends
	// the rescue.
	b.paused = true
	s.run(25 * time.Second)
	eventually(t, "the fence to stop the rescue", func() bool { return !b.l.Rescuing() })
	eventually(t, "the guard to stop again", func() bool { _, r := guard.state(); return r == 0 })
	if err := b.l.Check(context.Background()); err == nil {
		t.Error("fence check passes after the fence time")
	}
}

// A server that may not run the jobs, or whose files differ from the
// holder's, never stands in; nor does anyone while writes work.
func TestRescueNeedsAServerThatWouldTakeOver(t *testing.T) {
	s := newSim(t)
	a, b, c := s.add("n_a", nil), s.add("n_b", nil), s.add("n_c", nil)
	a.setFP(Fingerprints{Retention: "r1"})
	b.setFP(Fingerprints{Retention: "r2"})
	c.setFP(Fingerprints{Retention: "r1"})
	_, bGone := rescuer(b)
	cRefused, cGone := rescuer(c)
	bGone.set(true)
	cGone.set(true)
	c.l.Eligible = func() (bool, string) { return false, "detections.scheduler is off on this server" }
	s.run(time.Second)
	// Writes still work for b (its WritesRefused says no) and c may not
	// run the jobs.
	s.os.Block(true)
	cRefused.set(true)
	a.paused = true
	s.run(time.Minute)
	if b.l.Rescuing() || c.l.Rescuing() {
		t.Fatal("stood in")
	}
	if why := c.l.View().RescueWhy; why != "detections.scheduler is off on this server" {
		t.Errorf("c's why: %q", why)
	}
	// c may run them now, and its files are a's.
	c.l.Eligible = func() (bool, string) { return true, "" }
	s.run(3 * time.Second)
	if !c.l.Rescuing() {
		t.Fatalf("c does not stand in: %+v", c.l.View())
	}
	// b says writes are refused too, but its files differ.
	b.l.WritesRefused = func() bool { return true }
	s.run(3 * time.Second)
	if b.l.Rescuing() || !strings.Contains(b.l.View().RescueWhy, "differ") {
		t.Errorf("b: %+v", b.l.View())
	}
}

// A frozen holder whose lease ran out here (OpenSearch did not answer a
// confirming read in time) does not take it back while writes are
// refused, but runs the disk guard again, without the lease, once the
// lease stood unchanged for the takeover time.
func TestLapsedFrozenHolderRunsTheGuardAgain(t *testing.T) {
	s := newSim(t)
	a := s.add("n_a", nil)
	guard := &probe{}
	a.l.SetJobs([]Job{guard.job("retention", true)})
	refused, gone := rescuer(a)
	gone.set(true)
	s.run(time.Second)
	s.os.Block(true)
	refused.set(true)
	s.run(15 * time.Second)
	if !a.l.Frozen() || !a.l.Holding() {
		t.Fatal("not frozen")
	}
	// Its loop hangs past the fence time: the lease runs out here.
	a.paused = true
	s.run(25 * time.Second)
	eventually(t, "the lease to run out", func() bool { return !a.l.Holding() })
	a.paused = false
	a.next = s.clock.Mono()
	s.run(10 * time.Second)
	if a.l.Holding() || a.l.Rescuing() {
		t.Fatalf("too soon: %+v", a.l.View())
	}
	s.run(30 * time.Second)
	if a.l.Holding() || a.l.Valid() || !a.l.Rescuing() {
		t.Fatalf("no rescue: %+v", a.l.View())
	}
	eventually(t, "the guard", func() bool { st, r := guard.state(); return st == 2 && r == 1 })
	if d := s.lease(); d.Holder != "n_a" || d.Epoch != 1 {
		t.Fatalf("lease %+v", d)
	}
	// Writes work again: it takes the lease with a new epoch.
	s.os.Block(false)
	refused.set(false)
	s.run(time.Minute)
	if d := s.lease(); d.Holder != "n_a" || d.Epoch != 2 || !a.l.Valid() || a.l.Rescuing() {
		t.Fatalf("after writes came back: %+v", d)
	}
}

// rescueNode is a node, not started, whose other servers are members:
// enough for mayRescue and the probes.
func rescueNode(t *testing.T, id string, probe func(context.Context, string, string) error) (*Node, *ostest.Clock) {
	t.Helper()
	clock := ostest.NewClock(time.Now())
	n := &Node{local: &Local{Identity: Identity{NodeID: id, Name: "siem-" + strings.TrimPrefix(id, "n_")}, BootID: "boot2", LastBoot: "boot1"},
		clock: clock, timing: DefaultTiming, members: map[string]*member{}, wake: make(chan struct{}, 1), leaseWake: make(chan struct{}, 1),
		settings: Settings{Eligible: true, Probe: probe}, hb: heartbeatState{checked: true}, writesRefused: true,
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	n.lease = &Lease{Clock: clock, Timing: DefaultTiming}
	return n, clock
}

func (n *Node) addMember(id, url string, eligible bool) {
	n.members[id] = &member{hb: Heartbeat{NodeID: id, Name: "siem-" + strings.TrimPrefix(id, "n_"), NodeURL: url, State: StateReady, LeaderEligible: eligible}}
}

// probeAll runs one round of probes, as the node loop does.
func probeAll(t *testing.T, n *Node) {
	t.Helper()
	n.mu.Lock()
	n.probeNext = 0
	n.mu.Unlock()
	n.maybeProbe(context.Background())
	eventually(t, "the probes", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return !n.probing
	})
}

// Of the servers that would take the jobs over, the one with the lowest
// node id whose holder has not answered at its address for the takeover
// time stands in; a server that answers, or whose address is not known,
// keeps the others from it.
func TestMayRescue(t *testing.T) {
	var mu sync.Mutex
	down := map[string]bool{}
	probe := func(_ context.Context, _, url string) error {
		mu.Lock()
		defer mu.Unlock()
		if down[url] {
			return errors.New("connection refused")
		}
		return nil
	}
	setDown := func(url string, v bool) {
		mu.Lock()
		down[url] = v
		mu.Unlock()
	}
	holder := LeaseDoc{Holder: "n_h", HolderName: "siem-h", HolderBoot: "hb1", Epoch: 4}
	n, clock := rescueNode(t, "n_m", probe)
	n.addMember("n_h", "https://h:8443", true)
	n.addMember("n_b", "https://b:8443", true) // lower id: up
	n.addMember("n_z", "https://z:8443", true) // higher id: ignored
	n.addMember("n_c", "", false)              // lower id, may not run the jobs: ignored
	n.addMember("n_d", "https://d:8443", true) // lower id, files differ: ignored
	n.members["n_d"].hb.CannotTakeOver = "its retention policies differ from siem-h's"

	probeAll(t, n)
	if ok, why := n.mayRescue(holder); ok || !strings.Contains(why, "still answers at https://h:8443") {
		t.Fatalf("holder answers: %v %q", ok, why)
	}
	setDown("https://h:8443", true)
	probeAll(t, n)
	clock.Advance(20 * time.Second)
	probeAll(t, n)
	if ok, why := n.mayRescue(holder); ok || !strings.Contains(why, "long enough") {
		t.Fatalf("silent for 20 seconds: %v %q", ok, why)
	}
	clock.Advance(15 * time.Second)
	probeAll(t, n)
	if ok, why := n.mayRescue(holder); ok || why != "siem-b stands in for siem-h" {
		t.Fatalf("lower id up: %v %q", ok, why)
	}
	g := n.guardViewLocked(LeaseView{Found: true, Doc: holder, Unheard: time.Minute, RescueWhy: "siem-b stands in for siem-h"})
	if !g.Silent || g.Answers || g.Unheard != time.Minute {
		t.Errorf("guard view %+v", g)
	}
	setDown("https://b:8443", true)
	probeAll(t, n)
	clock.Advance(31 * time.Second)
	probeAll(t, n)
	if ok, why := n.mayRescue(holder); !ok {
		t.Fatalf("lower ids gone: %q", why)
	}
	// The holder answers again.
	setDown("https://h:8443", false)
	probeAll(t, n)
	if ok, _ := n.mayRescue(holder); ok {
		t.Fatal("holder answers again")
	}
	// Writes work again: what the probes found is forgotten.
	n.writesRefused = false
	n.maybeProbe(context.Background())
	if m := n.members["n_b"]; m.probed || m.silent {
		t.Errorf("probe state kept: %+v", m)
	}
}

func TestMayRescueWithoutAnAddressOrAProbe(t *testing.T) {
	holder := LeaseDoc{Holder: "n_h", HolderName: "siem-h", HolderBoot: "hb1"}
	n, _ := rescueNode(t, "n_m", func(context.Context, string, string) error { return nil })
	n.addMember("n_h", "", true)
	if ok, why := n.mayRescue(holder); ok || !strings.Contains(why, "server.node_url") {
		t.Errorf("no address: %v %q", ok, why)
	}
	n.settings.Probe = nil
	if ok, why := n.mayRescue(holder); ok || !strings.Contains(why, "cannot tell") {
		t.Errorf("no probe: %v %q", ok, why)
	}
	// This server's own previous process held it: it is gone.
	if ok, why := n.mayRescue(LeaseDoc{Holder: "n_m", HolderBoot: "boot1"}); !ok {
		t.Errorf("own previous process: %q", why)
	}
	if ok, why := n.mayRescue(LeaseDoc{Holder: "n_m", HolderBoot: "boot2"}); !ok {
		t.Errorf("own lease: %q", why)
	}
	if ok, _ := n.mayRescue(LeaseDoc{Holder: "n_m", HolderBoot: "other"}); ok {
		t.Error("another process of this server")
	}
	n.settings.Eligible = false
	if ok, _ := n.mayRescue(LeaseDoc{Holder: "n_m", HolderBoot: "boot1"}); ok {
		t.Error("a server that may not run the jobs")
	}
}

// The full disk warning says when the holder has not been heard from, and
// who runs the guard in its place, or why this server does not.
func TestFullDiskWarningForAHolderNotHeardFrom(t *testing.T) {
	jobs := JobsStatus{Holder: "n_a", HolderName: "siem-a"}
	// Heard from lately, or it answers at its address: as before.
	for _, g := range []guardView{{}, {Unheard: 2 * time.Minute, Answers: true}, {Mine: true}} {
		if text, _ := fullDiskWarning(jobs, g); !strings.Contains(text, "siem-a keeps only the retention disk guard running") {
			t.Errorf("%+v: %q", g, text)
		}
	}
	text, banner := fullDiskWarning(jobs, guardView{Unheard: 95 * time.Second, Silent: true, SelfName: "siem-b", Why: "siem-c stands in for siem-a"})
	for _, want := range []string{"has not been heard from for 95 seconds", "does not answer at its address", "siem-b does not, because siem-c stands in for siem-a"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q: %q", want, text)
		}
	}
	if strings.Contains(text, "siem-a keeps only") || !strings.Contains(banner, "siem-a, which runs the disk guard, has not been heard from for 95 seconds") {
		t.Errorf("text %q banner %q", text, banner)
	}
	text, _ = fullDiskWarning(jobs, guardView{Rescuing: true, Unheard: 3 * time.Minute, SelfName: "siem-b"})
	if !strings.Contains(text, "has not been heard from for 3 minutes and seems to have stopped, so siem-b runs the retention disk guard in its place") {
		t.Errorf("rescuing: %q", text)
	}
	// Standing in, but holding off: the warning says so and why.
	text, banner = fullDiskWarning(jobs, guardView{Rescuing: true, Unheard: 6 * time.Minute, SelfName: "siem-b", Held: "x went away 1m0s ago without it deleting it"})
	if !strings.Contains(text, "siem-b stands in for it, but deletes nothing for now: x went away") || !strings.Contains(banner, "deletes nothing for now") {
		t.Errorf("held: %q %q", text, banner)
	}
}

// TestHTTPProbe: only the server meant, saying so, answers. Only nothing
// listening and a server that accepts connections but never answers
// count as gone; another server behind the same address (a load
// balancer), a Signalith that does not say which server it is, a
// certificate the prober cannot verify, and anything a front may answer
// while the server runs (a reverse proxy's 502 or 503, a sign-in prompt,
// a 404, a page) say nothing either way (STO3-03).
func TestHTTPProbe(t *testing.T) {
	var hang atomic.Bool
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			<-release
			return
		}
		node := r.URL.Query().Get(ProbeNodeParam)
		switch {
		case r.URL.Path != "/livez":
			http.NotFound(w, r)
		case node == "n_a":
			w.Header().Set(ProbeNodeHeader, "n_a")
			_, _ = w.Write([]byte(`{"live":true,"node":true}` + "\n"))
		case node == "n_liar":
			// Says it is another server, without 421.
			w.Header().Set(ProbeNodeHeader, "n_a")
			_, _ = w.Write([]byte(`{"live":true,"node":true}` + "\n"))
		case node == "n_old":
			_, _ = w.Write([]byte(`{"live":true}` + "\n"))
		case node == "n_502":
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		case node == "n_503":
			http.Error(w, "no healthy upstream", http.StatusServiceUnavailable)
		case node == "n_redirect":
			http.Redirect(w, r, "https://example.invalid/livez", http.StatusMovedPermanently)
		case node == "n_401":
			w.Header().Set("WWW-Authenticate", `Basic realm="front"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
		case node == "n_403":
			http.Error(w, "Forbidden", http.StatusForbidden)
		case node == "n_404":
			http.NotFound(w, r)
		case node == "n_page":
			_, _ = w.Write([]byte("<html>maintenance</html>"))
		default:
			w.WriteHeader(ProbeOtherNode)
		}
	}))
	defer srv.Close()
	defer close(release)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	probe := HTTPProbe(func() *x509.CertPool { return pool })
	ctx := func() context.Context {
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		t.Cleanup(cancel)
		return c
	}
	if err := probe(ctx(), "n_a", srv.URL); err != nil {
		t.Errorf("the server meant: %v", err)
	}
	if err := probe(ctx(), "n_redirect", srv.URL); !errors.Is(err, ErrProbeUnsure) || !strings.Contains(err.Error(), "redirects") {
		t.Errorf("an address that redirects: %v", err)
	}
	if err := probe(ctx(), "n_old", srv.URL); !errors.Is(err, ErrProbeUnsure) {
		t.Errorf("an older server: %v", err)
	}
	for _, id := range []string{"n_b", "n_liar"} {
		if err := probe(ctx(), id, srv.URL); !errors.Is(err, ErrProbeOtherNode) {
			t.Errorf("another server behind the address (%s): %v", id, err)
		}
	}
	for _, id := range []string{"n_502", "n_503", "n_401", "n_403", "n_404", "n_page"} {
		if err := probe(ctx(), id, srv.URL); !errors.Is(err, ErrProbeUnsure) {
			t.Errorf("%s does not count as unsure: %v", id, err)
		}
	}
	if err := HTTPProbe(nil)(ctx(), "n_a", srv.URL); !errors.Is(err, ErrProbeUnsure) {
		t.Errorf("a certificate this server cannot verify: %v", err)
	}
	// Something alive that answers the TLS hello other than with a reply:
	// plain HTTP on the port, a TLS version it refuses, a demand for a
	// client certificate.
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	if err := probe(ctx(), "n_a", strings.Replace(plain.URL, "http://", "https://", 1)); !errors.Is(err, ErrProbeUnsure) {
		t.Errorf("plain HTTP on the port: %v", err)
	}
	for name, cfg := range map[string]func(*tls.Config){
		"old TLS only":       func(c *tls.Config) { c.MaxVersion = tls.VersionTLS11 },
		"client certificate": func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert },
	} {
		front := httptest.NewUnstartedServer(http.NotFoundHandler())
		front.TLS = &tls.Config{}
		cfg(front.TLS)
		front.StartTLS()
		fpool := x509.NewCertPool()
		fpool.AddCert(front.Certificate())
		if err := HTTPProbe(func() *x509.CertPool { return fpool })(ctx(), "n_a", front.URL); !errors.Is(err, ErrProbeUnsure) {
			t.Errorf("%s: %v", name, err)
		}
		front.Close()
	}
	// Something that accepts the connection and closes it at once.
	closer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	go func() {
		for {
			c, err := closer.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if err := probe(ctx(), "n_a", "https://"+closer.Addr().String()); !errors.Is(err, ErrProbeUnsure) {
		t.Errorf("closed after accept: %v", err)
	}
	if err := probe(ctx(), "n_a", "not a url"); err == nil {
		t.Error("bad address")
	}
	hang.Store(true)
	short, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := probe(short, "n_a", srv.URL); err == nil || probeUnsure(err) {
		t.Errorf("a server that never answers: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if err := probe(ctx(), "n_a", "https://"+addr); err == nil || probeUnsure(err) {
		t.Errorf("closed port: %v", err)
	}
}

// probeScript is a probe that answers each call for the holder with the
// next of answers (the last one repeating), and nil for the others.
type probeScript struct {
	mu      sync.Mutex
	answers []error
	calls   int
}

func (p *probeScript) probe(_ context.Context, id, _ string) error {
	if id != "n_h" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	i := min(p.calls, len(p.answers)-1)
	p.calls++
	return p.answers[i]
}

// rescueWindow probes every 5 seconds for two takeover times, as the
// node loop does, and reports whether n would stand in for the holder at
// any point, with the last reason.
func rescueWindow(t *testing.T, n *Node, clock *ostest.Clock, holder LeaseDoc) (bool, string) {
	t.Helper()
	var why string
	for range 2 * int(DefaultTiming.Takeover/probeEvery) {
		probeAll(t, n)
		var ok bool
		if ok, why = n.mayRescue(holder); ok {
			return true, why
		}
		clock.Advance(probeEvery)
	}
	return false, why
}

var (
	errOther   = fmt.Errorf("%w (https://lb:8443)", ErrProbeOtherNode)
	errRefused = errors.New("connection refused")
	errProxy   = fmt.Errorf("%w (https://lb:8443 answers 502 Bad Gateway, not as the server meant)", ErrProbeUnsure)
)

// A holder probed through an address it shares with other servers (a
// load balancer) is never stood in for: while it runs, the answers mix
// its own and other servers'; once it stops, only other servers or the
// balancer's 502 answer. Either way the reason and a warning say that
// server.node_url must be each server's own address (STO3-03).
func TestNoRescueThroughASharedAddress(t *testing.T) {
	holder := LeaseDoc{Holder: "n_h", HolderName: "siem-h", HolderBoot: "hb1", Epoch: 4}
	for name, answers := range map[string][]error{
		"live holder, mixed":           {nil, errOther, errOther, nil, errOther, errOther, errOther, errOther, errOther, errOther, errOther, errOther, errOther, nil},
		"only other servers":           {errOther},
		"dead holder, 502 and others":  {errProxy, errOther, errProxy, errProxy, errOther},
		"dead holder, refused, others": {errRefused, errRefused, errOther, errRefused, errRefused, errRefused, errOther},
	} {
		t.Run(name, func(t *testing.T) {
			p := &probeScript{answers: answers}
			n, clock := rescueNode(t, "n_m", p.probe)
			var logged strings.Builder
			n.log = slog.New(slog.NewTextHandler(&logged, nil))
			n.addMember("n_h", "https://lb:8443", true)
			if ok, _ := rescueWindow(t, n, clock, holder); ok {
				t.Fatal("stands in for a holder probed through a shared address")
			}
			_, why := n.mayRescue(holder)
			n.mu.Lock()
			w := n.sharedURLWarningsLocked()
			n.mu.Unlock()
			if !strings.Contains(why, "own address") {
				t.Errorf("reason %q", why)
			}
			if len(w) != 1 || !strings.Contains(w[0].Text, "siem-h") || !strings.Contains(w[0].Text, "own address") {
				t.Errorf("warnings %+v", w)
			}
			if c := strings.Count(logged.String(), "another server answers"); c != 1 {
				t.Errorf("logged %d times: %s", c, logged.String())
			}
		})
	}
}

// A holder whose own address does not answer at all for the takeover time
// is gone; one that answers as itself even once in the window is not, nor
// one for which something in front answers (a reverse proxy's 502 or 503,
// a sign-in prompt, a 404), nor one reached over plain http:// (STO3-03).
func TestRescueByProbeAnswers(t *testing.T) {
	holder := LeaseDoc{Holder: "n_h", HolderName: "siem-h", HolderBoot: "hb1", Epoch: 4}
	timeout := fmt.Errorf("probe: %w", context.DeadlineExceeded)
	for name, c := range map[string]struct {
		answers []error
		rescue  bool
	}{
		"proxy 502":                {[]error{errProxy}, false},
		"front asks to sign in":    {[]error{fmt.Errorf("%w (https://h:8443 answers 401 Unauthorized, not as the server meant)", ErrProbeUnsure)}, false},
		"timeouts":                 {[]error{timeout}, true},
		"refused":                  {[]error{errRefused}, true},
		"answers within window":    {[]error{errRefused, errRefused, errRefused, errRefused, errRefused, nil, errRefused, errRefused, errRefused, errRefused, errRefused, nil}, false},
		"older server, unsure":     {[]error{fmt.Errorf("%w (https://h:8443)", ErrProbeUnsure)}, false},
		"unsure breaks the window": {[]error{errRefused, errRefused, errRefused, fmt.Errorf("%w", ErrProbeUnsure), errRefused, errRefused, errRefused, errRefused, errRefused, ErrProbeUnsure, errRefused}, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := &probeScript{answers: c.answers}
			n, clock := rescueNode(t, "n_m", p.probe)
			n.addMember("n_h", "https://h:8443", true)
			if ok, why := rescueWindow(t, n, clock, holder); ok != c.rescue {
				t.Fatalf("rescue %v, want %v: %q", ok, c.rescue, why)
			}
			n.mu.Lock()
			w := n.sharedURLWarningsLocked()
			n.mu.Unlock()
			if len(w) != 0 {
				t.Errorf("warnings %+v", w)
			}
		})
	}
}

// A holder reached over plain http:// is never stood in for, however long
// it does not answer: anyone on the path could drop the probes (STO3-03).
func TestNoRescueOverPlainHTTP(t *testing.T) {
	holder := LeaseDoc{Holder: "n_h", HolderName: "siem-h", HolderBoot: "hb1", Epoch: 4}
	p := &probeScript{answers: []error{errRefused}}
	n, clock := rescueNode(t, "n_m", p.probe)
	n.addMember("n_h", "HTTP://h:8080", true)
	ok, why := rescueWindow(t, n, clock, holder)
	if ok || !strings.Contains(why, "plain http://") || !strings.Contains(why, "https://") {
		t.Fatalf("rescue %v: %q", ok, why)
	}
	if !PlainNodeURL("http://h") || PlainNodeURL("https://h") || PlainNodeURL("") {
		t.Error("PlainNodeURL")
	}
}

// probeRescue wires n's Rescue to a real mayRescue fed by probes of a's
// address: refused while aDown, answered as a otherwise.
func probeRescue(t *testing.T, s *sim, n *simNode, id string, aDown *flag) {
	t.Helper()
	node := &Node{local: &Local{Identity: Identity{NodeID: id, Name: "siem-" + strings.TrimPrefix(id, "n_")}, BootID: "b_" + id},
		clock: s.clock, timing: DefaultTiming, members: map[string]*member{}, wake: make(chan struct{}, 1), leaseWake: make(chan struct{}, 1),
		hb: heartbeatState{checked: true}, writesRefused: true, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	probe := func(_ context.Context, target, _ string) error {
		if target == "n_a" && aDown.get() {
			return errRefused
		}
		return nil
	}
	node.settings = Settings{Eligible: true, Probe: probe}
	node.lease = &Lease{Clock: s.clock, Timing: DefaultTiming}
	node.addMember("n_a", "https://siem-a:8443", true)
	n.l.Rescue = func(doc LeaseDoc) (bool, string) {
		node.probeRound(context.Background(), probe, map[string]string{"n_a": "https://siem-a:8443"}, s.clock.Mono())
		return node.mayRescue(doc)
	}
}

// With the probe deciding, a holder whose lease lapsed while it was gone
// stays without it: once it answers again, the standby stops standing in,
// the lapsed holder does not hold a valid lease again,
// the lease document is untouched, and the lease is only taken again,
// once writes work, with a new epoch (STO3-03, #499).
func TestLapsedLeaseStaysLostUnderTheProbe(t *testing.T) {
	s := newSim(t)
	a, b := s.add("n_a", nil), s.add("n_b", nil)
	aGuard, bGuard := &probe{}, &probe{}
	a.l.SetJobs([]Job{aGuard.job("retention", true)})
	b.l.SetJobs([]Job{bGuard.job("retention", true)})
	refused := &flag{}
	aDown := &flag{}
	a.l.WritesRefused, b.l.WritesRefused = refused.get, refused.get
	probeRescue(t, s, b, "n_b", aDown)
	s.run(time.Second)
	if !a.l.Holding() {
		t.Fatal("a does not hold the lease")
	}
	s.os.Block(true)
	refused.set(true)
	s.run(15 * time.Second)
	// a stops answering; its lease runs out.
	a.paused = true
	aDown.set(true)
	s.run(2 * time.Minute)
	if !b.l.Rescuing() || b.l.Holding() || b.l.Valid() {
		t.Fatalf("b does not stand in: %+v", b.l.View())
	}
	if d := s.lease(); d.Holder != "n_a" || d.Epoch != 1 {
		t.Fatalf("the lease moved: %+v", d)
	}
	// a comes back and answers: b stops; a's lapsed lease stays lost.
	aDown.set(false)
	a.paused = false
	a.next = s.clock.Mono()
	s.run(20 * time.Second)
	if b.l.Rescuing() {
		t.Fatal("b still stands in for a holder that answers")
	}
	if a.l.Holding() || a.l.Valid() {
		t.Fatalf("a regained a lapsed lease: %+v", a.l.View())
	}
	if d := s.lease(); d.Holder != "n_a" || d.Epoch != 1 {
		t.Fatalf("the lease moved while writes are refused: %+v", d)
	}
	// Writes work again: the lease is taken with a new epoch.
	s.os.Block(false)
	refused.set(false)
	s.run(2 * time.Minute)
	d := s.lease()
	if d.Epoch != 2 {
		t.Fatalf("after writes came back: %+v", d)
	}
	holder := map[string]*simNode{"n_a": a, "n_b": b}[d.Holder]
	if holder == nil || !holder.l.Valid() || holder.l.Epoch() != 2 {
		t.Fatalf("holder %s: %+v", d.Holder, d)
	}
}

// Nobody stands in for a holder that has gone unheard while something
// answers at its address for it (a proxy's 503): after UnattendedAlert
// that shows as unattended, for the metric and the log; not while it
// answers, this server stands in, or another server does (STO3-03).
func TestGuardUnattended(t *testing.T) {
	long := UnattendedAlert + time.Minute
	for name, c := range map[string]struct {
		g    guardView
		want time.Duration
	}{
		"unsure":            {guardView{Unheard: long, Why: "what answers at https://h:8443 does not show it is siem-h"}, long},
		"plain http":        {guardView{Unheard: long, Silent: true, Why: "siem-h's address ... is plain http://"}, long},
		"answers":           {guardView{Unheard: long, Answers: true}, 0},
		"stands in":         {guardView{Unheard: long, Rescuing: true}, 0},
		"no holder":         {guardView{NoHolder: true, Refused: long}, long},
		"stands in, held":   {guardView{Unheard: long, Rescuing: true, Held: "x went away"}, long},
		"mine":              {guardView{Mine: true}, 0},
		"another stands in": {guardView{Unheard: long, otherStandsIn: true}, 0},
		"heard":             {guardView{}, 0},
	} {
		if got := c.g.unattended(); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// The reason for an address where something else answers names the
	// setting to change.
	holder := LeaseDoc{Holder: "n_h", HolderName: "siem-h", HolderBoot: "hb1", Epoch: 4}
	p := &probeScript{answers: []error{fmt.Errorf("%w (https://h:8443 answers 503 Service Unavailable, not as the server meant)", ErrProbeUnsure)}}
	n, clock := rescueNode(t, "n_m", p.probe)
	n.addMember("n_h", "https://h:8443", true)
	if ok, why := rescueWindow(t, n, clock, holder); ok || !strings.Contains(why, "set server.node_url on siem-h to its own address") {
		t.Fatalf("rescue %v: %q", ok, why)
	}
}

// With nobody holding the jobs while OpenSearch refuses writes, nobody can
// take them, so nothing frees space: after UnattendedAlert that is
// unattended too, and the error is logged once by the node itself, not
// only when someone reads the status (STO3-03).
func TestUnattendedWithNoHolder(t *testing.T) {
	n, clock := rescueNode(t, "n_m", nil)
	var logged strings.Builder
	n.log = slog.New(slog.NewTextHandler(&logged, nil))
	n.mu.Lock()
	n.writesRefused = false
	n.markRefusedLocked()
	n.writesRefused = true
	n.mu.Unlock()
	note := func() time.Duration {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.noteUnattendedLocked(n.lease.View())
	}
	clock.Advance(UnattendedAlert - time.Second)
	if d := note(); d != 0 || logged.Len() != 0 {
		t.Fatalf("too soon: %v %s", d, logged.String())
	}
	clock.Advance(2 * time.Second)
	if d := note(); d < UnattendedAlert {
		t.Fatalf("not unattended: %v", d)
	}
	note()
	if c := strings.Count(logged.String(), "no server holds the background jobs"); c != 1 {
		t.Errorf("logged %d times: %s", c, logged.String())
	}
	// Writes work again: it forgets.
	n.mu.Lock()
	n.writesRefused = false
	n.mu.Unlock()
	if d := note(); d != 0 {
		t.Errorf("after writes came back: %v", d)
	}
}
