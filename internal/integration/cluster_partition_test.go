// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration && linux

package integration

// The server that runs the background jobs is cut off from OpenSearch
// while it keeps running, as when its network fails (servers.md, "The
// background jobs"): it stops its jobs at 20 seconds, before another
// server may take them over at 30, so two never run them at once; and once
// it can reach OpenSearch again it does not take them back. kill -9 and
// SIGSTOP (cluster_test.go) leave the old server unable to do anything;
// here it runs on and must fence itself.

import (
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster"
)

// cutRelay passes TCP connections to target while it is up. Cut closes
// every open connection and refuses new ones until Heal, as a network
// that fails and comes back.
type cutRelay struct {
	l      net.Listener
	target string
	mu     sync.Mutex
	conns  map[net.Conn]bool
	cut    bool
}

func newCutRelay(t *testing.T, target string) *cutRelay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &cutRelay{l: l, target: target, conns: map[net.Conn]bool{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go r.pipe(c)
		}
	}()
	t.Cleanup(func() {
		l.Close()
		r.Cut()
	})
	return r
}

func (r *cutRelay) pipe(c net.Conn) {
	r.mu.Lock()
	cut := r.cut
	r.mu.Unlock()
	if cut {
		c.Close()
		return
	}
	up, err := net.Dial("tcp", r.target)
	if err != nil {
		c.Close()
		return
	}
	r.mu.Lock()
	if r.cut {
		r.mu.Unlock()
		c.Close()
		up.Close()
		return
	}
	r.conns[c], r.conns[up] = true, true
	r.mu.Unlock()
	go func() { _, _ = io.Copy(up, c); up.Close() }()
	_, _ = io.Copy(c, up)
	c.Close()
	r.mu.Lock()
	delete(r.conns, c)
	delete(r.conns, up)
	r.mu.Unlock()
}

// Cut closes the open connections and refuses new ones.
func (r *cutRelay) Cut() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cut = true
	for c := range r.conns {
		c.Close()
	}
	clear(r.conns)
}

// Heal takes connections again.
func (r *cutRelay) Heal() {
	r.mu.Lock()
	r.cut = false
	r.mu.Unlock()
}

// url is the relay's address in place of target's, with the host name the
// test OpenSearch's certificate names.
func (r *cutRelay) url(target *url.URL) string {
	host := "127.0.0.1"
	if target.Scheme == "https" {
		host = "localhost"
	}
	_, port, _ := net.SplitHostPort(r.l.Addr().String())
	return target.Scheme + "://" + net.JoinHostPort(host, port)
}

func TestClusterJobServerCutOffFromOpenSearch(t *testing.T) {
	t.Parallel()
	h := newClusterHarness(t)
	target, err := url.Parse(h.url)
	if err != nil {
		t.Fatal(err)
	}
	port := target.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[target.Scheme]
	}
	relay := newCutRelay(t, net.JoinHostPort(target.Hostname(), port))
	a := h.startLeader("siem-a", serverOptions{opensearch: relay.url(target)})
	b := h.start("siem-b", serverOptions{})
	waitSettled(t, a, b)
	v0, _ := b.view()
	epoch0 := v0.Lease.Epoch

	// Sample both servers' own view of the lease every 250 ms from the cut.
	type sample struct {
		at         time.Duration
		aMine, aOK bool
		bMine, bOK bool
		aReady     int
	}
	cutAt := time.Now()
	relay.Cut()
	var samples []sample
	var aStopped, bTook time.Duration = -1, -1
	for time.Since(cutAt) < 75*time.Second {
		var s sample
		s.at = time.Since(cutAt)
		va, okA := a.view()
		vb, okB := b.view()
		s.aMine, s.aOK, s.bMine, s.bOK = okA && va.Lease.Mine, okA, okB && vb.Lease.Mine, okB
		s.aReady = a.readyz()
		samples = append(samples, s)
		if aStopped < 0 && okA && !va.Lease.Mine {
			aStopped = s.at
		}
		if bTook < 0 && s.bMine {
			bTook = s.at
		}
		if s.aMine && s.bMine {
			t.Errorf("at %v after the cut both servers say they run the jobs", s.at.Round(time.Millisecond))
		}
		if bTook >= 0 && s.at > bTook+10*time.Second {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if bTook < 0 {
		t.Fatalf("siem-b did not take the jobs over within 75 s of siem-a's cut (lease holder %q)", h.leaseHolder())
	}
	t.Logf("siem-a gave the jobs up %v after the cut; siem-b took them %v after it", aStopped.Round(time.Millisecond), bTook.Round(time.Millisecond))
	if aStopped < 0 {
		t.Errorf("siem-a never said it stopped running the jobs (its page did not answer, or it kept them)")
	} else if aStopped >= bTook {
		t.Errorf("siem-a gave the jobs up %v after the cut, not before siem-b took them at %v", aStopped, bTook)
	}
	// siem-a last renewed the lease up to one renewal before the cut, so
	// siem-b may take it once Takeover has passed since that renewal:
	// no sooner than Takeover - Renew after the cut (20 s of 30 s).
	tm := cluster.DefaultTiming
	if earliest := tm.Takeover - tm.Renew; bTook < earliest {
		t.Errorf("siem-b took the jobs %v after the cut: before the %v a running server is given (%v since its last renewal)", bTook, earliest, tm.Takeover)
	}
	// A load balancer stops sending to the server that lost OpenSearch.
	last := samples[len(samples)-1]
	if last.aReady == 200 {
		t.Errorf("siem-a still answers /readyz 200 %v after losing OpenSearch", last.at)
	}

	// The network comes back: siem-a returns on standby and does not take
	// the jobs back; siem-b keeps them, and the lease moved once.
	relay.Heal()
	waitUntil(t, 90*time.Second, "siem-a ready again on standby", func() bool {
		v, ok := b.view()
		st, jobs, _ := v.server("siem-a")
		return ok && a.readyz() == 200 && st == "ready" && jobs == "standby"
	})
	for range 60 {
		va, okA := a.view()
		vb, okB := b.view()
		if okA && va.Lease.Mine {
			t.Fatal("siem-a took the jobs back after the network came back")
		}
		if okB && !vb.Lease.Mine {
			t.Fatal("siem-b lost the jobs after siem-a came back")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if v, ok := b.view(); ok && v.Lease.Epoch != epoch0+1 {
		t.Errorf("the lease epoch went from %d to %d: it should have moved once", epoch0, v.Lease.Epoch)
	}
}
