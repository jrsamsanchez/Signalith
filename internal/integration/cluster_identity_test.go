// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration && linux

package integration

// A server's state folder copied to a second machine, as cloning a virtual
// machine does (servers.md, "Identity"): two processes with one identity
// must never both run the background jobs.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// cloneOf makes a server whose folder is a copy of s's (its state, keys,
// identity and config), listening on a port of its own: a cloned machine.
func (h *clusterHarness) cloneOf(s *testServer, name string) *testServer {
	t := h.t
	t.Helper()
	c := &testServer{h: h, name: name, dir: filepath.Join(h.root, name), port: freePort(t), opts: s.opts}
	if out, err := exec.Command("cp", "-a", s.dir, c.dir).CombinedOutput(); err != nil {
		t.Fatalf("copying %s's folder: %v %s", s.name, err, out)
	}
	_ = os.Remove(c.logPath())
	cfg := filepath.Join(c.dir, "signalith.yaml")
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "127.0.0.1:"+strconv.Itoa(s.port), "127.0.0.1:"+strconv.Itoa(c.port), 1))
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// A copy started while the original runs refuses to start.
func TestClusterIdentityCopyRefusesToStart(t *testing.T) {
	t.Parallel()
	h := newClusterHarness(t)
	a := h.startLeader("siem-a", serverOptions{})
	b := h.start("siem-b", serverOptions{})
	waitSettled(t, a, b)
	c := h.cloneOf(a, "siem-a-copy")
	c.startNoWait()
	select {
	case <-c.done:
	case <-time.After(90 * time.Second):
		t.Fatalf("the copy of siem-a still runs 90 s after it started:\n%s", c.logTail(30))
	}
	if !strings.Contains(c.logTail(40), "identity") {
		t.Errorf("the copy stopped without saying its identity is in use:\n%s", c.logTail(20))
	}
	if v, ok := a.view(); !ok || !v.Lease.Mine {
		t.Error("siem-a no longer runs the jobs after its copy refused to start")
	}
}

// The original was stalled (its heartbeat stood still) when the copy
// started, so the copy started; then the original runs again. From then
// on the two must never both run the jobs, and the conflict must show.
func TestClusterIdentityCopyFoundLater(t *testing.T) {
	t.Parallel()
	h := newClusterHarness(t)
	a := h.startLeader("siem-a", serverOptions{})
	b := h.start("siem-b", serverOptions{})
	waitSettled(t, a, b)
	c := h.cloneOf(a, "siem-a-copy")
	a.pause()
	c.start()
	resumed := time.Now()
	a.resume()
	conflictShown := false
	for time.Since(resumed) < 90*time.Second {
		va, okA := a.view()
		vc, okC := c.view()
		if okA && okC && va.Lease.Mine && vc.Lease.Mine {
			t.Fatalf("%v after the original ran again, it and its copy both run the jobs", time.Since(resumed).Round(time.Second))
		}
		ra, rc := a.readyz(), c.readyz()
		if (ra != 200 || rc != 200) && (strings.Contains(c.logTail(200), "is using this server's identity") || strings.Contains(a.logTail(200), "is using this server's identity")) {
			conflictShown = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !conflictShown {
		t.Fatalf("90 s after the original ran again beside its copy, neither says the identity is in use and both answer /readyz:\nsiem-a:\n%s\ncopy:\n%s",
			a.logTail(15), c.logTail(15))
	}
	// Whichever stepped back, exactly one server runs the jobs for the
	// next 30 s, and the cluster keeps one holder.
	for range 60 {
		n := 0
		for _, s := range []*testServer{a, b, c} {
			if v, ok := s.view(); ok && v.Lease.Mine {
				n++
			}
		}
		if n > 1 {
			t.Fatalf("%d servers say they run the jobs", n)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
