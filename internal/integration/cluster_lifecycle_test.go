// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration && linux

package integration

// Draining, removing and re-keying servers with real `signalith serve`
// processes on one OpenSearch: what servers.md promises under "Draining
// and removing a server" and "Shared settings and the cluster key", which
// unit tests only check against the fake OpenSearch.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// lifecycleView is GET /api/cluster/lifecycle.
type lifecycleView struct {
	On        bool `json:"on"`
	Lifecycle struct {
		Members []struct {
			NodeID string `json:"node_id"`
			Name   string `json:"name"`
		} `json:"members"`
		Removed []struct {
			NodeID  string `json:"node_id"`
			Name    string `json:"name"`
			Rotated bool   `json:"rotated"`
		} `json:"removed"`
		Rotation struct {
			On         bool            `json:"on"`
			Active     string          `json:"active"`
			InProgress json.RawMessage `json:"in_progress"`
		} `json:"rotation"`
	} `json:"lifecycle"`
}

func (s *testServer) lifecycle() (v lifecycleView, ok bool) {
	return v, s.call(http.MethodGet, "/api/cluster/lifecycle", nil, &v) == http.StatusOK && v.On
}

// nodeID is the server's node id, as another server lists it.
func (s *testServer) nodeID(on *testServer) string {
	s.h.t.Helper()
	var id string
	waitUntil(s.h.t, 30*time.Second, on.name+" lists "+s.name, func() bool {
		v, ok := on.view()
		for _, sv := range v.Servers {
			if ok && sv.Name == s.name && sv.NodeID != "" {
				id = sv.NodeID
				return true
			}
		}
		return false
	})
	return id
}

// readyzBody is /readyz's status and body, over plain HTTP.
func (s *testServer) readyzBody() (int, string) {
	resp, err := clusterHTTP.Get(fmt.Sprintf("http://127.0.0.1:%d/readyz", s.port))
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 512)
	n, _ := resp.Body.Read(buf)
	b.Write(buf[:n])
	return resp.StatusCode, b.String()
}

// stop ends the process the way systemd does (SIGTERM), and waits.
func (s *testServer) stop() {
	s.h.t.Helper()
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-s.done:
	case <-time.After(2 * time.Minute):
		s.h.t.Fatalf("%s did not stop within 2 minutes of SIGTERM", s.name)
	}
}

// hasWarning reports whether the server's own Servers page shows a
// warning containing text.
func (s *testServer) hasWarning(text string) bool {
	v, ok := s.view()
	if !ok {
		return false
	}
	for _, w := range v.Warnings {
		if strings.Contains(w.Text, text) {
			return true
		}
	}
	return false
}

// Three servers. siem-c is drained, removed from siem-a's page, and the
// cluster key rotated as the removal does by default. Then:
//   - nobody is signed out by the rotation, on any remaining server;
//   - the remaining servers restart fine, though their key file still
//     holds the old key (servers set up by hand keep it there);
//   - siem-c, started again with its old state and the old key file, is
//     told it was removed, runs no jobs and cannot take them over when the
//     job server dies;
//   - the job server dying still moves the jobs to siem-b.
func TestClusterRemoveAServer(t *testing.T) {
	t.Parallel()
	h := newClusterHarness(t)
	a := h.startLeader("siem-a", serverOptions{})
	b := h.start("siem-b", serverOptions{})
	c := h.start("siem-c", serverOptions{})
	waitUntil(t, 90*time.Second, "all three servers are members", func() bool {
		return a.mode() == "member" && b.mode() == "member" && c.mode() == "member"
	})
	waitUntil(t, 60*time.Second, "the keyring lists three members with key rotation on", func() bool {
		v, ok := a.lifecycle()
		return ok && len(v.Lifecycle.Members) == 3 && v.Lifecycle.Rotation.On
	})
	before, _ := a.lifecycle()
	oldKey := before.Lifecycle.Rotation.Active
	cID := c.nodeID(a)

	// A person signed in before any of it, on two servers.
	waitShared(t, a, b, c)
	sessA, code := a.signIn("admin", clusterPassword)
	if sessA == nil {
		t.Fatalf("signing in on siem-a: %d", code)
	}

	// A running server cannot be removed until it is drained.
	if code, _, body := a.request(http.MethodDelete, "/api/cluster/servers/"+cID, nil, nil); code != http.StatusConflict {
		t.Fatalf("removing siem-c while it runs: %d %s, want 409", code, body)
	}

	// Drain: /readyz turns load balancers away, and the page shows it.
	var drain struct {
		RequestID string `json:"request_id"`
	}
	if code := a.call(http.MethodPost, "/api/cluster/servers/"+cID+"/drain", nil, &drain); code != http.StatusAccepted {
		t.Fatalf("draining siem-c: %d", code)
	}
	waitUntil(t, 60*time.Second, "siem-c's /readyz says draining", func() bool {
		code, body := c.readyzBody()
		return code == http.StatusServiceUnavailable && strings.Contains(body, "draining")
	})
	waitUntil(t, 30*time.Second, "siem-a lists siem-c as draining", func() bool {
		v, ok := a.view()
		st, _, _ := v.server("siem-c")
		return ok && st == "draining"
	})

	// Remove it; the cluster key is rotated.
	var removed struct {
		RequestID     string `json:"request_id"`
		RotateSkipped string `json:"rotate_skipped"`
		StillRunning  string `json:"still_running"`
	}
	if code := a.call(http.MethodDelete, "/api/cluster/servers/"+cID, nil, &removed); code != http.StatusOK {
		t.Fatalf("removing drained siem-c: %d", code)
	}
	if removed.RequestID == "" {
		t.Fatalf("the removal rotated no key: %q", removed.RotateSkipped)
	}
	if removed.StillRunning == "" {
		t.Error("the removal of a running drained server says nothing about stopping it")
	}
	if r := a.waitRequestOver(removed.RequestID, 3*time.Minute); r.State != "done" {
		t.Fatalf("the key rotation after the removal: %+v", r)
	}
	var after lifecycleView
	waitUntil(t, 60*time.Second, "siem-c is out of the keyring and marked rotated, with a new key", func() bool {
		var ok bool
		after, ok = a.lifecycle()
		if !ok || len(after.Lifecycle.Members) != 2 || after.Lifecycle.Rotation.Active == oldKey {
			return false
		}
		return slices.ContainsFunc(after.Lifecycle.Removed, func(r struct {
			NodeID  string `json:"node_id"`
			Name    string `json:"name"`
			Rotated bool   `json:"rotated"`
		}) bool {
			return r.NodeID == cID && r.Rotated
		})
	})

	// Nobody was signed out by the rotation.
	if code := a.me(sessA); code != http.StatusOK {
		t.Errorf("the session made before the rotation, on siem-a: %d", code)
	}
	if code := b.me(sessA); code != http.StatusOK {
		t.Errorf("the session made before the rotation, on siem-b: %d", code)
	}
	if a.mode() != "member" || b.mode() != "member" {
		t.Fatalf("after the rotation: siem-a %q, siem-b %q", a.mode(), b.mode())
	}

	// siem-c is stopped, as the answer told the admin to do.
	c.stop()

	// The servers that stay restart fine, though their key file still
	// holds the retired key.
	b.stop()
	b.start()
	waitUntil(t, 90*time.Second, "siem-b is a member again after its restart", func() bool { return b.mode() == "member" })
	if code := b.me(sessA); code != http.StatusOK {
		t.Errorf("the session after siem-b restarted: %d", code)
	}

	// siem-c started again with its old state and the old key file. It
	// stays drained, so its /readyz stays 503: load balancers send it
	// nothing.
	c.startNoWait()
	waitUntil(t, 60*time.Second, "siem-c answers its page again", func() bool {
		if c.api == nil {
			c.api = c.httpsClientOrNil()
		}
		_, ok := c.view()
		return ok
	})
	if code := c.readyz(); code == http.StatusOK {
		t.Error("removed siem-c answers /readyz 200 after its restart: load balancers would send it traffic")
	}
	waitUntil(t, 90*time.Second, "siem-c says it was removed, or that it misses the key", func() bool {
		m := c.mode()
		return c.hasWarning("was removed from the cluster") || m == "key_missing"
	})
	if v, ok := c.view(); ok && v.Lease.Mine {
		t.Fatal("removed siem-c runs the background jobs")
	}

	// Removing a server is an admin's own act: no server may report it as
	// shared settings tampered with in OpenSearch, which the built-in
	// "settings tampered with" alert sends as critical.
	time.Sleep(10 * time.Second)
	if v, ok := a.audit("size=500"); ok {
		for _, e := range v.Events {
			if strings.Contains(e.Message, "config.tamper") || strings.Contains(e.Message, "outside Signalith") {
				t.Errorf("after the removal, %s audited %q (target %q)", e.Server, e.Message, e.Target)
			}
		}
	} else {
		t.Error("siem-a's audit page did not answer")
	}

	// The job server dies: siem-b takes over, never siem-c.
	waitStandby3(t, a, b)
	a.kill9()
	deadline := time.Now().Add(75 * time.Second)
	took := false
	for time.Now().Before(deadline) {
		if v, ok := c.view(); ok && v.Lease.Mine {
			t.Fatal("removed siem-c took the background jobs over")
		}
		if v, ok := b.view(); ok && v.Lease.Mine {
			took = true
		}
		if took && time.Now().After(deadline.Add(-30*time.Second)) {
			break
		}
		time.Sleep(time.Second)
	}
	if !took {
		t.Fatalf("siem-b did not take the jobs over; lease holder %q", h.leaseHolder())
	}
	if code := b.me(sessA); code != http.StatusOK {
		t.Errorf("the session after siem-a died, on siem-b: %d", code)
	}
}

// waitStandby3 waits until leader runs the jobs and other is on standby,
// whatever else the page lists.
func waitStandby3(t *testing.T, leader, other *testServer) {
	t.Helper()
	waitUntil(t, 60*time.Second, other.name+" on standby behind "+leader.name, func() bool {
		v, ok := leader.view()
		if !ok || !v.Lease.Mine {
			return false
		}
		st, jobs, cannot := v.server(other.name)
		return st == "ready" && jobs == "standby" && cannot == ""
	})
}

// Draining, moving the jobs by hand and stopping the job server, as an
// upgrade does them (servers.md, "Draining and removing a server" and
// "Rolling upgrade, one server at a time").
func TestClusterDrainMoveAndStop(t *testing.T) {
	t.Parallel()
	h := newClusterHarness(t)
	a := h.startLeader("siem-a", serverOptions{})
	b := h.start("siem-b", serverOptions{})
	waitSettled(t, a, b)
	bID := b.nodeID(a)

	// "Run the background jobs here": siem-b takes them, within seconds.
	asked := time.Now()
	if code, _, body := a.request(http.MethodPost, "/api/cluster/jobs/move", map[string]string{"to": bID}, nil); code != http.StatusAccepted {
		t.Fatalf("moving the jobs to siem-b: %d %s", code, body)
	}
	waitUntil(t, 30*time.Second, "siem-b runs the jobs", func() bool {
		v, ok := b.view()
		return ok && v.Lease.Mine
	})
	t.Logf("the jobs moved %v after they were asked to", time.Since(asked).Round(time.Millisecond))

	// Drain the job server: it hands the jobs over and turns load
	// balancers away, and stays drained across a restart.
	if code := a.call(http.MethodPost, "/api/cluster/servers/"+bID+"/drain", nil, nil); code != http.StatusAccepted {
		t.Fatalf("draining siem-b: %d", code)
	}
	waitUntil(t, 60*time.Second, "siem-a runs the jobs after siem-b was drained", func() bool {
		v, ok := a.view()
		return ok && v.Lease.Mine
	})
	waitUntil(t, 30*time.Second, "siem-b's /readyz says draining", func() bool {
		code, body := b.readyzBody()
		return code == http.StatusServiceUnavailable && strings.Contains(body, "draining")
	})
	b.stop()
	b.startNoWait()
	waitUntil(t, 60*time.Second, "siem-b answers its page after its restart", func() bool {
		if b.api == nil {
			b.api = b.httpsClientOrNil()
		}
		_, ok := b.view()
		return ok
	})
	for range 20 {
		if code, body := b.readyzBody(); code != http.StatusServiceUnavailable || !strings.Contains(body, "draining") {
			t.Fatalf("after its restart, drained siem-b answers /readyz %d %s", code, body)
		}
		if v, ok := b.view(); ok && v.Lease.Mine {
			t.Fatal("drained siem-b took the jobs back after its restart")
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Resume makes it a standby again.
	if code := a.call(http.MethodPost, "/api/cluster/servers/"+bID+"/resume", nil, nil); code != http.StatusAccepted {
		t.Fatalf("resuming siem-b: %d", code)
	}
	waitUntil(t, 60*time.Second, "siem-b ready again after Resume", func() bool { return b.readyz() == http.StatusOK })
	waitStandby3(t, a, b)

	// The job server is stopped on purpose (systemctl stop): it hands
	// the jobs over first, within seconds rather than the 30 s of a crash.
	stopped := time.Now()
	a.stop()
	waitUntil(t, 20*time.Second, "siem-b runs the jobs after siem-a stopped", func() bool {
		v, ok := b.view()
		return ok && v.Lease.Mine
	})
	took := time.Since(stopped)
	t.Logf("siem-b took the jobs %v after siem-a was told to stop", took.Round(time.Millisecond))
	waitUntil(t, 30*time.Second, "siem-b lists siem-a as stopped", func() bool {
		v, ok := b.view()
		st, _, _ := v.server("siem-a")
		return ok && st == "stopped"
	})
}
