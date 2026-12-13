// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/oslocal"
	"github.com/jrsamsanchez/signalith/internal/ospki"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// fakeSnapshots records the requests a snapshot command sends and
// answers them from answers (by "METHOD path", without the query).
type fakeSnapshots struct {
	calls   []string
	bodies  map[string]any
	answers map[string]string
	fail    map[string]error
}

func (f *fakeSnapshots) Do(_ context.Context, method, path string, body, out any) error {
	call := method + " " + path
	f.calls = append(f.calls, call)
	if f.bodies == nil {
		f.bodies = map[string]any{}
	}
	f.bodies[call] = body
	key, _, _ := strings.Cut(call, "?")
	if err := f.fail[key]; err != nil {
		return err
	}
	if a, ok := f.answers[key]; ok && out != nil {
		return json.Unmarshal([]byte(a), out)
	}
	return nil
}

func TestSnapshotCreate(t *testing.T) {
	l := oslocal.Layout{Data: t.TempDir()}
	f := &fakeSnapshots{answers: map[string]string{"PUT /_snapshot/signalith/nightly": `{"snapshot":{"state":"SUCCESS"}}`}}
	var out strings.Builder
	if err := createSnapshot(context.Background(), &out, f, l, "signalith", "nightly"); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || f.calls[0] != "PUT /_snapshot/signalith" || f.calls[1] != "PUT /_snapshot/signalith/nightly?wait_for_completion=true" {
		t.Fatalf("calls %q", f.calls)
	}
	repo, _ := json.Marshal(f.bodies[f.calls[0]])
	if !strings.Contains(string(repo), `"type":"fs"`) || !strings.Contains(string(repo), jsonString(l.Snapshots())) {
		t.Fatalf("repository %s", repo)
	}
	snap, _ := json.Marshal(f.bodies[f.calls[1]])
	if string(snap) != `{"include_global_state":false,"indices":"signalith*"}` {
		t.Fatalf("snapshot body %s", snap)
	}

	// A snapshot that did not succeed is an error.
	f = &fakeSnapshots{answers: map[string]string{"PUT /_snapshot/signalith/nightly": `{"snapshot":{"state":"PARTIAL"}}`}}
	if err := createSnapshot(context.Background(), &out, f, l, "signalith", "nightly"); err == nil {
		t.Fatal("a partial snapshot was taken as done")
	}
}

func TestSnapshotNames(t *testing.T) {
	l := oslocal.Layout{Data: t.TempDir()}
	for _, bad := range []string{"", "Upper", "../x", "a/b", "a?b", "a b", "-x", "_all"} {
		f := &fakeSnapshots{}
		if err := createSnapshot(context.Background(), &strings.Builder{}, f, l, "signalith", bad); err == nil || len(f.calls) != 0 {
			t.Errorf("%q: err %v, calls %q", bad, err, f.calls)
		}
		if err := restoreSnapshot(context.Background(), &strings.Builder{}, f, l, "signalith", bad); err == nil || len(f.calls) != 0 {
			t.Errorf("restore %q: err %v, calls %q", bad, err, f.calls)
		}
	}
}

func TestSnapshotRestore(t *testing.T) {
	l := oslocal.Layout{Data: t.TempDir()}
	f := &fakeSnapshots{answers: map[string]string{
		"POST /_snapshot/signalith/s1/_restore": `{"snapshot":{"shards":{"total":7,"failed":0}}}`,
	}}
	var out strings.Builder
	if err := restoreSnapshot(context.Background(), &out, f, l, "signalith", "s1"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"PUT /_snapshot/signalith",
		"GET /_snapshot/signalith/s1",
		"POST /signalith*/_close?expand_wildcards=open&ignore_unavailable=true&allow_no_indices=true",
		"POST /_snapshot/signalith/s1/_restore?wait_for_completion=true",
		"POST /signalith*/_open?expand_wildcards=closed&ignore_unavailable=true&allow_no_indices=true",
	}
	if strings.Join(f.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", strings.Join(f.calls, "\n"))
	}
	if !strings.Contains(out.String(), "7 shards") || !strings.Contains(out.String(), "accept-restore") {
		t.Fatalf("output: %s", out.String())
	}

	// A restore OpenSearch refuses still opens the indices again, and is
	// an error.
	f = &fakeSnapshots{fail: map[string]error{"POST /_snapshot/signalith/s1/_restore": &store.Error{Status: 500, Body: "boom"}}}
	if err := restoreSnapshot(context.Background(), &out, f, l, "signalith", "s1"); err == nil {
		t.Fatal("a failed restore was taken as done")
	}
	if last := f.calls[len(f.calls)-1]; !strings.HasPrefix(last, "POST /signalith*/_open") {
		t.Fatalf("the indices were not opened again: %q", f.calls)
	}
	// Failed shards are an error.
	f = &fakeSnapshots{answers: map[string]string{
		"POST /_snapshot/signalith/s1/_restore": `{"snapshot":{"shards":{"total":7,"failed":2}}}`,
	}}
	if err := restoreSnapshot(context.Background(), &out, f, l, "signalith", "s1"); err == nil {
		t.Fatal("a restore with failed shards was taken as done")
	}
	// A snapshot that is not there closes nothing.
	f = &fakeSnapshots{fail: map[string]error{"GET /_snapshot/signalith/nope": errors.New("404")}}
	if err := restoreSnapshot(context.Background(), &out, f, l, "signalith", "nope"); err == nil || len(f.calls) != 2 {
		t.Fatalf("err %v, calls %q", err, f.calls)
	}
}

func TestSnapshotList(t *testing.T) {
	l := oslocal.Layout{Data: t.TempDir()}
	f := &fakeSnapshots{answers: map[string]string{
		"GET /_snapshot/signalith/_all": `{"snapshots":[{"snapshot":"s1","state":"SUCCESS","start_time":"2026-12-12T01:00:00Z","indices":["a","b"]}]}`,
	}}
	var out strings.Builder
	if err := listSnapshots(context.Background(), &out, f, l); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "s1\tSUCCESS\t2026-12-12T01:00:00Z\t2 indices") {
		t.Fatalf("output: %s", out.String())
	}
}

func TestSnapshotNeedsALocalOpenSearch(t *testing.T) {
	l := oslocal.Layout{Data: t.TempDir()}
	if err := cmdOpenSearchSnapshot(&strings.Builder{}, l, []string{"list"}, "signalith", ""); err == nil || !strings.Contains(err.Error(), "has not installed OpenSearch") {
		t.Fatalf("err %v", err)
	}
	if err := cmdOpenSearchSnapshot(&strings.Builder{}, l, nil, "signalith", ""); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("err %v", err)
	}
}

func jsonString(s string) string { b, _ := json.Marshal(s); return string(b) }

// The snapshot commands wait for a snapshot and a restore as long as they
// take, through the real client, and open the indices again only once
// the restore has ended (FIN-DATA-01). OpenSearch is a TLS server here
// with the certificates an install makes, answering the waiting calls
// later than an ordinary admin request may take.
func TestSnapshotWaitsLongerThanAnAdminRequest(t *testing.T) {
	prev := localAdminTimeout
	localAdminTimeout = time.Second
	t.Cleanup(func() { localAdminTimeout = prev })
	const slow = 2 * time.Second

	d := t.TempDir()
	l := oslocal.Layout{Data: filepath.Join(d, "os"), Home: filepath.Join(d, "home"), Client: filepath.Join(d, "client")}
	if err := oslocal.MakeCerts(l, time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(l.Certs(), ospki.NodeCertFile), filepath.Join(l.Certs(), ospki.NodeKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var restoreEnded, openedAt time.Time
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.RawQuery, "wait_for_completion=true") {
			time.Sleep(slow)
			if strings.HasSuffix(r.URL.Path, "/_restore") {
				mu.Lock()
				restoreEnded = time.Now()
				mu.Unlock()
			}
			w.Write([]byte(`{"snapshot":{"state":"SUCCESS","shards":{"total":5,"failed":0}}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/_open") {
			mu.Lock()
			openedAt = time.Now()
			mu.Unlock()
		}
		w.Write([]byte(`{}`))
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	ctx := context.Background()

	// The ordinary admin client gives up: the test's server is slow enough.
	short := localAdmin(l, port)
	if err := createSnapshot(ctx, io.Discard, short, l, "signalith", "first"); err == nil {
		t.Fatal("the ordinary admin client waited longer than its limit; the test proves nothing")
	}
	admin := snapshotAdmin(l, port)
	defer admin.CloseIdleConnections()
	var out strings.Builder
	if err := createSnapshot(ctx, &out, admin, l, "signalith", "nightly"); err != nil {
		t.Fatalf("create: %v\n%s", err, out.String())
	}
	if err := restoreSnapshot(ctx, &out, admin, l, "signalith", "nightly"); err != nil {
		t.Fatalf("restore: %v\n%s", err, out.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if openedAt.IsZero() || restoreEnded.IsZero() || openedAt.Before(restoreEnded) {
		t.Errorf("indices opened at %v, the restore ended at %v", openedAt, restoreEnded)
	}
	if !strings.Contains(out.String(), "signalith cluster accept-restore") {
		t.Errorf("the output does not give the next step:\n%s", out.String())
	}
}

// A restore that outlasts the command's limit may still run in
// OpenSearch: the indices are left closed, not opened under it.
func TestSnapshotRestoreOutOfTimeLeavesIndicesClosed(t *testing.T) {
	l := oslocal.Layout{Data: t.TempDir()}
	ctx, cancel := context.WithCancel(context.Background())
	f := &timeoutRestore{cancel: cancel}
	err := restoreSnapshot(ctx, io.Discard, f, l, "signalith", "s1")
	if err == nil || !strings.Contains(err.Error(), "may still be restoring") {
		t.Fatalf("err %v", err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "/_open") {
			t.Fatalf("indices opened while the restore may run: %q", f.calls)
		}
	}
}

// timeoutRestore answers every call, and runs out of time on the restore.
type timeoutRestore struct {
	fakeSnapshots
	cancel func()
}

func (f *timeoutRestore) Do(ctx context.Context, method, path string, body, out any) error {
	if strings.Contains(path, "/_restore") {
		f.calls = append(f.calls, method+" "+path)
		f.cancel()
		return ctx.Err()
	}
	return f.fakeSnapshots.Do(ctx, method, path, body, out)
}

// A restore whose connection is lost may still run in OpenSearch: the
// indices stay closed, and the message names finish (N2).
func TestSnapshotRestoreLostConnectionLeavesIndicesClosed(t *testing.T) {
	l := oslocal.Layout{Data: t.TempDir()}
	f := &fakeSnapshots{fail: map[string]error{"POST /_snapshot/signalith/s1/_restore": errors.New("EOF")}}
	err := restoreSnapshot(context.Background(), io.Discard, f, l, "signalith", "s1")
	if err == nil || !strings.Contains(err.Error(), "snapshot finish") {
		t.Fatalf("err %v", err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "/_open") {
			t.Fatalf("indices opened while the restore may run: %q", f.calls)
		}
	}
}

// finish opens the indices only once OpenSearch recovers none (N1).
func TestSnapshotFinish(t *testing.T) {
	busy := &fakeSnapshots{answers: map[string]string{
		"GET /signalith*/_recovery": `{"signalith-events-2026.12":{"shards":[{"id":0}]},"signalith-cases":{"shards":[]}}`,
	}}
	if err := finishRestore(context.Background(), io.Discard, busy, "signalith"); err == nil || !strings.Contains(err.Error(), "still restoring 1") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(strings.Join(busy.calls, "\n"), "_open") {
		t.Fatalf("opened during the restore: %q", busy.calls)
	}
	done := &fakeSnapshots{answers: map[string]string{"GET /signalith*/_recovery": `{}`}}
	var out strings.Builder
	if err := finishRestore(context.Background(), &out, done, "signalith"); err != nil {
		t.Fatal(err)
	}
	if last := done.calls[len(done.calls)-1]; !strings.HasPrefix(last, "POST /signalith*/_open") {
		t.Fatalf("calls %q", done.calls)
	}
	if !strings.Contains(out.String(), "accept-restore") {
		t.Fatalf("output %s", out.String())
	}
}
