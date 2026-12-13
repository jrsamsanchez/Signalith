// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/oslocal"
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

	// A failed restore still opens the indices again, and is an error.
	f = &fakeSnapshots{fail: map[string]error{"POST /_snapshot/signalith/s1/_restore": errors.New("boom")}}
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
