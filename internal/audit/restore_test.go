// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// A server restored from a backup newer than the OpenSearch snapshot
// names the records the snapshot lacks, so a legitimate restore is not
// taken for a removal (STO3-04).
func TestRestoreGapIsNamed(t *testing.T) {
	fake := ostest.New(t)
	c := store.New(store.Config{URL: fake.URL})
	dir := t.TempDir()
	s := NewSink(SinkOptions{Dir: dir, NodeID: "n1", Client: c, Prefix: testPrefix})
	s.SetKeySource(keySource("k1"))
	s.refreshKey()
	addN(s, 3, 0)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The snapshot is taken here. Two more records reach OpenSearch, and
	// are lost with it when the snapshot is restored.
	addN(s, 2, 3)
	s.Close()
	segs, _ := filepath.Glob(filepath.Join(dir, "seg-*.ndjson"))
	for _, f := range segs {
		os.Remove(f)
	}
	if err := MarkRestored(dir); err != nil {
		t.Fatal(err)
	}

	s2 := NewSink(SinkOptions{Dir: dir, NodeID: "n1", Client: c, Prefix: testPrefix})
	s2.SetKeySource(keySource("k1"))
	if err := s2.NoteRestore(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	addN(s2, 1, 5)
	if err := s2.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, RestoredFile)); !os.IsNotExist(err) {
		t.Errorf("the note is still there: %v", err)
	}
	r, err := Verify(context.Background(), c, testPrefix, VerifyQuery{}, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	if r.Dropped != 2 || r.Missing != 0 || r.Tampered() {
		t.Fatalf("report %+v", r)
	}
}
