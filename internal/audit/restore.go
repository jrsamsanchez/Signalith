// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
)

// A server restored from a backup (signalith restore) and an OpenSearch
// snapshot is missing the records it wrote between the snapshot and the
// backup: its chain goes on from where the backup left it, and the
// snapshot holds fewer. Without more, the integrity check would call that
// gap removed on every legitimate restore (STO3-04). So the restore notes
// where the chain was (MarkRestored), and the server, once it writes its
// records to OpenSearch again, names the records the restored audit
// indices lack in a signed audit.lost record (Sink.NoteRestore). Only
// someone who can write to the server's state folder can ask for that,
// and the audit.lost record says it, for an audit alert to report.

// RestoredFile notes, in the spool folder, the chain head a restore put
// back.
const RestoredFile = "restored.json"

// reasonRestored is the reason of the audit.lost record of a restore.
const reasonRestored = "a backup was restored: they were written after the OpenSearch snapshot and before the backup"

// spoolHead returns where the chain in the spool folder dir is, as a sink
// opening it would find it.
func spoolHead(dir string) chainHead {
	s := &Sink{dir: dir, log: slog.New(slog.DiscardHandler)}
	s.load()
	s.loadHead()
	return s.head
}

// MarkRestored notes, in the spool folder dir just restored from a backup,
// where its chain was, for Sink.NoteRestore. A folder with no chain needs
// nothing.
func MarkRestored(dir string) error {
	h := spoolHead(dir)
	if h.Chain == "" {
		return nil
	}
	h.Format = 1
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, RestoredFile), data, 0o600)
}

// NoteRestore names, in a signed audit.lost record, the records of the
// chain a restore put back (MarkRestored) that the audit indices lack,
// and forgets the note. It does nothing when there is no note.
func (s *Sink) NoteRestore(ctx context.Context, c Searcher) error {
	path := filepath.Join(s.dir, RestoredFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var h chainHead
	if err := json.Unmarshal(data, &h); err != nil || h.Chain == "" || h.Seq < 1 {
		return os.Remove(path)
	}
	s.mu.Lock()
	prefix := s.prefix
	s.mu.Unlock()
	res, err := c.Search(ctx, Pattern(prefix), map[string]any{
		"size": 0,
		"query": map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"term": map[string]any{"node_id": h.NodeID}},
			map[string]any{"term": map[string]any{"chain": h.Chain}},
			map[string]any{"range": map[string]any{"seq": map[string]any{"lte": h.Seq}}},
		}}},
		"aggs": map[string]any{"top": map[string]any{"max": map[string]any{"field": "seq"}}},
	})
	var top int64
	switch {
	case missing(err):
	case err != nil:
		return err
	default:
		var out struct {
			Aggregations struct {
				Top struct {
					Value *float64 `json:"value"`
				} `json:"top"`
			} `json:"aggregations"`
		}
		if err := remarshal(res, &out); err != nil {
			return fmt.Errorf("audit restore: %w", err)
		}
		if v := out.Aggregations.Top.Value; v != nil {
			top = int64(*v)
		}
	}
	if top < h.Seq {
		s.refreshKey()
		s.mu.Lock()
		s.pending = append(s.pending, lostRange{chain: h.Chain, from: top + 1, to: h.Seq, hash: h.Hash, n: h.Seq - top, reason: reasonRestored})
		s.writeLostLocked(0)
		s.rotateLocked()
		s.unlockAndTap()
	}
	return os.Remove(path)
}
