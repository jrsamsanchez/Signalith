// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// Records OpenSearch refuses for good are not dropped (SH-03): whoever
// can change the audit index's settings could make OpenSearch refuse
// every record, and so silence the audit log. The sink keeps them in a
// file of their own in the spool folder, already chained and signed,
// says so (an audit.refused record, handed to the tap at once so an
// audit alert can go out even while OpenSearch refuses everything), and
// tries them again every HeldRetry. Before each try it takes any ingest
// pipeline off the audit index the records go to: Signalith never sets
// one there. Only when the file is full are records dropped, named in an
// audit.lost record as before.

// ActionRefused is the action of the record that says OpenSearch refused
// audit records and this server keeps them.
const ActionRefused = "audit.refused"

// ActionTamper is the action of the record of the hourly integrity check
// finding records changed or removed.
const ActionTamper = "audit.tamper"

const (
	// heldFile is the file of the records OpenSearch refused.
	heldFile = "refused.ndjson"
	// maxHeldBytes bounds it.
	maxHeldBytes = 10 << 20
)

// HeldRetry is how often the records OpenSearch refused are tried again;
// a variable for tests.
var HeldRetry = time.Minute

// HealEvery is how often the sink checks the current audit index for an
// ingest pipeline even when nothing is refused: a pipeline that drops
// records makes OpenSearch answer that it stored them. A variable for
// tests.
var HealEvery = 5 * time.Minute

// healNow checks the current month's audit index for an ingest pipeline
// every HealEvery.
func (s *Sink) healNow(ctx context.Context) {
	s.mu.Lock()
	client, prefix := s.client, s.prefix
	due := s.now().Sub(s.healed) >= HealEvery
	if due {
		s.healed = s.now()
	}
	s.mu.Unlock()
	d, ok := client.(settingsDoer)
	if !due || !ok {
		return
	}
	s.healIndex(ctx, d, IndexName(prefix, s.now()))
}

// settingsDoer is the part of store.Client the sink uses to look at and
// fix the audit index's settings.
type settingsDoer interface {
	Do(ctx context.Context, method, path string, body any, out any) error
}

// loadHeld counts the records an earlier run kept.
func (s *Sink) loadHeld() {
	data, err := os.ReadFile(filepath.Join(s.dir, heldFile))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.lastErr = err.Error()
		}
		return
	}
	s.held, s.heldBytes = countLines(data), int64(len(data))
}

// holdLocked keeps the records OpenSearch refused, and returns those
// that did not fit and the audit.refused record to tell the tap about,
// if this is news.
func (s *Sink) holdLocked(evs []Event, reason, index string) ([]Event, *Event) {
	var buf bytes.Buffer
	var over []Event
	n := int64(0)
	for _, ev := range evs {
		line, err := json.Marshal(ev)
		if err != nil || s.heldBytes+int64(buf.Len()+len(line)+1) > maxHeldBytes {
			over = append(over, ev)
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
		n++
	}
	if n > 0 {
		if err := appendFile(filepath.Join(s.dir, heldFile), buf.Bytes()); err != nil {
			s.failLocked(err)
			return evs, nil
		}
	}
	was := s.held
	if was == 0 {
		// Tried again HeldRetry from now.
		s.heldTried = s.now()
	}
	s.held += n
	s.heldBytes += int64(buf.Len())
	s.lastRefusal = reason
	if was > 0 || n == 0 {
		return over, nil
	}
	ev := s.fillLocked(Event{
		Action: ActionRefused, Level: slog.LevelWarn.String(),
		Message: "audit.refused: OpenSearch refused audit records; this server keeps them and tries again",
		Fields:  map[string]string{"records": strconv.FormatInt(n, 10), "reason": cut(reason, 500), "index": index},
	})
	ev.Time = s.now().UTC()
	return over, &ev
}

func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// retryHeld writes the records OpenSearch refused before, once every
// HeldRetry, after taking any ingest pipeline off their indices.
func (s *Sink) retryHeld(ctx context.Context) {
	s.mu.Lock()
	client, prefix, held := s.client, s.prefix, s.held
	due := held > 0 && s.now().Sub(s.heldTried) >= HeldRetry
	if due {
		s.heldTried = s.now()
	}
	s.mu.Unlock()
	if !due || client == nil {
		return
	}
	path := filepath.Join(s.dir, heldFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var docs []store.IndexedDoc
	var evs []Event
	indices := map[string]bool{}
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		var ev Event
		if len(line) == 0 || json.Unmarshal(line, &ev) != nil || ev.Time.IsZero() {
			continue
		}
		idx := IndexName(prefix, ev.Time)
		indices[idx] = true
		docs = append(docs, store.IndexedDoc{Index: idx, ID: ev.ID(), Doc: ev.doc()})
		evs = append(evs, ev)
	}
	if d, ok := client.(settingsDoer); ok {
		for idx := range indices {
			s.healIndex(ctx, d, idx)
		}
	}
	// Fixed with the client, written with the writer.
	client = s.bulker(client)
	var keep []Event
	for len(docs) > 0 {
		batch, batchEvs := docs[:min(bulkSize, len(docs))], evs[:min(bulkSize, len(docs))]
		docs, evs = docs[len(batch):], evs[len(batch):]
		errs, err := client.Bulk(ctx, batch)
		if err != nil {
			// Not now: keep them all.
			keep = append(append(keep, batchEvs...), evs...)
			break
		}
		for _, e := range errs {
			if !e.Conflict() && e.Pos >= 0 && e.Pos < len(batchEvs) {
				keep = append(keep, batchEvs[e.Pos])
			}
		}
	}
	var buf bytes.Buffer
	for _, ev := range keep {
		line, _ := json.Marshal(ev)
		buf.Write(line)
		buf.WriteByte('\n')
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Records held meanwhile were appended after what was read.
	if now, err := os.ReadFile(path); err == nil && len(now) > len(data) {
		buf.Write(now[len(data):])
	}
	if err := writeFileAtomic(path, buf.Bytes()); err != nil {
		s.failLocked(err)
		return
	}
	written := s.held - countLines(buf.Bytes())
	s.written += max(written, 0)
	s.held, s.heldBytes = countLines(buf.Bytes()), int64(buf.Len())
	if s.held == 0 {
		s.log.Info("audit: OpenSearch took the audit records it had refused")
		s.lastRefusal = ""
	}
}

// healIndex takes any ingest pipeline off an audit index: Signalith sets
// none there, and one that fails makes OpenSearch refuse every record.
func (s *Sink) healIndex(ctx context.Context, d settingsDoer, index string) {
	var out map[string]struct {
		Settings struct {
			Index map[string]any `json:"index"`
		} `json:"settings"`
	}
	if err := d.Do(ctx, "GET", "/"+index+"/_settings", nil, &out); err != nil {
		return
	}
	for _, v := range out {
		fix := map[string]any{}
		for _, k := range []string{"default_pipeline", "final_pipeline"} {
			if p, ok := v.Settings.Index[k].(string); ok && p != "" && p != "_none" {
				fix[k] = "_none"
			}
		}
		if len(fix) == 0 {
			continue
		}
		if err := d.Do(ctx, "PUT", "/"+index+"/_settings", map[string]any{"index": fix}, nil); err != nil {
			s.log.Warn("audit: the audit index has an ingest pipeline set, which Signalith never sets, and it cannot be taken off", "index", index, "err", err)
			continue
		}
		s.log.Warn("audit: took an ingest pipeline off the audit index; Signalith never sets one there", "index", index, "settings", fmt.Sprint(v.Settings.Index["default_pipeline"], " ", v.Settings.Index["final_pipeline"]))
		// A pipeline on the audit index is a sign of tampering: it is an
		// audit record of its own, which the audit integrity alert is
		// about.
		ev := Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
			Message: "audit.tamper: an ingest pipeline was set on the audit index, making OpenSearch refuse audit records; it was taken off",
			Fields: map[string]string{"index": index, "default_pipeline": fmt.Sprint(v.Settings.Index["default_pipeline"]),
				"final_pipeline": fmt.Sprint(v.Settings.Index["final_pipeline"])}}
		s.Add(ev)
		if tap := s.tapped(); tap != nil {
			s.mu.Lock()
			ev = s.fillLocked(ev)
			s.mu.Unlock()
			tap(ev)
		}
	}
}

func writeFileAtomic(path string, data []byte) error {
	if len(data) == 0 {
		err := os.Remove(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, data, 0o600)
	}
	return nil
}
