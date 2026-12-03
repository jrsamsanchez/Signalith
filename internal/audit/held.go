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
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
//
// A write block set on the audit index through the API makes OpenSearch
// refuse every record for now rather than for good, so they stay in the
// spool: healNow takes the block off as it does a pipeline, and when the
// flushes keep failing whatever the cause, an audit.refused record says
// so after RefusedAlert (spool.go).

// ActionRefused is the action of the record that says OpenSearch refused
// audit records and this server keeps them.
const ActionRefused = "audit.refused"

// ActionTamper is the action of the record of the hourly integrity check
// finding records changed or removed.
const ActionTamper = "audit.tamper"

// ActionCheckFailed is the action of the record that says the hourly
// integrity check could not run, more than once in a row: someone who
// can stop it from reading the audit records would otherwise hide what
// it would find.
const ActionCheckFailed = "audit.check_failed"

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
// and a write block every HealEvery, and at once when force is set (the
// first flush that fails). It runs whether the flushes succeed or not:
// a write block is what makes them fail.
func (s *Sink) healNow(ctx context.Context, force bool) {
	s.mu.Lock()
	client, prefix := s.client, s.prefix
	due := force || s.now().Sub(s.healed) >= HealEvery
	if due {
		s.healed = s.now()
	}
	s.mu.Unlock()
	d, ok := client.(settingsDoer)
	if !due || !ok {
		return
	}
	s.healIndex(ctx, d, IndexName(prefix, s.now()))
	s.mu.Lock()
	replicas, check := s.templateReplicas, s.templateCheck
	s.mu.Unlock()
	if check {
		// The audit indices' template, changed so that the next month's
		// index starts with a pipeline or a block, or other mappings:
		// raised once while it stays so, and saved again.
		lines, err := TemplateTampered(ctx, d, prefix, replicas, s.now())
		if err == nil {
			bad := len(lines) > 0
			s.noteTamper(prefix+"|template", bad, func() Event {
				return Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
					Message: "audit.tamper: the audit indices' index template was changed from the one Signalith saves",
					Fields:  map[string]string{"index": Pattern(prefix), "detail": cut(strings.Join(lines, "; "), 500)}}
			})
			if bad {
				if err := EnsureTemplate(ctx, d, prefix, replicas); err != nil {
					s.log.Debug("audit: cannot save the audit indices' template again", "err", err)
				}
			}
		}
	}
}

// CheckTemplate makes the sink check, with each heal, that the audit
// indices' index template is still the one EnsureTemplate saves with
// replicas, and save it again when it is not.
func (s *Sink) CheckTemplate(replicas string) {
	s.mu.Lock()
	s.templateReplicas, s.templateCheck = replicas, true
	s.mu.Unlock()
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

// healIndex takes any ingest pipeline and any write block set through
// the API (index.blocks.write, index.blocks.read_only) off an audit
// index: Signalith sets none there, and either makes OpenSearch refuse
// every record. Each is a sign of tampering, raised as an audit.tamper
// record (handed to the tap at once): when it is taken off, and once
// while it cannot be, such as when Signalith's login may not change the
// index's settings. The read_only_allow_delete block OpenSearch sets
// itself when its disk is full is left alone: it lifts it once there is
// room, and the audit.refused record of the flushes that fail says so.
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
		set := v.Settings.Index
		pipes := map[string]any{}
		for _, k := range []string{"default_pipeline", "final_pipeline"} {
			if p, ok := set[k].(string); ok && p != "" && p != "_none" {
				pipes[k] = "_none"
			}
		}
		pipeFields := map[string]string{"index": index, "default_pipeline": fmt.Sprint(set["default_pipeline"]),
			"final_pipeline": fmt.Sprint(set["final_pipeline"])}
		s.fixIndex(ctx, d, index, "pipeline", pipes, pipeFields, "an ingest pipeline was set on the audit index, making OpenSearch refuse audit records")
		blocks := map[string]any{}
		var names []string
		for _, k := range []string{"write", "read_only"} {
			if on(indexSetting(set, "blocks", k)) {
				blocks["blocks."+k] = false
				names = append(names, "index.blocks."+k)
			}
		}
		s.fixIndex(ctx, d, index, "block", blocks, map[string]string{"index": index, "blocks": strings.Join(names, ",")},
			"a write block ("+strings.Join(names, ", ")+") was set on the audit index, making OpenSearch refuse audit records")
	}
}

// fixIndex puts the settings fix on an audit index, where something
// (what) of a kind was found, and raises the audit.tamper record about
// it. An empty fix means none of that kind is there (any more).
func (s *Sink) fixIndex(ctx context.Context, d settingsDoer, index, kind string, fix map[string]any, fields map[string]string, what string) {
	key := index + "|" + kind
	if len(fix) == 0 {
		s.noteTamper(key, false, nil)
		return
	}
	err := d.Do(ctx, "PUT", "/"+index+"/_settings", map[string]any{"index": fix}, nil)
	if err == nil {
		s.log.Warn("audit: took "+kind+" settings off the audit index; Signalith never sets them there", "index", index, "settings", fmt.Sprint(fix))
		f := maps.Clone(fields)
		f["removed"] = "true"
		// Raised each time it is taken off: setting it again is
		// tampering again.
		s.noteTamper(key, false, nil)
		s.raiseTamper(Event{Action: ActionTamper, Level: slog.LevelWarn.String(), Message: "audit.tamper: " + what + "; it was taken off", Fields: f})
		return
	}
	why := "it could not be taken off"
	var se *store.Error
	if errors.As(err, &se) && (se.Status == http.StatusForbidden || se.Status == http.StatusUnauthorized) {
		why += ", as Signalith's OpenSearch login may not change the audit index's settings; an OpenSearch admin must take it off"
	}
	s.noteTamper(key, true, func() Event {
		s.log.Warn("audit: the audit index has settings Signalith never sets, and they cannot be taken off", "index", index, "kind", kind, "err", err)
		f := maps.Clone(fields)
		f["removed"], f["error"] = "false", cut(err.Error(), 500)
		return Event{Action: ActionTamper, Level: slog.LevelWarn.String(), Message: "audit.tamper: " + what + "; " + why, Fields: f}
	})
}

// noteTamper notes whether the tampering key names is there now, and
// raises the record ev makes the first time it is, once until it is
// gone.
func (s *Sink) noteTamper(key string, present bool, ev func() Event) {
	s.mu.Lock()
	told := s.tampered[key]
	if !present {
		delete(s.tampered, key)
	} else {
		if s.tampered == nil {
			s.tampered = map[string]bool{}
		}
		s.tampered[key] = true
	}
	s.mu.Unlock()
	if present && !told && ev != nil {
		s.raiseTamper(ev())
	}
}

// raiseTamper logs an audit.tamper record the sink made, and hands it to
// the tap at once, as OpenSearch may refuse it.
func (s *Sink) raiseTamper(ev Event) {
	s.Add(ev)
	if tap := s.tapped(); tap != nil {
		s.mu.Lock()
		ev = s.fillLocked(ev)
		s.mu.Unlock()
		tap(ev)
	}
}

// indexSetting returns an index setting from GET _settings, nested
// ({"blocks":{"write":"true"}}) or flat ({"blocks.write":"true"}).
func indexSetting(set map[string]any, group, name string) any {
	if v, ok := set[group+"."+name]; ok {
		return v
	}
	if g, ok := set[group].(map[string]any); ok {
		return g[name]
	}
	return nil
}

// on reports whether a setting's value is true: OpenSearch gives it as a
// string.
func on(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true")
	}
	return false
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
