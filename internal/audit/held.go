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
	"net/url"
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
// a write block is what makes them fail. With the template check on
// (CheckTemplate), it also looks for audit index names that are aliases,
// reports other index templates that would change where or how audit
// records are stored, and puts the audit template back.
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
	if !check {
		return
	}
	lines, err := AliasTampered(ctx, d, prefix, s.now())
	s.noteCheck("aliases", "the check of the audit index names for aliases", err)
	if err == nil {
		s.noteTamperRepeat("alias:"+prefix, len(lines) > 0, func() Event {
			return Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
				Message: "audit.tamper: an audit index name is an alias of another index; the audit login does not write there, and an OpenSearch admin must remove the alias",
				Fields:  map[string]string{"index": Pattern(prefix), "detail": cut(strings.Join(lines, "; "), 500)}}
		})
	}
	s.reportStrayTemplates(ctx, d, prefix)
	s.checkTemplate(ctx, d, prefix, replicas)
}

// checkTemplate compares the audit indices' template with Template: one
// changed so that a new month's index starts with a pipeline or a block,
// or other mappings, is raised while it stays so (again each
// TamperRepeat), and saved again.
func (s *Sink) checkTemplate(ctx context.Context, d settingsDoer, prefix, replicas string) {
	lines, err := TemplateTampered(ctx, d, prefix, replicas, s.now())
	s.noteCheck("template", "the check of the audit indices' index template", err)
	if err != nil {
		return
	}
	bad := len(lines) > 0
	s.noteTamperRepeat("template:"+prefix, bad, func() Event {
		return Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
			Message: "audit.tamper: the audit indices' index template was changed from the one Signalith saves",
			Fields:  map[string]string{"index": Pattern(prefix), "detail": cut(strings.Join(lines, "; "), 500)}}
	})
	if bad {
		if err := EnsureTemplate(ctx, d, prefix, replicas); err != nil {
			s.log.Warn("audit: cannot save the audit indices' template again", "err", err)
		}
	}
}

// reportStrayTemplates raises the index templates StrayTemplates finds,
// again each TamperRepeat while they are there. They are not deleted: on
// an OpenSearch other software shares, one may be someone else's, and the
// audit login creates each month's index with the settings and mappings
// that matter named in the request, which win over any template.
func (s *Sink) reportStrayTemplates(ctx context.Context, d settingsDoer, prefix string) {
	stray, err := StrayTemplates(ctx, d, prefix)
	s.noteCheck("templates", "the check of the index templates that match audit indices", err)
	if err != nil {
		return
	}
	present := map[string]bool{}
	for _, t := range stray {
		key := "stray:" + prefix + ":" + t.Name
		present[key] = true
		s.noteTamperRepeat(key, true, func() Event {
			return Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
				Message: "audit.tamper: an index template would change where or how audit records are stored; an OpenSearch admin must remove it or lower its priority",
				Fields:  map[string]string{"index": Pattern(prefix), "template": cut(t.String(), 500), "removed": "false"}}
		})
	}
	s.mu.Lock()
	for k := range s.tamperedAt {
		if strings.HasPrefix(k, "stray:"+prefix+":") && !present[k] {
			delete(s.tamperedAt, k)
		}
	}
	s.mu.Unlock()
}

// TamperRepeat is how often tampering that lasts is raised again; a
// variable for tests.
var TamperRepeat = time.Hour

// CheckFailedAfter is how many checks of one kind in a row may fail
// before an audit.check_failed record says so (a check runs every
// HealEvery); a variable for tests.
var CheckFailedAfter = 3

// checkFailures counts the failures in a row of one of the heal's
// checks.
type checkFailures struct {
	n      int
	logged time.Time
	told   bool
}

// noteCheck notes whether the heal's check name (what it checks) ran. A
// check that keeps failing, such as one OpenSearch refuses for good,
// would leave what it looks for unnoticed: the failure is logged (at
// most once each TamperRepeat), and after CheckFailedAfter in a row an
// audit.check_failed record says so, once until it runs again.
func (s *Sink) noteCheck(name, what string, err error) {
	s.mu.Lock()
	f := s.checks[name]
	if err == nil {
		delete(s.checks, name)
		s.mu.Unlock()
		return
	}
	if errors.Is(err, context.Canceled) {
		s.mu.Unlock()
		return
	}
	if f == nil {
		if s.checks == nil {
			s.checks = map[string]*checkFailures{}
		}
		f = &checkFailures{}
		s.checks[name] = f
	}
	f.n++
	now := s.now()
	logIt := f.logged.IsZero() || now.Sub(f.logged) >= TamperRepeat
	if logIt {
		f.logged = now
	}
	raise := !f.told && f.n >= CheckFailedAfter
	if raise {
		f.told = true
	}
	n := f.n
	s.mu.Unlock()
	if logIt {
		s.log.Warn("audit: "+what+" could not run", "failures", n, "err", err)
	}
	if raise {
		s.raiseTamper(Event{Action: ActionCheckFailed, Level: slog.LevelWarn.String(),
			Message: "audit.check_failed: " + what + " could not run " + strconv.Itoa(n) + " times in a row, so tampering it looks for would go unnoticed",
			Fields:  map[string]string{"check": name, "failures": strconv.Itoa(n), "reason": cut(err.Error(), 500)}})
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
	if err := s.makeIndices(ctx, client, docs); err != nil {
		s.log.Debug("audit: the records OpenSearch refused stay kept", "err", err)
		keep, docs = evs, nil
	}
	for len(docs) > 0 {
		batch, batchEvs := docs[:min(bulkSize, len(docs))], evs[:min(bulkSize, len(docs))]
		docs, evs = docs[len(batch):], evs[len(batch):]
		if err := createOnly(batch); err != nil {
			keep = append(append(keep, batchEvs...), evs...)
			break
		}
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

// healIndex takes any ingest pipeline and any block set through the API
// (index.blocks.write, read_only, read) off an audit index: Signalith
// sets none there, and either makes OpenSearch refuse every record. Each
// is a sign of tampering, raised as an audit.tamper record (handed to the
// tap at once): when it is taken off, and once while it cannot be, such
// as when Signalith's login may not change the index's settings. The
// read_only_allow_delete block OpenSearch sets itself when its disk is
// full is left alone, unless no disk of the cluster is anywhere near
// full (diskHigh): OpenSearch lifts it once there is room, and the
// audit.refused record of the flushes that fail says so. It also raises,
// while they last, settings that would have the retention policy delete
// the index early or not at all (checkRetention). A name that is an alias
// of another index is left alone here (see AliasTampered).
func (s *Sink) healIndex(ctx context.Context, d settingsDoer, index string) {
	var out map[string]struct {
		Settings struct {
			Index map[string]any `json:"index"`
		} `json:"settings"`
	}
	if err := d.Do(ctx, "GET", "/"+index+"/_settings", nil, &out); err != nil {
		return
	}
	v, ok := out[index]
	if !ok {
		return
	}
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
	for _, k := range []string{"write", "read_only", "read", "read_only_allow_delete"} {
		if !on(indexSetting(set, "blocks", k)) {
			continue
		}
		if k == "read_only_allow_delete" && diskHigh(ctx, d) {
			continue
		}
		blocks["blocks."+k] = false
		names = append(names, "index.blocks."+k)
	}
	s.fixIndex(ctx, d, index, "block", blocks, map[string]string{"index": index, "blocks": strings.Join(names, ",")},
		"a block ("+strings.Join(names, ", ")+") was set on the audit index, making OpenSearch refuse audit records")
	s.checkRetention(ctx, d, index, set)
}

// checkRetention raises, while they last, settings of an audit index that
// would have the audit retention policy delete it early (a creation date
// before its month, from which the policy counts its age) or not at all
// (ISM's auto_manage off, or another ISM policy managing it). Signalith's
// login cannot change them: an OpenSearch admin must.
func (s *Sink) checkRetention(ctx context.Context, d settingsDoer, index string, set map[string]any) {
	s.mu.Lock()
	prefix := s.prefix
	s.mu.Unlock()
	var lines []string
	if ms, err := strconv.ParseInt(fmt.Sprint(set["creation_date"]), 10, 64); err == nil {
		created := time.UnixMilli(ms).UTC()
		if start, ok := indexMonth(prefix, index); ok && created.Before(start.Add(-48*time.Hour)) {
			lines = append(lines, "its creation date, "+created.Format(time.RFC3339)+", is before its month, so the retention policy would delete it early")
		}
		if created.After(s.now().Add(48 * time.Hour)) {
			lines = append(lines, "its creation date, "+created.Format(time.RFC3339)+", is in the future")
		}
	}
	if v := nestedSetting(set, "plugins", "index_state_management", "auto_manage"); v != nil && !on(v) {
		lines = append(lines, "index.plugins.index_state_management.auto_manage is "+fmt.Sprint(v)+", so the retention policy does not manage it")
	}
	if p := ismPolicyOf(ctx, d, index); p != "" && p != ISMPolicyID(prefix) {
		lines = append(lines, "it is managed by the ISM policy "+p+", not "+ISMPolicyID(prefix))
	}
	s.noteTamperRepeat(index+"|retention", len(lines) > 0, func() Event {
		return Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
			Message: "audit.tamper: the audit index has settings that change when it is deleted; an OpenSearch admin must put them right",
			Fields:  map[string]string{"index": index, "detail": cut(strings.Join(lines, "; "), 500)}}
	})
}

// indexMonth returns the first instant of an audit index's month.
func indexMonth(prefix, index string) (time.Time, bool) {
	m, ok := strings.CutPrefix(index, prefix+"_audit-")
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse("2006.01", m)
	return t, err == nil
}

// ismPolicyOf returns the ISM policy that manages index, "" when none
// does or Signalith's login may not ask (cluster:admin/opendistro/ism/
// managedindex/explain is not in signalith_server).
func ismPolicyOf(ctx context.Context, d settingsDoer, index string) string {
	var out map[string]json.RawMessage
	if err := d.Do(ctx, "GET", "/_plugins/_ism/explain/"+index, nil, &out); err != nil {
		return ""
	}
	var e map[string]any
	if json.Unmarshal(out[index], &e) != nil {
		return ""
	}
	for _, k := range []string{"index.plugins.index_state_management.policy_id", "index.opendistro.index_state_management.policy_id", "policy_id"} {
		if p, ok := e[k].(string); ok && p != "" {
			return p
		}
	}
	return ""
}

// diskHigh reports whether a data disk of the cluster may be past the
// high watermark (5 points of room left for what it rounds), as when
// OpenSearch sets read_only_allow_delete itself; true whenever that
// cannot be told, such as with a watermark in bytes.
func diskHigh(ctx context.Context, d settingsDoer) bool {
	var settings struct {
		Persistent map[string]any `json:"persistent"`
		Transient  map[string]any `json:"transient"`
		Defaults   map[string]any `json:"defaults"`
	}
	if err := d.Do(ctx, "GET", "/_cluster/settings?include_defaults=true&flat_settings=true", nil, &settings); err != nil {
		return true
	}
	get := func(k string) string {
		for _, m := range []map[string]any{settings.Transient, settings.Persistent, settings.Defaults} {
			if v, ok := m[k]; ok {
				return fmt.Sprint(v)
			}
		}
		return ""
	}
	if get("cluster.routing.allocation.disk.threshold_enabled") == "false" {
		return true
	}
	high, ok := watermarkPercent(get("cluster.routing.allocation.disk.watermark.high"))
	if !ok {
		return true
	}
	var nodes []struct {
		Percent any `json:"disk.percent"`
	}
	if err := d.Do(ctx, "GET", "/_cat/allocation?format=json", nil, &nodes); err != nil || len(nodes) == 0 {
		return true
	}
	seen := false
	for _, n := range nodes {
		if n.Percent == nil {
			// Unassigned shards.
			continue
		}
		p, err := strconv.ParseFloat(fmt.Sprint(n.Percent), 64)
		if err != nil || p >= high-5 {
			return true
		}
		seen = true
	}
	return !seen
}

// watermarkPercent reads a disk watermark given as a percentage ("90%")
// or a ratio ("0.9") as a percentage.
func watermarkPercent(v string) (float64, bool) {
	if p, ok := strings.CutSuffix(v, "%"); ok {
		f, err := strconv.ParseFloat(p, 64)
		return f, err == nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 || f > 1 {
		return 0, false
	}
	return f * 100, true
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

// noteTamperRepeat is noteTamper for tampering raised again each
// TamperRepeat while it lasts.
func (s *Sink) noteTamperRepeat(key string, present bool, ev func() Event) {
	s.mu.Lock()
	at, told := s.tamperedAt[key]
	due := present && (!told || s.now().Sub(at) >= TamperRepeat)
	switch {
	case !present:
		delete(s.tamperedAt, key)
	case due:
		if s.tamperedAt == nil {
			s.tamperedAt = map[string]time.Time{}
		}
		s.tamperedAt[key] = s.now()
	}
	s.mu.Unlock()
	if due && ev != nil {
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

// nestedSetting returns an index setting from GET _settings by its
// path, nested or flat at any level.
func nestedSetting(set map[string]any, path ...string) any {
	if len(path) == 0 {
		return nil
	}
	for i := len(path); i >= 1; i-- {
		v, ok := set[strings.Join(path[:i], ".")]
		if !ok {
			continue
		}
		if i == len(path) {
			return v
		}
		if m, ok := v.(map[string]any); ok {
			if r := nestedSetting(m, path[i:]...); r != nil {
				return r
			}
		}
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

// indexCreator creates an index, as store.Client.CreateIndex does.
type indexCreator interface {
	CreateIndex(ctx context.Context, name string, body any) error
}

// makeIndices creates, with the writer w, each audit index docs go to
// that this process has not made or found made yet, rather than leave
// OpenSearch to create it on the first write. A name that is an alias of
// another index (one a template gave an index Signalith's login made)
// cannot be created: the records are then not written there, but stay in
// the spool, and an audit.tamper record says so (B3). A writer that
// cannot create indices writes as before.
// createSettings are set on each audit index the audit login creates.
var createSettings = map[string]any{
	"index.blocks.write": false, "index.blocks.read_only": false, "index.blocks.read": false, "index.blocks.metadata": false,
	"index.blocks.read_only_allow_delete": false,
	"index.default_pipeline":              "_none", "index.final_pipeline": "_none",
}

func (s *Sink) markMade(index string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.made == nil {
		s.made = map[string]bool{}
	}
	s.made[index] = true
}

// readyToCreate reports whether index exists already as an index. When it
// does not, it first puts the audit template right (checkTemplate), and
// then refuses, raising audit.tamper, while any template would still
// shape the new index otherwise: another template above the audit one or
// naming an alias after an audit index, or the audit template changed in
// a way saving it again did not undo. A template can set what the create
// request does not name, such as a retention setting that would have the
// month deleted early, so the records stay in the spool instead, as for
// an alias, and are tried again with the next flush. A check that cannot
// run refuses too.
func (s *Sink) readyToCreate(ctx context.Context, d settingsDoer, prefix, replicas, index string) (bool, error) {
	var out map[string]json.RawMessage
	err := d.Do(ctx, http.MethodGet, "/"+url.PathEscape(index)+"/_settings", nil, &out)
	if err == nil {
		if _, ok := out[index]; ok {
			return true, nil
		}
		// An alias: the create below fails and says so.
		return false, nil
	}
	if !notFound(err) {
		return false, fmt.Errorf("could not check the audit index %s before creating it: %w", index, err)
	}
	s.checkTemplate(ctx, d, prefix, replicas)
	lines, err := TemplateTampered(ctx, d, prefix, replicas, s.now())
	if err != nil {
		return false, fmt.Errorf("could not check the audit template before creating %s: %w", index, err)
	}
	stray, err := StrayTemplates(ctx, d, prefix)
	if err != nil {
		return false, fmt.Errorf("could not check the index templates before creating %s: %w", index, err)
	}
	for _, t := range stray {
		lines = append(lines, "template "+t.String())
	}
	bad := len(lines) > 0
	s.noteTamperRepeat("create:"+index, bad, func() Event {
		return Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
			Message: "audit.tamper: a new audit index is not created while index templates would change it, so its audit records stay in the spool; an OpenSearch admin must remove or lower those templates",
			Fields:  map[string]string{"index": index, "detail": cut(strings.Join(lines, "; "), 500)}}
	})
	if bad {
		return false, fmt.Errorf("the audit index %s is not created while index templates would change it: %s", index, cut(strings.Join(lines, "; "), 300))
	}
	return false, nil
}

func (s *Sink) makeIndices(ctx context.Context, w Bulker, docs []store.IndexedDoc) error {
	c, ok := w.(indexCreator)
	if !ok {
		return nil
	}
	for _, d := range docs {
		s.mu.Lock()
		done := s.made[d.Index]
		prefix, replicas, reader := s.prefix, s.templateReplicas, s.client
		s.mu.Unlock()
		if done {
			continue
		}
		// A template changed in the minutes before a month starts would
		// shape its index before the next heal: look first.
		s.mu.Lock()
		check := s.templateCheck
		s.mu.Unlock()
		if r, ok := reader.(settingsDoer); ok && check {
			exists, err := s.readyToCreate(ctx, r, prefix, replicas, d.Index)
			if err != nil {
				return err
			}
			if exists {
				s.markMade(d.Index)
				continue
			}
		}
		tpl := Template(prefix, replicas)["template"].(map[string]any)
		// What the request names wins over any template: no block and no
		// pipeline, whatever a template says. (OpenSearch 2 refuses
		// index.creation_date in a create request; readyToCreate keeps a
		// template that would set it from shaping the index.)
		settings := maps.Clone(tpl["settings"].(map[string]any))
		maps.Copy(settings, createSettings)
		err := c.CreateIndex(ctx, d.Index, map[string]any{"settings": settings, "mappings": tpl["mappings"]})
		var se *store.Error
		if err == nil || errors.As(err, &se) && se.Status == http.StatusBadRequest && strings.Contains(se.Body, "resource_already_exists_exception") {
			s.markMade(d.Index)
			continue
		}
		var targets []string
		if r, ok := reader.(settingsDoer); ok {
			targets, _ = resolveName(ctx, r, d.Index)
		}
		alias := len(targets) > 0 || se != nil && strings.Contains(se.Body, "already exists as alias")
		if !alias {
			return fmt.Errorf("could not create the audit index %s before writing to it: %w", d.Index, err)
		}
		detail := "the audit index name " + d.Index + " is an alias"
		if len(targets) > 0 {
			detail = aliasLine(d.Index, targets)
		}
		s.noteTamperRepeat("alias-write:"+d.Index, true, func() Event {
			return Event{Action: ActionTamper, Level: slog.LevelWarn.String(),
				Message: "audit.tamper: an audit index name is an alias of another index, so the audit records for it stay in the spool; an OpenSearch admin must remove the alias",
				Fields:  map[string]string{"index": d.Index, "detail": cut(detail, 500), "error": cut(err.Error(), 300)}}
		})
		return fmt.Errorf("%s, so audit records are not written there: %w", detail, err)
	}
	return nil
}
