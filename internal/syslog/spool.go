// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package syslog

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/securefile"
)

// DefaultSpoolBytes bounds the spool on disk when Config.SpoolMaxBytes is
// zero.
const DefaultSpoolBytes = 1 << 30

// How long the replay waits between tries while OpenSearch refuses
// writes: from replayMinWait, doubling each time, up to replayMaxWait.
const (
	replayMinWait = time.Second
	replayMaxWait = time.Minute
)

// spool keeps batches of syslog events that OpenSearch refused for now
// (it was down, too busy, or blocked writes) in a private folder, one
// file per batch, until they can be written again. Like the audit spool
// (internal/audit), it survives a restart and is bounded: when a batch
// does not fit, the oldest batches are dropped to make room, and counted,
// so the receiver never waits for it. Its methods are safe for
// concurrent use.
type spool struct {
	dir string
	max int64

	mu      sync.Mutex
	files   []spoolFile // oldest first
	total   int64
	events  int64
	counter uint64
	// busy is the file being replayed, which the cap leaves alone.
	busy                       string
	spooled, replayed, dropped int64
	// gaveUp counts the events taken out after maxReplayTries tries
	// that OpenSearch refused for now while it took other events.
	gaveUp int64
	// skipped counts the files found on start that are not batches the
	// spool can read: links, pipes, folders, other names, too large.
	skipped int64

	// kick wakes the replay when a batch is added.
	kick chan struct{}
}

// spoolFile is one batch in the spool: batch-<number>.ndjson, the number
// 20 digits.
type spoolFile struct {
	name   string
	seq    uint64
	size   int64
	events int
}

// maxSpoolSeq bounds the batch numbers taken from file names, so a name
// cannot make the next number wrap around and sort first.
const maxSpoolSeq = 1 << 62

// maxSpoolFile is the most a batch file may hold: far more than a batch
// of the largest messages takes. The spool's own cap bounds it too.
const maxSpoolFile = 256 << 20

func spoolName(seq uint64) string { return fmt.Sprintf("batch-%020d.ndjson", seq) }

func parseSpoolName(name string) (uint64, bool) {
	rest, found := strings.CutPrefix(name, "batch-")
	if !found {
		return 0, false
	}
	rest, found = strings.CutSuffix(rest, ".ndjson")
	if !found || len(rest) != 20 {
		return 0, false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	seq, err := strconv.ParseUint(rest, 10, 64)
	return seq, err == nil && seq > 0 && seq < maxSpoolSeq
}

// openSpool makes dir private (making it when missing) and picks up the
// batches an earlier run left there. Only regular files with a batch
// name are read, each up to its size limit, and their events are
// counted from their lines; anything else (a link, a pipe, a device, a
// folder, a file too large) is left alone and counted in skipped.
func openSpool(dir string, maxBytes int64) (*spool, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultSpoolBytes
	}
	if err := securefile.MkdirPrivate(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	s := &spool{dir: dir, max: maxBytes, kick: make(chan struct{}, 1)}
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			s.skipped++
			continue
		}
		if strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".tmp") {
			// Half written when the server stopped.
			os.Remove(path)
			continue
		}
		seq, ok := parseSpoolName(name)
		if !ok {
			s.skipped++
			continue
		}
		data, err := s.readFile(name)
		if err != nil {
			s.skipped++
			continue
		}
		n := countLines(data)
		s.files = append(s.files, spoolFile{name: name, seq: seq, size: int64(len(data)), events: n})
		s.total += int64(len(data))
		s.events += int64(n)
		s.counter = max(s.counter, seq)
	}
	sort.Slice(s.files, func(i, j int) bool { return s.files[i].seq < s.files[j].seq })
	return s, nil
}

// readFile reads one batch file of the spool: a regular file only, never
// following a link or waiting on a pipe, and no larger than a batch may
// be.
func (s *spool) readFile(name string) ([]byte, error) {
	limit := min(s.max, maxSpoolFile)
	f, err := openNoFollow(filepath.Join(s.dir, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s is larger than a batch may be (%d bytes)", name, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than a batch may be (%d bytes)", name, limit)
	}
	return data, nil
}

// countLines counts a batch's events: its lines that are not empty.
func countLines(data []byte) int {
	n := 0
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 {
			n++
		}
	}
	return n
}

// spooledEvent is how an event is kept in the spool. Received,
// DroppedFields and Tries came later: a line without them (from an
// older version) reads as arriving when it is read, with no fields left
// out and no tries.
type spooledEvent struct {
	Time       time.Time      `json:"time"`
	Model      string         `json:"model"`
	Fields     map[string]any `json:"fields"`
	DeviceTime time.Time      `json:"device_time,omitzero"`
	Origin     ingest.Origin  `json:"origin,omitzero"`
	ID         string         `json:"id"`
	// Received is when the event arrived (ingest.Event.Arrived), so the
	// event stores its arrival in signalith_received, not the replay's
	// time (ING3-07).
	Received time.Time `json:"received,omitzero"`
	// DroppedFields counts the fields left out of the event before it
	// was spooled; dropped_fields itself is one only Signalith sets, so
	// it is not kept among Fields.
	DroppedFields int64 `json:"dropped_fields,omitempty"`
	// Tries counts the replays in which OpenSearch refused the event for
	// now, for a reason about the event, while it took other events, and
	// FirstTry is when the first of them was (see maxReplayTries).
	Tries    int       `json:"tries,omitempty"`
	FirstTry time.Time `json:"first_try,omitzero"`
}

// replayTry is a spooled event's counted tries, and when the first was.
type replayTry struct {
	n     int
	first time.Time
}

// encode returns events as spool lines, and how many it could encode;
// see encodeTries.
func encode(events []ingest.Event) ([]byte, int) {
	return encodeTries(events, nil, time.Now())
}

// sane returns t as a try's tries, clamped: never negative, and with a
// first try no later than now (and now when tries were counted without
// one, as by an older version).
func (t replayTry) sane(now time.Time) replayTry {
	if t.n <= 0 {
		return replayTry{}
	}
	if t.first.IsZero() || t.first.After(now) {
		t.first = now
	}
	return t
}

// encodeTries returns events as spool lines, with the tries given (nil:
// none), and how many it could encode. Each event gets a document ID
// when it has none, so a batch written again after a write that may have
// arrived is stored once, and its arrival: Arrived, else the Received an
// earlier write gave it, else now. The fields only Signalith sets are
// left out: the pipeline sets them again, from the event's origin, when
// the batch is written; dropped_fields is kept apart, as DroppedFields.
func encodeTries(events []ingest.Event, tries []replayTry, now time.Time) ([]byte, int) {
	var buf bytes.Buffer
	n := 0
	for i, ev := range events {
		rec := spooledEvent{Time: ev.Time, Model: ev.Model, DeviceTime: ev.DeviceTime, Origin: ev.Origin, ID: ev.ID,
			Received: ev.Arrived, DroppedFields: ev.DroppedFields, Fields: make(map[string]any, len(ev.Fields))}
		if rec.Received.IsZero() {
			rec.Received = ev.Received
		}
		if rec.Received.IsZero() {
			rec.Received = now
		}
		if d, ok := ev.Fields["dropped_fields"].(int64); ok && d > rec.DroppedFields {
			rec.DroppedFields = d
		}
		if i < len(tries) {
			t := tries[i].sane(now)
			rec.Tries, rec.FirstTry = t.n, t.first
		}
		for k, v := range ev.Fields {
			if !ingest.Reserved(k) {
				rec.Fields[k] = v
			}
		}
		if rec.ID == "" {
			rec.ID = rand.Text()
		}
		line, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
		n++
	}
	return buf.Bytes(), n
}

// decode reads spool lines back as events, and counts the lines it could
// not read.
func decode(data []byte) ([]ingest.Event, int) {
	out, _, bad := decodeTries(data)
	return out, bad
}

// decodeTries reads spool lines back as events, with each event's tries,
// and counts the lines it could not read.
func decodeTries(data []byte) ([]ingest.Event, []replayTry, int) {
	now := time.Now()
	var out []ingest.Event
	var tries []replayTry
	bad := 0
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var rec spooledEvent
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if dec.Decode(&rec) != nil || rec.Time.IsZero() {
			bad++
			continue
		}
		if rec.Fields == nil {
			rec.Fields = map[string]any{}
		}
		// Numbers come back as the integers or decimals they were.
		for k, v := range rec.Fields {
			if num, ok := v.(json.Number); ok {
				if i, err := num.Int64(); err == nil {
					rec.Fields[k] = i
				} else if f, err := num.Float64(); err == nil {
					rec.Fields[k] = f
				}
			}
		}
		out = append(out, ingest.Event{Time: rec.Time, Model: rec.Model, Fields: rec.Fields, DeviceTime: rec.DeviceTime, Origin: rec.Origin, ID: rec.ID,
			Arrived: rec.Received, DroppedFields: max(rec.DroppedFields, 0)})
		tries = append(tries, replayTry{n: rec.Tries, first: rec.FirstTry}.sane(now))
	}
	return out, tries, bad
}

// add spools a batch. When it does not fit, the oldest batches are
// dropped to make room; a batch larger than the whole spool is dropped
// itself. It returns how many events were dropped, and an error when the
// batch could not be written (the disk is full, say).
func (s *spool) add(events []ingest.Event) (dropped int, err error) {
	data, n := encode(events)
	if n == 0 {
		return 0, nil
	}
	size := int64(len(data))
	s.mu.Lock()
	defer s.mu.Unlock()
	if size > s.max {
		s.dropped += int64(n)
		return n, nil
	}
	for s.total+size > s.max {
		i := 0
		if len(s.files) > 0 && s.files[0].name == s.busy {
			i = 1
		}
		if i >= len(s.files) {
			break
		}
		f := s.files[i]
		s.files = append(s.files[:i], s.files[i+1:]...)
		s.removeLocked(f)
		s.dropped += int64(f.events)
		dropped += f.events
	}
	if s.total+size > s.max {
		// Only the batch being replayed is left, and this one does not
		// fit beside it.
		s.dropped += int64(n)
		return dropped + n, nil
	}
	s.counter++
	f := spoolFile{name: spoolName(s.counter), seq: s.counter, size: size, events: n}
	if err := securefile.Replace(filepath.Join(s.dir, f.name), data); err != nil {
		return dropped, err
	}
	s.files = append(s.files, f)
	s.total += size
	s.events += int64(n)
	s.spooled += int64(n)
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return dropped, nil
}

// removeLocked deletes f's file and takes it off the totals; f is no
// longer in s.files.
func (s *spool) removeLocked(f spoolFile) {
	s.total -= f.size
	s.events -= int64(f.events)
	if err := os.Remove(filepath.Join(s.dir, f.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Windows may still hold a file just read: try once more.
		time.Sleep(50 * time.Millisecond)
		os.Remove(filepath.Join(s.dir, f.name))
	}
}

// next returns the oldest batch and marks it busy, so the cap leaves it
// alone while it is replayed; false when the spool is empty.
func (s *spool) next() (spoolFile, bool) { return s.nextAfter(0) }

// nextAfter returns the oldest batch numbered after seq and marks it
// busy; false when there is none.
func (s *spool) nextAfter(seq uint64) (spoolFile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.files {
		if f.seq > seq {
			s.busy = f.name
			return f, true
		}
	}
	return spoolFile{}, false
}

// take marks f busy again, when it is still in the spool, and returns it
// as it is now.
func (s *spool) take(f spoolFile) (spoolFile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.indexLocked(f.name)
	if i < 0 {
		return spoolFile{}, false
	}
	s.busy = f.name
	return s.files[i], true
}

// read returns a batch's events, and how many lines of it could not be
// read.
func (s *spool) read(f spoolFile) ([]ingest.Event, int, error) {
	events, _, bad, err := s.readTries(f)
	return events, bad, err
}

// readTries is read, with each event's tries.
func (s *spool) readTries(f spoolFile) ([]ingest.Event, []replayTry, int, error) {
	data, err := s.readFile(f.name)
	if err != nil {
		return nil, nil, 0, err
	}
	events, tries, bad := decodeTries(data)
	return events, tries, bad, nil
}

// release leaves a busy batch in the spool, to try again later.
func (s *spool) release() {
	s.mu.Lock()
	s.busy = ""
	s.mu.Unlock()
}

// done takes a replayed batch out of the spool, counting replayed events
// as written, and keeps the events in rest, which OpenSearch refused for
// now, in its place to try again. It returns an error when rest could not
// be kept.
func (s *spool) done(f spoolFile, replayed int, rest []ingest.Event) error {
	return s.doneTries(f, replayed, rest, nil, 0)
}

// doneTries is done, keeping each event of rest with its tries, and
// counting gaveUp events taken out after too many tries.
func (s *spool) doneTries(f spoolFile, replayed int, rest []ingest.Event, tries []replayTry, gaveUp int) error {
	var data []byte
	var n int
	if len(rest) > 0 {
		data, n = encodeTries(rest, tries, time.Now())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busy = ""
	s.replayed += int64(replayed)
	s.gaveUp += int64(gaveUp)
	i := s.indexLocked(f.name)
	if i < 0 {
		return nil
	}
	var err error
	if n > 0 {
		// In its place, so it stays the oldest.
		if err = securefile.Replace(filepath.Join(s.dir, f.name), data); err == nil {
			nf := spoolFile{name: f.name, seq: f.seq, size: int64(len(data)), events: n}
			s.total += nf.size - f.size
			s.events += int64(n - f.events)
			s.files[i] = nf
			return nil
		}
	}
	s.files = append(s.files[:i], s.files[i+1:]...)
	s.removeLocked(f)
	return err
}

func (s *spool) indexLocked(name string) int {
	for i, f := range s.files {
		if f.name == name {
			return i
		}
	}
	return -1
}

// empty reports whether no batch is waiting.
func (s *spool) empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.files) == 0
}

// spoolStats is what the spool holds and has done, for Stats.
type spoolStats struct {
	spooled, replayed, dropped, events, bytes, max, skipped, gaveUp int64
}

func (s *spool) stats() spoolStats {
	if s == nil {
		return spoolStats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return spoolStats{spooled: s.spooled, replayed: s.replayed, dropped: s.dropped, events: s.events, bytes: s.total, max: s.max, skipped: s.skipped,
		gaveUp: s.gaveUp}
}
