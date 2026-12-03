// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// EventRange is when the oldest and newest events of an index happened
// (@timestamp); both are zero for an index with none.
type EventRange struct {
	Oldest, Newest time.Time
}

// EventRanger is a Cluster that can read when the events of indices
// happened. A month of events is named after its month, but it may hold
// only a few days of it (a model that started sending mid-month, or one
// that is quiet): the page counts the days it really holds, and the disk
// guard may delete this month's index once its newest events are old
// enough. Without it, a month counts as every day of it.
type EventRanger interface {
	// EventRanges returns the EventRange of each index named; an index it
	// could not read is left out.
	EventRanges(ctx context.Context, indices []string) (map[string]EventRange, error)
}

// rangeTTL is how long an index's EventRange is used before it is read
// again; rangeKeep how long while its count of events is unchanged.
const (
	rangeTTL  = 5 * time.Minute
	rangeKeep = time.Hour
)

// rangeCache keeps the EventRanges read last.
type rangeCache struct {
	mu      sync.Mutex
	entries map[string]rangeEntry
}

type rangeEntry struct {
	r    EventRange
	docs int64
	at   time.Time
}

// eventRanges returns the EventRange of every monthly event index of ixs
// whose range could be read, from the cache while it is fresh.
func (m *Manager) eventRanges(ctx context.Context, ixs []IndexInfo, now time.Time) map[string]EventRange {
	er, ok := m.Cluster.(EventRanger)
	if !ok {
		return nil
	}
	out := map[string]EventRange{}
	c := &m.ranges
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]rangeEntry{}
	}
	present := map[string]bool{}
	var want []string
	docs := map[string]int64{}
	for _, ix := range ixs {
		if !EventMonth(m.Prefix, ix.Name) || ix.Unavailable {
			continue
		}
		present[ix.Name] = true
		docs[ix.Name] = ix.Docs
		e, found := c.entries[ix.Name]
		age := now.Sub(e.at)
		if found && age >= 0 && (age < rangeTTL || e.docs == ix.Docs && age < rangeKeep) {
			out[ix.Name] = e.r
			continue
		}
		want = append(want, ix.Name)
	}
	for name := range c.entries {
		if !present[name] {
			delete(c.entries, name)
		}
	}
	c.mu.Unlock()
	for len(want) > 0 {
		// A few dozen names per request keep its address short.
		n := min(len(want), 40)
		got, err := er.EventRanges(ctx, want[:n])
		if err != nil {
			m.Log.Debug("could not read when the events of monthly indices happened", "err", err)
			break
		}
		c.mu.Lock()
		for _, name := range want[:n] {
			if r, ok := got[name]; ok {
				out[name] = r
				c.entries[name] = rangeEntry{r: r, docs: docs[name], at: now}
			}
		}
		c.mu.Unlock()
		want = want[n:]
	}
	return out
}

// EventRanges reads the oldest and newest @timestamp of each index with
// one search: an aggregation per index.
func (o *OpenSearch) EventRanges(ctx context.Context, indices []string) (map[string]EventRange, error) {
	if len(indices) == 0 {
		return map[string]EventRange{}, nil
	}
	names := make([]string, len(indices))
	for i, ix := range indices {
		names[i] = esc(ix)
	}
	var out struct {
		Aggregations struct {
			Indices struct {
				Buckets []struct {
					Key    string `json:"key"`
					Oldest struct {
						Value *float64 `json:"value"`
					} `json:"oldest"`
					Newest struct {
						Value *float64 `json:"value"`
					} `json:"newest"`
				} `json:"buckets"`
			} `json:"indices"`
		} `json:"aggregations"`
	}
	err := o.Client.Do(ctx, http.MethodPost, "/"+strings.Join(names, ",")+"/_search?ignore_unavailable=true&allow_no_indices=true", map[string]any{
		"size": 0,
		"aggs": map[string]any{"indices": map[string]any{
			"terms": map[string]any{"field": "_index", "size": len(indices)},
			"aggs": map[string]any{
				"oldest": map[string]any{"min": map[string]any{"field": "@timestamp"}},
				"newest": map[string]any{"max": map[string]any{"field": "@timestamp"}},
			},
		}},
	}, &out)
	if err != nil {
		return nil, err
	}
	ms := func(v *float64) time.Time {
		if v == nil {
			return time.Time{}
		}
		return time.UnixMilli(int64(*v)).UTC()
	}
	got := map[string]EventRange{}
	// An index with no events has no bucket: its range is empty.
	for _, ix := range indices {
		got[ix] = EventRange{}
	}
	for _, b := range out.Aggregations.Indices.Buckets {
		if _, ok := got[b.Key]; ok {
			got[b.Key] = EventRange{Oldest: ms(b.Oldest.Value), Newest: ms(b.Newest.Value)}
		}
	}
	return got, nil
}

// EventRanges reads the @timestamp of the documents of each index; an
// index with a document without one is left out, as one that cannot be
// read.
func (m *Memory) EventRanges(_ context.Context, indices []string) (map[string]EventRange, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Fail["ranges"]; err != nil {
		return nil, err
	}
	out := map[string]EventRange{}
	for _, name := range indices {
		ix, ok := m.indices[name]
		if !ok {
			continue
		}
		var r EventRange
		// Documents it was only told the count of have no times.
		known := len(ix.docs) > 0 || ix.info.Docs == 0
		for _, d := range ix.docs {
			var src struct {
				At time.Time `json:"@timestamp"`
			}
			if json.Unmarshal(d.Source, &src) != nil || src.At.IsZero() {
				known = false
				break
			}
			if r.Oldest.IsZero() || src.At.Before(r.Oldest) {
				r.Oldest = src.At.UTC()
			}
			if src.At.After(r.Newest) {
				r.Newest = src.At.UTC()
			}
		}
		if known {
			out[name] = r
		}
	}
	return out, nil
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// guardMonth checks, before the disk guard deletes this month's index of
// events (d.guardBefore set), that it may: only the guard does, never a
// month that has not begun, and only when a fresh read shows its newest
// event dated before d.guardBefore, at least yesterday. It returns why
// not, or "".
func (m *Manager) guardMonth(ctx context.Context, d Decision, today time.Time) string {
	const recent = "this month's index holds events of the last days, which the disk guard never deletes"
	_, day, _ := ParseIndex(m.Prefix, d.Index)
	switch {
	case d.Rule != RuleGuard || !EventMonth(m.Prefix, d.Index) || day.After(today):
		return "today's and future days are never deleted"
	case d.guardBefore.After(today.AddDate(0, 0, -1)):
		return recent
	}
	er, ok := m.Cluster.(EventRanger)
	if !ok {
		return recent
	}
	got, err := er.EventRanges(ctx, []string{d.Index})
	if err != nil {
		return "could not read when the newest events of this month's index happened: " + err.Error()
	}
	r, ok := got[d.Index]
	if !ok || r.Newest.IsZero() || !startOfDay(r.Newest).Before(d.guardBefore) {
		return recent
	}
	return ""
}

// liftMonthBlocks lifts write blocks on this month's indices of events
// before a run plans. Only the disk guard sets one there (compaction and
// cold storage never touch the current month), just before it deletes
// the index; one still there is left by a run that stopped in between
// (the server died, or lifting it failed), and would keep the month's
// index from taking events until the month ends. A run that deletes the
// index after all blocks it again first. Restored indices, and indices
// under OpenSearch's flood-stage block, are left as they are, and so is
// a block no guard run set (see Manager.Claimed): someone set it on
// purpose.
func (m *Manager) liftMonthBlocks(ctx context.Context, st *state) {
	today := startOfDay(st.snap.Now)
	for i := range st.snap.Indices {
		ix := &st.snap.Indices[i]
		_, day, ok := ParseIndex(m.Prefix, ix.Name)
		if !ok || !EventMonth(m.Prefix, ix.Name) || !ix.WriteBlocked || ix.DiskBlocked || ix.Unavailable ||
			ix.Cold != nil || ix.RestoredUntil != "" || day.After(today) || monthEnd(day).Before(today) {
			continue
		}
		if ours, err := m.guardSet(ctx, ix.Name); err != nil {
			m.Log.Warn("retention: could not read whether a disk guard run left the write block on this month's index; the next run tries again", "index", ix.Name, "err", err)
			continue
		} else if !ours && m.Claimed == nil {
			if _, seen := m.leftBlocks.LoadOrStore(ix.Name, true); !seen {
				m.Log.Warn("retention: left the write block on this month's index of events as it is: this server cannot tell whether a disk guard run set it; "+
					"lift it in OpenSearch if nobody set it on purpose", "index", ix.Name)
			}
			continue
		} else if !ours {
			if _, seen := m.leftBlocks.LoadOrStore(ix.Name, true); !seen {
				m.Log.Info("retention: left the write block on this month's index of events as it is: no disk guard run set it", "index", ix.Name)
			}
			continue
		}
		if err := m.step(ctx, ix.Name, "thaw"); err != nil {
			m.Log.Warn("retention: did not lift the write block left on this month's index", "index", ix.Name, "err", err)
			continue
		}
		if err := m.Cluster.BlockWrites(ctx, ix.Name, false); err != nil {
			if !isFloodStage(err) {
				m.Log.Warn("retention: could not lift the write block left on this month's index", "index", ix.Name, "err", err)
			}
			continue
		}
		ix.WriteBlocked = false
		m.monthThawed(ctx, ix.Name)
		m.monthBlocksLifted.Add(1)
		m.Log.Warn("retention: lifted a write block left on this month's index of events by a disk guard run that did not finish",
			"index", ix.Name)
	}
}

// guardSet reports whether a disk guard run set the write block on this
// month's index: this server set it and did not lift it, or the last
// step claimed on the index is one of a guard run's. When it cannot tell
// (no Claimed), the block counts as someone's on purpose, and stays. A
// block set after this server made the index writable again, while the
// "thawed" claim could not be written, is not the guard's either.
func (m *Manager) guardSet(ctx context.Context, index string) (bool, error) {
	if _, ok := m.guardBlocked.Load(index); ok {
		return true, nil
	}
	if m.Claimed == nil {
		return false, nil
	}
	if _, ok := m.thawPending.Load(index); ok {
		m.noteThawed(ctx, index)
		return false, nil
	}
	step, err := m.Claimed(ctx, index)
	if err != nil {
		return false, err
	}
	return step != "" && step != stepThawed, nil
}

// stepThawed is the step claimed on this month's index once it takes
// writes again, so a block set after it is not taken for a guard run's.
const stepThawed = "thawed"

// monthThawed notes that this month's index takes writes again, or that
// a guard step on it left no block of the guard's.
func (m *Manager) monthThawed(ctx context.Context, index string) {
	m.guardBlocked.Delete(index)
	m.noteThawed(ctx, index)
}

// noteThawed claims stepThawed on index. When that fails, the last claim
// still names a guard step, so this server remembers that the index has
// no block of the guard's (guardSet) and tries again on the next run.
func (m *Manager) noteThawed(ctx context.Context, index string) {
	if m.Claimed == nil {
		return
	}
	if err := m.step(ctx, index, stepThawed); err != nil {
		if _, seen := m.thawPending.LoadOrStore(index, true); !seen {
			m.Log.Warn("retention: could not note that this month's index has no disk guard block; a block set on it later is left as it is, and the note is tried again on the next run",
				"index", index, "err", err)
		}
		return
	}
	m.thawPending.Delete(index)
}

// keepMonth is called when a disk guard step on this month's index ends
// with the index kept. A block the step set is lifted (thaw). Otherwise
// the step's claim must not make a block that is not the guard's look
// like one: unless the guard set the block that was already there
// (ours), or one this server set is still on (lifting it failed), the
// index is noted as thawed.
func (m *Manager) keepMonth(ctx context.Context, d Decision, set, ours bool) {
	_, blocked := m.guardBlocked.Load(d.Index)
	switch {
	case set:
		m.thaw(ctx, d, true)
	case d.writeBlock && ours, blocked:
	default:
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		m.noteThawed(cctx, d.Index)
	}
}

// blockMonth blocks writes to this month's index of events before the
// disk guard deletes it, and refreshes it so a read sees every event
// that landed before the block. It reports whether it set the block,
// which thaw lifts if the index is kept after all. Under OpenSearch's
// flood-stage block the index takes no writes anyway.
func (m *Manager) blockMonth(ctx context.Context, d Decision) (bool, error) {
	set := false
	if !d.writeBlock {
		err := m.Cluster.BlockWrites(ctx, d.Index, true)
		switch {
		case err == nil:
			set = true
			m.guardBlocked.Store(d.Index, true)
		case !isFloodStage(err):
			return false, fmt.Errorf("could not make this month's index read-only before deleting it, so it was kept: %w", err)
		}
	}
	if err := m.Cluster.Refresh(ctx, d.Index); err != nil {
		m.thaw(ctx, d, set)
		return false, fmt.Errorf("could not refresh this month's index before deleting it, so it was kept: %w", err)
	}
	return set, nil
}

// resealMonth blocks writes to this month's index after the last check
// found its newest event old enough while only OpenSearch's flood-stage
// block held it: OpenSearch may have lifted that since, so events could
// have landed. Refused because of the flood-stage block, nothing can
// have; set, it refreshes the index and checks its newest event again.
// It reports whether it set the block.
func (m *Manager) resealMonth(ctx context.Context, d Decision, today time.Time) (bool, error) {
	if err := m.Cluster.BlockWrites(ctx, d.Index, true); err != nil {
		if isFloodStage(err) {
			return false, nil
		}
		return false, fmt.Errorf("could not make this month's index read-only before deleting it, so it was kept: %w", err)
	}
	m.guardBlocked.Store(d.Index, true)
	if err := m.Cluster.Refresh(ctx, d.Index); err != nil {
		return true, fmt.Errorf("could not refresh this month's index before deleting it, so it was kept: %w", err)
	}
	if why := m.guardMonth(ctx, d, today); why != "" {
		return true, errors.New("refused: " + why)
	}
	return true, nil
}
