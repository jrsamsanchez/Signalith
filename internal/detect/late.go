// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/query"
)

// Events that arrive late.
//
// A scheduled run searches the events of its window, [slot-lookback,
// slot), that are stored when it runs. An event stored later than every
// run whose window it falls in would never be looked at: the backlog an
// agent sends after an outage, a laptop that was offline, a slow relay
// (DET3-01). Ingest stamps such an event with when it was written
// (ingest.StoredField, set when that is more than ingest's receivedMark
// from the event's own time; a syslog event kept in the spool while
// OpenSearch refused writes is written when the spool is replayed), so
// each scheduled run also takes the events written during its slot,
// [slot-schedule, slot),
// whose time is before its window, up to LateHorizon back. Each event
// that arrived late is so taken by exactly one run, the first whose slot
// ends after it arrived, as by the run whose window it falls in had it
// been on time. A run's window in turn leaves out the events that arrived
// after its slot ended, which a later run takes.
//
// A rule that counts (stats, eventstats, timechart ...) counts the late
// events by their own time instead: in spans as long as its window, each
// searched on its own, so a threshold sees what one window of the time
// they happened would have held, not a day of backlog added up.

// lateEvents is what lateSince found: how many late events the run
// takes, and the oldest one's time, to the minute.
type lateEvents struct {
	n       int64
	oldest  time.Time
	arrived query.Expr // arrived during the slot (arrivedIn)
	// spans, for a rule that counts, are the stretches of time its late
	// events fall in, oldest first, each searched on its own (lateSpans).
	spans []lateSpan
}

// lateSpan is a stretch of time [from, to) a counting rule searches for
// late events. slot (its end) keys its findings, so a run of the slot
// again raises the same ones.
type lateSpan struct {
	from, to time.Time
}

// maxLateSpans caps the searches a counting rule's run makes for late
// events. Spans beyond it, the oldest, are searched as one.
const maxLateSpans = 48

// lateSince counts the events that arrived during the slot ending at
// slot of length every and that happened before the window, which
// starts at earliest: those the rule's search q matches, up to
// LateHorizon back. It finds none for a query that reads other sources
// as well (a subsearch, join, append or a command that makes its own
// rows), whose time range must stay the window.
func (s *Scheduler) lateSince(ctx context.Context, q *query.Query, slot time.Time, every time.Duration, earliest time.Time) (lateEvents, error) {
	from := slot.Add(-LateHorizon)
	if !from.Before(earliest) || !lateReady(q) {
		return lateEvents{}, nil
	}
	probe, err := query.Parse("* | stats count, min(_time) as oldest")
	if err != nil {
		return lateEvents{}, err
	}
	arrived := arrivedIn(slot.Add(-every), slot)
	if span := slot.Sub(earliest); counts(q) && span > 0 {
		return s.lateSpans(ctx, q, arrived, from, earliest, span)
	}
	probe.Search = andExpr(q.Search, arrived)
	probe.Datamodel, probe.Index, probe.TimeZone, probe.EventsOnly = q.Datamodel, q.Index, q.TimeZone, true
	probe.Earliest, probe.Latest = from.UTC().Format(time.RFC3339), earliest.UTC().Format(time.RFC3339)
	res, err := s.Engine.Execute(ctx, probe)
	if err != nil {
		return lateEvents{}, err
	}
	if len(res.Rows) == 0 {
		return lateEvents{}, nil
	}
	row := res.Rows[0]
	n, _ := number(row["count"])
	if n <= 0 {
		return lateEvents{}, nil
	}
	oldest, ok := timeOf(row["oldest"])
	if !ok || oldest.Before(from) || !oldest.Before(earliest) {
		oldest = from
	}
	return lateEvents{n: int64(n), oldest: oldest.UTC().Truncate(time.Minute), arrived: arrived}, nil
}

// lateSpans finds, for a rule that counts, the spans of the window's
// length (aligned to the epoch, so a run of the slot again finds the same
// ones) that its late events, from from to earliest, fall in.
func (s *Scheduler) lateSpans(ctx context.Context, q *query.Query, arrived query.Expr, from, earliest time.Time, span time.Duration) (lateEvents, error) {
	secs := int64(span / time.Second)
	if secs <= 0 {
		secs = 1
	}
	probe, err := query.Parse(fmt.Sprintf("* | bin _time span=%ds | stats count by _time", secs))
	if err != nil {
		return lateEvents{}, err
	}
	probe.Search = andExpr(q.Search, arrived)
	probe.Datamodel, probe.Index, probe.TimeZone, probe.EventsOnly = q.Datamodel, q.Index, q.TimeZone, true
	probe.Earliest, probe.Latest = from.UTC().Format(time.RFC3339), earliest.UTC().Format(time.RFC3339)
	res, err := s.Engine.Execute(ctx, probe)
	if err != nil {
		return lateEvents{}, err
	}
	step := time.Duration(secs) * time.Second
	var starts []time.Time
	var n int64
	for _, row := range res.Rows {
		c, _ := number(row["count"])
		t, ok := timeOf(row["_time"])
		if c <= 0 || !ok {
			continue
		}
		n += int64(c)
		starts = append(starts, t.UTC())
	}
	if n == 0 {
		return lateEvents{}, nil
	}
	slices.SortFunc(starts, func(a, b time.Time) int { return a.Compare(b) })
	starts = slices.CompactFunc(starts, time.Time.Equal)
	clip := func(t time.Time) time.Time {
		if t.Before(from) {
			return from
		}
		if t.After(earliest) {
			return earliest
		}
		return t
	}
	var spans []lateSpan
	if extra := len(starts) - maxLateSpans; extra > 0 {
		spans = append(spans, lateSpan{from: clip(starts[0]), to: clip(starts[extra].Add(step))})
		starts = starts[extra+1:]
	}
	for _, b := range starts {
		spans = append(spans, lateSpan{from: clip(b), to: clip(b.Add(step))})
	}
	return lateEvents{n: n, oldest: spans[0].from, arrived: arrived, spans: spans}, nil
}

// counts says whether q counts or otherwise puts events together, so its
// results depend on how many events one search sees.
func counts(q *query.Query) bool {
	for _, c := range q.Commands {
		switch c.(type) {
		case *query.Stats, *query.EventStats, *query.StreamStats, *query.Timechart, *query.Chart, *query.Transaction, *query.Geostats:
			return true
		}
		if c.Name() == "tstats" {
			return true
		}
	}
	return false
}

// scope limits q, a scheduled run's search over its window [earliest,
// slot), to the events that were stored in time for it, and adds the
// late events lateSince found, back to their oldest.
func (l lateEvents) scope(q *query.Query, slot, earliest time.Time) {
	// An event that arrived after the slot ended is the next run's.
	inTime := &query.Not{Child: &query.Compare{Field: ingest.StoredField, Op: ">=", Value: ingest.FormatStored(slot)}}
	if l.n == 0 || len(l.spans) > 0 {
		// None, or a counting rule's, searched span by span (spanQuery).
		q.Search = andExpr(q.Search, inTime)
		return
	}
	// The window's events stored in time, or an event before it that
	// arrived during the slot.
	window := &query.Compare{Field: "_time", Op: ">=", Value: earliest.UTC().Format(time.RFC3339Nano)}
	q.Search = andExpr(q.Search, &query.Or{Children: []query.Expr{
		andExpr(window, inTime),
		l.arrived,
	}})
	q.Earliest = l.oldest.UTC().Format(time.RFC3339)
}

// spanQuery is the search of a counting rule's late events in sp: q's
// own search (base), of the events that arrived late during the slot.
func (l lateEvents) spanQuery(q *query.Query, base query.Expr, sp lateSpan) *query.Query {
	c := *q
	c.Search = andExpr(base, l.arrived)
	c.Earliest, c.Latest = sp.from.UTC().Format(time.RFC3339), sp.to.UTC().Format(time.RFC3339)
	return &c
}

// arrivedIn matches the events that arrived late in [from, to).
func arrivedIn(from, to time.Time) query.Expr {
	return &query.And{Children: []query.Expr{
		&query.Compare{Field: ingest.StoredField, Op: ">=", Value: ingest.FormatStored(from)},
		&query.Compare{Field: ingest.StoredField, Op: "<", Value: ingest.FormatStored(to)},
	}}
}

func andExpr(a, b query.Expr) query.Expr {
	if a == nil {
		return b
	}
	return &query.And{Children: []query.Expr{a, b}}
}

// lateReady says whether a scheduled run of q may take late events: its
// rows come from its own search alone, so widening its time range back
// to the late events changes nothing else.
func lateReady(q *query.Query) bool {
	sub := false
	mark := func(*query.Subsearch) { sub = true }
	query.WalkSubsearches(q.Search, mark)
	for _, c := range q.Commands {
		switch c := c.(type) {
		case *query.Append, *query.Join, *query.Union, *query.Map, *query.MultiSearch:
			return false
		case *query.Where:
			query.WalkSubsearches(c.Expr, mark)
		}
		switch c.Name() {
		case "inputlookup", "makeresults", "tstats", "eventcount", "from", "appendcols":
			return false
		}
	}
	return !sub
}

func number(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil
	}
	f, err := strconv.ParseFloat(fmt.Sprint(v), 64)
	return f, err == nil
}

// timeOf reads a time a search returned: epoch seconds or RFC 3339.
func timeOf(v any) (time.Time, bool) {
	if s, ok := v.(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t, true
		}
	}
	f, ok := number(v)
	if !ok || math.IsNaN(f) || f <= 0 {
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}
