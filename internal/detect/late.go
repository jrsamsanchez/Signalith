// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"fmt"
	"math"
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
// (DET3-01). Ingest stamps such an event with when it arrived
// (ingest.ReceivedField, set when that is more than ingest's
// receivedMark from the event's own time), so each scheduled run also
// takes the events that arrived during its slot, [slot-schedule, slot),
// whose time is before its window, up to LateHorizon back. Each event
// that arrived late is so taken by exactly one run, the first whose slot
// ends after it arrived, as by the run whose window it falls in had it
// been on time. A run's window in turn leaves out the events that arrived
// after its slot ended, which a later run takes.
//
// A rule that counts (stats ... by ...) counts the late events with its
// window's, so a burst that arrived late is counted when it arrives.

// lateEvents is what lateSince found: how many late events the run
// takes, and the oldest one's time, to the minute.
type lateEvents struct {
	n       int64
	oldest  time.Time
	arrived query.Expr // arrived during the slot (arrivedIn)
}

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

// scope limits q, a scheduled run's search over its window [earliest,
// slot), to the events that were stored in time for it, and adds the
// late events lateSince found, back to their oldest.
func (l lateEvents) scope(q *query.Query, slot, earliest time.Time) {
	// An event that arrived after the slot ended is the next run's.
	inTime := &query.Not{Child: &query.Compare{Field: ingest.ReceivedField, Op: ">=", Value: slot.UTC().Format(time.RFC3339Nano)}}
	if l.n == 0 {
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

// arrivedIn matches the events that arrived late in [from, to).
func arrivedIn(from, to time.Time) query.Expr {
	return &query.And{Children: []query.Expr{
		&query.Compare{Field: ingest.ReceivedField, Op: ">=", Value: from.UTC().Format(time.RFC3339Nano)},
		&query.Compare{Field: ingest.ReceivedField, Op: "<", Value: to.UTC().Format(time.RFC3339Nano)},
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
