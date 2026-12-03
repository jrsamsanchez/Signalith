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

	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/query"
)

// Events that arrive late.
//
// A scheduled run searches the events of its window, [slot-lookback,
// slot), that are stored when it runs. An event stored later than every
// run whose window it falls in would never be looked at: the backlog an
// agent sends after an outage, a laptop that was offline, a slow relay,
// a syslog event kept in the spool while OpenSearch refused writes
// (DET3-01). Ingest stamps such an event with when it was written
// (ingest.StoredField, set when that is more than ingest's receivedMark
// from the event's own time, and for every event while writes are slow).
//
// A run's window leaves out the events written after its slot ended. Each
// scheduled run then asks which events were written since the run before
// it (with lateOverlap to spare) that fall in the windows of earlier
// slots, and runs those slots again, oldest first: each over its own
// window, with every event stored by now, as it would have run had they
// been on time. A rule that counts counts the late events with the events
// of the same window that came in time, and a rule that joins or reads
// other searches runs as it did. A slot run again raises its findings
// under its own slot, so the findings it raised before are not raised
// twice, and running it again later raises nothing more.
//
// A run takes at most maxLateRuns slots, and stops early when half its
// time is used; the rest wait in the rule's run state (late_slots) for
// the next runs. When the question itself fails (a failing shard), the
// run still searches its window, and the next run asks again from where
// this one asked.

const (
	// maxLateRuns is how many earlier slots one run runs again.
	maxLateRuns = 48
	// maxLateSlots is how many slots wait to be run again; beyond it the
	// oldest are dropped, and counted (late_dropped).
	maxLateSlots = 1000
	// lateOverlap is how far before the slot before it a run asks back
	// for events written: past the store's write timeout, so an event
	// whose write began before the last run but that was stored after it
	// is still asked for. A slot asked for twice runs twice, which
	// raises nothing more.
	lateOverlap = 2 * time.Minute
)

// lateWork is what a scheduled run carries over from the last one: the
// slots still to run again, and where to ask for written events from
// when the last question failed.
type lateWork struct {
	slots []time.Time
	from  time.Time
}

// lateOutcome is what a run did with late events, kept for the next.
type lateOutcome struct {
	events  int64       // late events found
	runs    int         // earlier slots run again
	slots   []time.Time // still to run again
	from    time.Time   // ask from here next time; zero when asked
	dropped int64       // slots dropped beyond maxLateSlots
	err     string      // why the question or a run of a slot failed
}

// takesLate says whether a run of q looks at late events: any query that
// searches events. A query that only makes or reads its own rows
// (inputlookup, makeresults) has none.
func takesLate(q *query.Query) bool {
	if q.Search != nil || q.Datamodel != "" || q.Index != "" || len(q.Commands) == 0 {
		return true
	}
	switch q.Commands[0].Name() {
	case "inputlookup", "makeresults", "eventcount":
		return false
	}
	return true
}

// readsOthers says whether q reads more than its own search: a subsearch,
// join, append or a search of its own in a command. Late events of any
// source can change its rows, so the question asks about every event.
func readsOthers(q *query.Query) bool {
	sub := false
	mark := func(*query.Subsearch) { sub = true }
	query.WalkSubsearches(q.Search, mark)
	for _, c := range q.Commands {
		switch c := c.(type) {
		case *query.Append, *query.Join, *query.Union, *query.Map, *query.MultiSearch:
			return true
		case *query.Where:
			query.WalkSubsearches(c.Expr, mark)
		}
		switch c.Name() {
		case "inputlookup", "from", "appendcols", "appendpipe", "set":
			return true
		}
	}
	return sub
}

// inTime limits a search to the events stored before slot ended: those
// written later are a later run's to take.
func inTime(slot time.Time) query.Expr {
	return &query.Not{Child: &query.Compare{Field: ingest.StoredField, Op: ">=", Value: ingest.FormatStored(slot)}}
}

// writtenIn matches the events stamped as written in [from, to).
func writtenIn(from, to time.Time) query.Expr {
	return &query.And{Children: []query.Expr{
		&query.Compare{Field: ingest.StoredField, Op: ">=", Value: ingest.FormatStored(from)},
		&query.Compare{Field: ingest.StoredField, Op: "<", Value: ingest.FormatStored(to)},
	}}
}

// lateSlots asks which earlier slots of d the events written in [from,
// slot) fall in: the slots ending after each event and no more than the
// lookback after it, before this one. sample is the sample-data scope
// (ScopeSample) a question about every event keeps.
func (s *Scheduler) lateSlots(ctx context.Context, d *Detection, q *query.Query, sample query.Expr, from, slot time.Time) ([]time.Time, int64, error) {
	sched, err := ParseDuration(d.Schedule)
	if err != nil || sched <= 0 {
		return nil, 0, err
	}
	earliest, _, err := Window(d, slot)
	if err != nil {
		return nil, 0, err
	}
	lookback := slot.Sub(earliest)
	oldest := slot.Add(-LateHorizon)
	if !oldest.Before(earliest) {
		return nil, 0, nil
	}
	// Buckets no longer than the schedule or a minute, so the slots
	// found are those the events fall in, give or take one.
	span := min(sched, time.Minute)
	secs := max(int64(span/time.Second), 1)
	probe, err := query.Parse(fmt.Sprintf("* | bin _time span=%ds | stats count by _time", secs))
	if err != nil {
		return nil, 0, err
	}
	probe.EventsOnly, probe.TimeZone = true, q.TimeZone
	if readsOthers(q) {
		probe.Search = andExpr(sample, writtenIn(from, slot))
	} else {
		probe.Search = andExpr(q.Search, writtenIn(from, slot))
		probe.Datamodel, probe.Index = q.Datamodel, q.Index
	}
	// Events in this run's window are its own.
	probe.Earliest, probe.Latest = oldest.UTC().Format(time.RFC3339), earliest.UTC().Format(time.RFC3339)
	res, err := s.Engine.Execute(ctx, probe)
	if err != nil {
		return nil, 0, err
	}
	step := time.Duration(secs) * time.Second
	var n int64
	set := map[time.Time]bool{}
	for _, row := range res.Rows {
		c, _ := number(row["count"])
		b, ok := timeOf(row["_time"])
		if c <= 0 || !ok {
			continue
		}
		n += int64(c)
		// Every slot whose window holds some time in [b, b+step).
		first := NextSlot(d.ID, sched, SlotAt(d.ID, sched, b))
		for e := first; e.Before(slot) && e.Before(b.Add(step+lookback)); e = NextSlot(d.ID, sched, e) {
			set[e.UTC()] = true
		}
	}
	out := make([]time.Time, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	slices.SortFunc(out, time.Time.Compare)
	return out, n, nil
}

// lateCount counts the events of q written in [from, to) before its
// window, as lateSlots asks about them.
func (s *Scheduler) lateCount(ctx context.Context, q *query.Query, sample query.Expr, from, slot time.Time) (int64, error) {
	earliest, err := windowStart(q)
	if err != nil {
		return 0, err
	}
	c, err := query.Parse("* | stats count")
	if err != nil {
		return 0, err
	}
	c.EventsOnly, c.TimeZone = true, q.TimeZone
	if readsOthers(q) {
		c.Search = andExpr(sample, writtenIn(from, slot))
	} else {
		c.Search = andExpr(q.Search, writtenIn(from, slot))
		c.Datamodel, c.Index = q.Datamodel, q.Index
	}
	c.Earliest, c.Latest = slot.Add(-LateHorizon).UTC().Format(time.RFC3339), earliest.UTC().Format(time.RFC3339)
	res, err := s.Engine.Execute(ctx, c)
	if err != nil || len(res.Rows) == 0 {
		return 0, err
	}
	n, _ := number(res.Rows[0]["count"])
	return int64(n), nil
}

// windowStart is the start of q's window, as prepare set it.
func windowStart(q *query.Query) (time.Time, error) {
	return time.Parse(time.RFC3339, q.Earliest)
}

// runLate runs the earlier slots late events fall in again (see the top
// of this file). q is the detection's query with its own search, scoped
// its search scoped to the sample marker.
func (s *Scheduler) runLate(ctx context.Context, d *Detection, spec runSpec, q *query.Query, scoped query.Expr, out *RunResult) lateOutcome {
	start := time.Now()
	budget := time.Duration(math.MaxInt64)
	if dl, ok := ctx.Deadline(); ok {
		budget = dl.Sub(start) / 2
	}
	horizon := spec.slot.Add(-LateHorizon)
	from := spec.slot.Add(-spec.arrived - lateOverlap)
	if f := spec.late.from; !f.IsZero() && f.Before(from) {
		from = f
	}
	from = later(from, horizon)
	var lo lateOutcome
	found, n, err := s.lateSlots(ctx, d, q, sampleScope(s.SampleMark), from, spec.slot)
	if err != nil {
		lo.from, lo.err = from, "asking for late events: "+err.Error()
		s.log().Warn("detection could not ask for late events; its window ran, the next run asks again", "detection", d.ID, "err", err)
	}
	lo.events = n
	if fresh := spec.slot.Add(-spec.arrived); n > 0 && from.Before(fresh) {
		// The question overlapped the last one's: count only the events
		// written since it, so each is counted once.
		if c, err := s.lateCount(ctx, q, sampleScope(s.SampleMark), fresh, spec.slot); err == nil {
			lo.events = c
		}
	}
	set := map[time.Time]bool{}
	for _, e := range append(slices.Clone(spec.late.slots), found...) {
		if e.After(horizon) && e.Before(spec.slot) {
			set[e.UTC()] = true
		}
	}
	todo := make([]time.Time, 0, len(set))
	for e := range set {
		todo = append(todo, e)
	}
	slices.SortFunc(todo, time.Time.Compare)
	i := 0
	own := q.Earliest
	defer func() { q.Earliest = own }()
	for ; i < len(todo) && lo.runs < maxLateRuns; i++ {
		if lo.runs > 0 && time.Since(start) > budget {
			break
		}
		if ctx.Err() != nil {
			break
		}
		e := todo[i]
		earliest, latest, err := Window(d, e)
		if err != nil {
			break
		}
		c := *q
		c.Search = andExpr(scoped, inTime(spec.slot))
		c.Earliest, c.Latest = earliest.UTC().Format(time.RFC3339), latest.UTC().Format(time.RFC3339)
		res, err := s.Engine.Execute(ctx, &c)
		if err != nil {
			lo.err = fmt.Sprintf("running the slot ending %s again for late events: %v", e.Format(time.RFC3339), err)
			s.log().Warn("detection could not run an earlier slot again for late events; the next run tries again", "detection", d.ID, "slot", e.Format(time.RFC3339), "err", err)
			break
		}
		q.Earliest = c.Earliest
		// Each slot is capped on its own, as its first run was.
		sub := &RunResult{Findings: []*findings.Finding{}, Partial: partialNote(res)}
		if err := s.raise(ctx, d, spec, q, res.Rows, e, earliest, latest, sub); err != nil {
			// Stopped (the lease was lost) or a write failed: this slot
			// and the rest wait for the next run.
			lo.err = err.Error()
			break
		}
		lo.runs++
		out.Results += len(res.Rows)
		if res.Sampled > 0 {
			out.Sampled, out.SampledOf = out.Sampled+res.Sampled, out.SampledOf+res.Matched
		}
		if out.Partial == "" {
			out.Partial = partialNote(res)
		}
		out.Findings = append(out.Findings, sub.Findings...)
		out.Risk += sub.Risk
		out.Throttled += sub.Throttled
		out.Duplicates += sub.Duplicates
		out.Suppressed += sub.Suppressed
		out.Capped = out.Capped || sub.Capped
	}
	lo.slots = todo[i:]
	if extra := len(lo.slots) - maxLateSlots; extra > 0 {
		lo.dropped = int64(extra)
		lo.slots = lo.slots[extra:]
		s.log().Warn("detection dropped the oldest earlier slots waiting to run again for late events", "detection", d.ID, "dropped", extra)
	}
	lo.slots = slices.Clone(lo.slots)
	return lo
}

// sampleScope is the filter ScopeSample adds for mark.
func sampleScope(mark string) query.Expr {
	q := &query.Query{}
	ScopeSample(q, mark)
	return q.Search
}

func andExpr(a, b query.Expr) query.Expr {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	return &query.And{Children: []query.Expr{a, b}}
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
