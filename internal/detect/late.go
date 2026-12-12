// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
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
// A rule whose lookback is longer than its schedule has windows that
// overlap: an event falls in lookback/schedule of them. Those it runs
// again are spaced half its lookback apart (lateGrid), so a burst of
// late events shorter than that falls whole in one of them, and one old
// event costs two or three runs, not hundreds.
//
// Running slots again is bounded, as anyone who can send events can
// date them in the past: a slot runs again at most once in lateRepeat,
// a run takes at most maxLateRuns slots and stops when half its time is
// used, a rule at most lateRunsPerHour in an hour, and every rule on a
// server together at most Scheduler.LateLimiter's rate, past a share each
// scheduler (each tenant) has of its own (lateShare). Slots go in the
// order found (lateOrder). What the bounds hold back waits in the rule's run state
// (late_slots); a slot waiting longer than LateHorizon is given up and
// counted (late_expired), as are the oldest beyond maxLateSlots
// (late_dropped). The rule's health, the Health page and the audit
// alert "Detections miss late events" say so, and name the senders of
// the late events when the bounds held slots back.
//
// When the question itself fails (a failing shard), the run still
// searches its window, and the next run asks again from where this one
// asked. A slot that fails to run again waits, and the run goes on with
// the others.

const (
	// maxLateRuns is how many earlier slots one run runs again.
	maxLateRuns = 12
	// lateRunsPerHour is how many earlier slots a rule runs again in an
	// hour.
	lateRunsPerHour = 60
	// DefaultLateRunsPerMinute is how many earlier slots the rules of a
	// server run again in a minute, all together.
	DefaultLateRunsPerMinute = 120
	// lateShare is how many earlier slots the rules of one scheduler (one
	// tenant) run again in a minute before they take from a LateLimiter
	// shared with others, so the rules of one cannot hold back another's.
	lateShare = 12
	// lateRepeat is how long after a slot ran again for late events it
	// may run again for more of them.
	lateRepeat = 10 * time.Minute
	// lateRemember is how long a slot that ran again goes after those
	// that did not.
	lateRemember = time.Hour
	// maxLateFails is how many runs of slots again may fail in one run
	// before it stops trying the others.
	maxLateFails = 2
	// maxLateSlots is how many slots wait to be run again; beyond it the
	// oldest are dropped, and counted (late_dropped).
	maxLateSlots = 1000
	// lateOverlap is how far before the slot before it a run asks back
	// for events written: past the store's write timeout, so an event
	// whose write began before the last run but that was stored after it
	// is still asked for. A slot asked for twice runs twice, which
	// raises nothing more.
	lateOverlap = 2 * time.Minute
	// lateSendersEvery is how often a rule whose slots the bounds hold
	// back asks who sent the late events.
	lateSendersEvery = 10 * time.Minute
	// lateNoteEvery is how often a rule writes the audit record that it
	// missed late events.
	lateNoteEvery = time.Hour
)

// LateAuditMessage is the audit record a rule writes, at most once in
// lateNoteEvery, when it gave up on slots late events fall in, could not
// ask for them, or its hourly bound held slots back.
const LateAuditMessage = "a detection missed or held back late events"

// lateSlot is a slot waiting to run again for late events, not before
// Due.
type lateSlot struct {
	End time.Time `json:"slot"`
	Due time.Time `json:"due,omitzero"`
	// Events is how many late events were found in its window, Found
	// when it was first found waiting.
	Events int64     `json:"events,omitempty"`
	Found  time.Time `json:"found,omitzero"`
}

// lateRan is a slot that ran again for late events, and when.
type lateRan struct {
	End time.Time `json:"slot"`
	At  time.Time `json:"at"`
}

// lateWork is what a scheduled run carries over from the last one.
type lateWork struct {
	slots  []lateSlot // still to run again
	recent []lateRan  // ran again in the last lateRepeat
	// from is where to ask for written events from when the last
	// question failed.
	from time.Time
	// hour is when the rule's hour of lateRunsPerHour began, hourRuns
	// how many slots it ran again in it.
	hour     time.Time
	hourRuns int
	// senders are who sent the late events, asked for at sendersAt.
	senders   string
	sendersAt time.Time
	// raised are the earlier slots run again that raised a finding or
	// risk for a throttled group, kept so a later run's slot within the
	// throttle window of one is held, as within one run (lateRaised).
	raised []lateRaise
}

// lateRaise is an earlier slot run again that raised for a group: Key is
// lateKey of its group key.
type lateRaise struct {
	Key string    `json:"key"`
	End time.Time `json:"slot"`
}

// lateKey is the short hash a group key is kept under in lateRaise.
func lateKey(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:8])
}

// lateOutcome is what a run did with late events.
type lateOutcome struct {
	events  int64 // late events found
	runs    int   // earlier slots run again
	work    lateWork
	dropped int64 // slots dropped beyond maxLateSlots
	expired int64 // slots given up, waiting longer than LateHorizon
	// held says a bound kept slots due to run waiting; pressed that it
	// was the rule's hourly bound (lateRunsPerHour), which more late
	// events than the rule may take keep reaching.
	held, pressed bool
	// unasked says events written from unasked on were not asked for
	// before they were older than LateHorizon.
	unasked time.Time
	err     string // why the question or a run of a slot failed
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
// lookback after it, before this one and no more than LateHorizon before
// it, on the rule's late grid (lateGrid). sample is the sample-data scope
// (ScopeSample) a question about every event keeps.
func (s *Scheduler) lateSlots(ctx context.Context, d *Detection, q *query.Query, sample query.Expr, from, slot time.Time) (map[time.Time]int64, int64, error) {
	sched, err := ParseDuration(d.Schedule)
	if err != nil || sched <= 0 {
		return nil, 0, err
	}
	earliest, _, err := Window(d, slot)
	if err != nil {
		return nil, 0, err
	}
	lookback := slot.Sub(earliest)
	// The slots run again end at most LateHorizon back; the events in
	// their windows go back their lookback before that, so a rule with a
	// lookback of a day or more takes late events too.
	oldest, newest := earliest.Add(-askBack(sched)), lateHorizon(slot, sched)
	// Buckets no longer than the schedule or a minute, so the slots
	// found are those the events fall in, give or take one.
	span := min(sched, time.Minute)
	secs := max(int64(span/time.Second), 1)
	probe, err := query.Parse(fmt.Sprintf("* | bin _time span=%ds | stats count by _time", secs))
	if err != nil {
		return nil, 0, err
	}
	probe.EventsOnly, probe.TimeZone = true, q.TimeZone
	probe.Search, probe.Datamodel, probe.Index = lateScope(q, sample, from, slot)
	// Events in this run's window are its own.
	probe.Earliest, probe.Latest = oldest.UTC().Format(time.RFC3339), earliest.UTC().Format(time.RFC3339)
	res, err := s.Engine.Execute(ctx, probe)
	if err != nil {
		return nil, 0, err
	}
	step := time.Duration(secs) * time.Second
	grid := lateGrid(sched, lookback)
	var n int64
	set := map[time.Time]int64{}
	for _, row := range res.Rows {
		c, _ := number(row["count"])
		b, ok := timeOf(row["_time"])
		if c <= 0 || !ok {
			continue
		}
		n += int64(c)
		// The slots whose window holds some time in [b, b+step), that
		// may still run again: (b, b+step+lookback), after newest and
		// before slot.
		lo := NextSlot(d.ID, sched, SlotAt(d.ID, sched, b))
		if !lo.After(newest) {
			lo = NextSlot(d.ID, sched, SlotAt(d.ID, sched, newest))
		}
		hi := b.Add(step + lookback)
		if hi.After(slot) {
			hi = slot
		}
		last, hit := time.Time{}, false
		for e := lo; e.Before(hi); e = NextSlot(d.ID, sched, e) {
			last = e
			if onGrid(e, sched, grid) {
				set[e.UTC()] += int64(c)
				hit = true
				// The next one on the grid.
				e = e.Add(time.Duration(grid-1) * sched)
			}
		}
		if !hit && !last.IsZero() {
			// Too near the horizon for a slot on the grid: the newest.
			set[last.UTC()] += int64(c)
		}
	}
	return set, n, nil
}

// askBack is how far before its window a run asks for late events: the
// slots run again go back LateHorizon, or one slot when that is longer,
// and the events in their windows their lookback before that.
func askBack(sched time.Duration) time.Duration {
	return max(LateHorizon, sched)
}

// lateHorizon is the oldest end, not included, of a slot that runs again
// for late events in the run of slot: LateHorizon back, and the slot
// before for a rule that runs once a day or less often.
func lateHorizon(slot time.Time, sched time.Duration) time.Time {
	return slot.Add(-LateHorizon - sched + time.Second)
}

// lateGrid is every how many slots a rule runs slots again for late
// events: those half its lookback apart, at least every slot.
func lateGrid(sched, lookback time.Duration) int64 {
	return max(int64(lookback/2/sched), 1)
}

// onGrid says whether the slot ending at e is one of every grid slots.
func onGrid(e time.Time, sched time.Duration, grid int64) bool {
	return grid <= 1 || floorDiv(e.Unix(), slotSeconds(sched))%grid == 0
}

// lateScope is what a question about late events searches: the events of
// q's own search written in [from, to), or of every source for a query
// that reads others.
func lateScope(q *query.Query, sample query.Expr, from, to time.Time) (query.Expr, string, string) {
	if readsOthers(q) {
		return andExpr(sample, writtenIn(from, to)), "", ""
	}
	return andExpr(q.Search, writtenIn(from, to)), q.Datamodel, q.Index
}

// lateCount counts the events of q written in [from, to) before its
// window, as lateSlots asks about them.
func (s *Scheduler) lateCount(ctx context.Context, q *query.Query, sched time.Duration, sample query.Expr, from, slot time.Time) (int64, error) {
	earliest, err := windowStart(q)
	if err != nil {
		return 0, err
	}
	c, err := query.Parse("* | stats count")
	if err != nil {
		return 0, err
	}
	c.EventsOnly, c.TimeZone = true, q.TimeZone
	c.Search, c.Datamodel, c.Index = lateScope(q, sample, from, slot)
	c.Earliest, c.Latest = earliest.Add(-askBack(sched)).UTC().Format(time.RFC3339), earliest.UTC().Format(time.RFC3339)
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
	now := spec.raised
	budget := time.Duration(math.MaxInt64)
	if dl, ok := ctx.Deadline(); ok {
		budget = dl.Sub(start) / 2
	}
	// Events are asked for as far back as they were written: the
	// schedule, or LateHorizon for a rule that runs more often, with
	// lateOverlap to spare. Only a question that failed for longer
	// leaves some unasked.
	horizon := spec.slot.Add(-askBack(spec.arrived) - lateOverlap)
	oldest := lateHorizon(spec.slot, spec.arrived)
	from := spec.slot.Add(-spec.arrived - lateOverlap)
	if f := spec.late.from; !f.IsZero() && f.Before(from) {
		from = f
	}
	var lo lateOutcome
	lo.work = spec.late
	lo.work.from = time.Time{}
	if from.Before(horizon) {
		// The question failed for longer than the horizon: what was
		// written before it is no longer asked for.
		lo.unasked, from = from, horizon
	}
	sample := sampleScope(s.SampleMark)
	found, n, err := s.lateSlots(ctx, d, q, sample, from, spec.slot)
	if err != nil {
		lo.work.from, lo.err = from, "asking for late events: "+err.Error()
		s.log().Warn("detection could not ask for late events; its window ran, the next run asks again", "detection", d.ID, "err", err)
	}
	lo.events = n
	if fresh := spec.slot.Add(-spec.arrived); n > 0 && from.Before(fresh) {
		// The question overlapped the last one's: count only the events
		// written since it, so each is counted once.
		if c, err := s.lateCount(ctx, q, spec.arrived, sample, fresh, spec.slot); err == nil {
			lo.events = c
		}
	}
	// What waits, and when each may run: a slot that ran again lately
	// waits lateRepeat from then. Slots that ran again in the last
	// lateRemember go after those that did not.
	ran := map[time.Time]time.Time{}
	var recent []lateRan
	for _, r := range spec.late.recent {
		if r.At.After(now.Add(-lateRemember)) && r.End.After(oldest) {
			recent = append(recent, r)
			if t, ok := ran[r.End.UTC()]; !ok || r.At.After(t) {
				ran[r.End.UTC()] = r.At
			}
		}
	}
	waiting := map[time.Time]lateSlot{}
	for _, w := range spec.late.slots {
		switch {
		case !w.End.After(oldest):
			lo.expired++
		case w.End.Before(spec.slot):
			e := w.End.UTC()
			if c, ok := waiting[e]; ok {
				w.Events += c.Events
				if c.Due.Before(w.Due) {
					w.Due = c.Due
				}
				if !c.Found.IsZero() && (w.Found.IsZero() || c.Found.Before(w.Found)) {
					w.Found = c.Found
				}
			}
			w.End = e
			waiting[e] = w
		}
	}
	for e, c := range found {
		e = e.UTC()
		w, ok := waiting[e]
		if !ok {
			w = lateSlot{End: e, Found: now}
			if at, ok := ran[e]; ok && at.Add(lateRepeat).After(now) {
				w.Due = at.Add(lateRepeat)
			}
		}
		w.Events += c
		waiting[e] = w
	}
	if lo.expired > 0 {
		s.log().Warn("detection gave up on earlier slots that waited longer than the late horizon to run again for late events",
			"detection", d.ID, "slots", lo.expired, "horizon", LateHorizon)
	}
	todo := make([]lateSlot, 0, len(waiting))
	for _, w := range waiting {
		todo = append(todo, w)
	}
	// Which go first, so that late events of one sender cannot crowd out
	// another's (anyone sending events can date them in the past): slots
	// that did not run again in the last hour, then those found waiting
	// first, then those with more late events, then the newest.
	slices.SortFunc(todo, func(a, b lateSlot) int { return lateOrder(a, b, ran) })
	if now.Sub(lo.work.hour) >= time.Hour || now.Before(lo.work.hour) {
		lo.work.hour, lo.work.hourRuns = now, 0
	}
	own := q.Earliest
	defer func() { q.Earliest = own }()
	// What earlier runs raised for throttled groups, while it can still
	// hold a slot that may run again.
	spec.lateRaised = map[string][]time.Time{}
	keep := oldest.Add(-LateHorizon)
	for _, r := range spec.late.raised {
		if r.End.After(keep) {
			spec.lateRaised[r.Key] = append(spec.lateRaised[r.Key], r.End)
		}
	}
	var wait []lateSlot
	fails, stop, limited := 0, false, false
	for _, w := range todo {
		e := w.End
		if stop || w.Due.After(now) {
			wait = append(wait, w)
			continue
		}
		if lo.work.hourRuns >= lateRunsPerHour {
			// More late events come than the rule may run for: they
			// wait, and the rule says so (see noteLate).
			lo.held, lo.pressed = true, true
			wait = append(wait, w)
			continue
		}
		if lo.runs >= maxLateRuns || (lo.runs > 0 && time.Since(start) > budget) || ctx.Err() != nil {
			lo.held = true
			wait = append(wait, w)
			continue
		}
		// Once the limiter has none left, the rest wait without asking it
		// again.
		if limited || !s.takeLate() {
			limited, lo.held = true, true
			wait = append(wait, w)
			continue
		}
		earliest, latest, err := Window(d, e)
		if err != nil {
			continue
		}
		c := *q
		c.Search = andExpr(scoped, inTime(spec.slot))
		c.Earliest, c.Latest = earliest.UTC().Format(time.RFC3339), latest.UTC().Format(time.RFC3339)
		res, unread, err := s.executeAll(ctx, d, &c, spec.at)
		if err != nil {
			lo.err = fmt.Sprintf("running the slot ending %s again for late events: %v", e.Format(time.RFC3339), err)
			s.log().Warn("detection could not run an earlier slot again for late events; the next run tries again", "detection", d.ID, "slot", e.Format(time.RFC3339), "err", err)
			wait = append(wait, w)
			// One slot that fails does not hold back the others; many
			// failing say the store is failing, and the rest wait.
			fails++
			stop = fails >= maxLateFails
			continue
		}
		q.Earliest = c.Earliest
		// Each slot is capped on its own, as its first run was.
		sub := &RunResult{Findings: []*findings.Finding{}, Partial: joinNotes(partialNote(res), unread)}
		if err := s.raise(ctx, d, spec, q, res.Rows, e, earliest, latest, sub); err != nil {
			// Stopped (the lease was lost) or a write failed: this slot
			// and the rest wait for the next run.
			lo.err = err.Error()
			wait = append(wait, w)
			stop = true
			continue
		}
		lo.runs++
		lo.work.hourRuns++
		recent = append(recent, lateRan{End: e, At: now})
		out.Results += len(res.Rows)
		if res.Sampled > 0 {
			out.Sampled, out.SampledOf = out.Sampled+res.Sampled, out.SampledOf+res.Matched
		}
		if out.Partial == "" {
			out.Partial = sub.Partial
		}
		out.Findings = append(out.Findings, sub.Findings...)
		out.Risk += sub.Risk
		out.Throttled += sub.Throttled
		out.Duplicates += sub.Duplicates
		out.Suppressed += sub.Suppressed
		out.Capped = out.Capped || sub.Capped
	}
	if extra := len(wait) - maxLateSlots; extra > 0 {
		// The last in line go: wait is in todo's order. Only slots that
		// were waiting already count as dropped; one found this run and
		// dropped at once is found again by the next.
		was := map[time.Time]bool{}
		for _, w := range spec.late.slots {
			was[w.End.UTC()] = true
		}
		for _, w := range wait[maxLateSlots:] {
			if was[w.End] {
				lo.dropped++
			}
		}
		wait = wait[:maxLateSlots]
		s.log().Warn("detection dropped earlier slots waiting to run again for late events, past the most that may wait", "detection", d.ID, "dropped", extra)
	}
	slices.SortFunc(wait, func(a, b lateSlot) int { return a.End.Compare(b.End) })
	if len(recent) > maxLateSlots {
		recent = recent[len(recent)-maxLateSlots:]
	}
	lo.work.slots, lo.work.recent = slices.Clip(wait), slices.Clip(recent)
	lo.work.raised = nil
	for k, ends := range spec.lateRaised {
		for _, e := range ends {
			if e.After(keep) {
				lo.work.raised = append(lo.work.raised, lateRaise{Key: k, End: e.UTC()})
			}
		}
	}
	slices.SortFunc(lo.work.raised, func(a, b lateRaise) int {
		return cmp.Or(a.End.Compare(b.End), strings.Compare(a.Key, b.Key))
	})
	if len(lo.work.raised) > maxLateSlots {
		lo.work.raised = lo.work.raised[len(lo.work.raised)-maxLateSlots:]
	}
	lo.work.raised = slices.Clip(lo.work.raised)
	if lo.pressed && now.Sub(lo.work.sendersAt) >= lateSendersEvery {
		lo.work.senders, lo.work.sendersAt = s.lateSenders(ctx, q, spec.arrived, sample, from, spec.slot), now
		s.log().Warn("detection holds back earlier slots to run again for late events: more come than it may run",
			"detection", d.ID, "waiting", len(wait), "senders", lo.work.senders)
	}
	return lo
}

// lateSenders names who sent most of the late events of q written in
// [from, to): their agent token, or address, or how they came.
func (s *Scheduler) lateSenders(ctx context.Context, q *query.Query, sched time.Duration, sample query.Expr, from, to time.Time) string {
	earliest, err := windowStart(q)
	if err != nil {
		return ""
	}
	c, err := query.Parse(fmt.Sprintf("* | eval sender=coalesce(%s, %s, %s) | stats count by sender | sort - count | head 3",
		ingest.TokenField, ingest.SenderField, ingest.IntakeField))
	if err != nil {
		return ""
	}
	c.EventsOnly, c.TimeZone = true, q.TimeZone
	c.Search, c.Datamodel, c.Index = lateScope(q, sample, from, to)
	c.Earliest, c.Latest = earliest.Add(-askBack(sched)).UTC().Format(time.RFC3339), earliest.UTC().Format(time.RFC3339)
	res, err := s.Engine.Execute(ctx, c)
	if err != nil {
		return ""
	}
	var parts []string
	for _, row := range res.Rows {
		n, _ := number(row["count"])
		if who := fmt.Sprint(row["sender"]); row["sender"] != nil && who != "" {
			parts = append(parts, fmt.Sprintf("%s (%d)", who, int64(n)))
		}
	}
	return strings.Join(parts, ", ")
}

// noteLate writes the audit record LateAuditMessage, at most once in
// lateNoteEvery for a rule, when its run res missed late events: gave up
// slots, dropped them, did not ask for some in time, or held slots back.
// The sample data's backfill writes none.
func (s *Scheduler) noteLate(d *Detection, st *DetState, res *RunResult, at time.Time) {
	if s.SampleMark != "" || (res.LateDropped == 0 && res.LateExpired == 0 && res.LateUnasked.IsZero() && !res.latePressed) {
		return
	}
	if !st.LateNoted.IsZero() && at.Sub(st.LateNoted) < lateNoteEvery && !at.Before(st.LateNoted) {
		return
	}
	st.LateNoted = at.UTC()
	what := []any{"audit", true, "detection", d.ID, "title", d.BaseTitle(), "waiting", len(st.LateSlots),
		"dropped", res.LateDropped, "given_up", res.LateExpired}
	if !res.LateUnasked.IsZero() {
		what = append(what, "not_asked_from", res.LateUnasked.UTC().Format(time.RFC3339))
	}
	if res.latePressed {
		what = append(what, "held_back", true, "senders", st.LateSenders)
	}
	s.log().Warn(LateAuditMessage, what...)
}

// LateLimiter bounds how many earlier slots the rules it is given to
// run again for late events, PerMinute a minute together. The server
// gives one to every tenant's Scheduler, so the bound is the server's.
type LateLimiter struct {
	PerMinute int
	// Now is the clock; nil is time.Now.
	Now    func() time.Time
	mu     sync.Mutex
	tokens float64
	at     time.Time
}

// NewLateLimiter returns a LateLimiter of perMinute a minute.
func NewLateLimiter(perMinute int) *LateLimiter { return &LateLimiter{PerMinute: perMinute} }

// Take takes one run, and says whether there was one.
func (l *LateLimiter) Take() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	rate := float64(l.PerMinute)
	if rate <= 0 {
		rate = DefaultLateRunsPerMinute
	}
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	if l.at.IsZero() || now.Before(l.at) {
		l.tokens = rate
	} else {
		l.tokens = min(rate, l.tokens+now.Sub(l.at).Minutes()*rate)
	}
	l.at = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// takeLate takes one run of an earlier slot: from the scheduler's own
// share (lateShare) first when it shares s.LateLimiter with others, then
// from s.LateLimiter, or from one of its own when it has none.
func (s *Scheduler) takeLate() bool {
	s.lateMu.Lock()
	if s.LateLimiter == nil {
		if s.ownLate == nil {
			s.ownLate = &LateLimiter{PerMinute: DefaultLateRunsPerMinute, Now: s.now}
		}
		own := s.ownLate
		s.lateMu.Unlock()
		return own.Take()
	}
	if s.shareLate == nil {
		s.shareLate = &LateLimiter{PerMinute: lateShare, Now: s.now}
	}
	share, shared := s.shareLate, s.LateLimiter
	s.lateMu.Unlock()
	return share.Take() || shared.Take()
}

// lateOrder orders the slots to run again: those that did not run again
// lately (in ran) first, then those found waiting first, so a slot waits
// at most behind those found before it, then those with more late
// events, then the newest. A slot an older version kept has no Found and
// goes first.
func lateOrder(a, b lateSlot, ran map[time.Time]time.Time) int {
	_, ra := ran[a.End]
	_, rb := ran[b.End]
	switch {
	case ra != rb && !ra:
		return -1
	case ra != rb:
		return 1
	case !a.Found.Equal(b.Found):
		return a.Found.Compare(b.Found)
	case a.Events != b.Events:
		return cmp.Compare(b.Events, a.Events)
	}
	return b.End.Compare(a.End)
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
