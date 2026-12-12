// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package ingest turns raw records from agents (Fluent Bit) into normalized
// events and writes them to OpenSearch. Each source type has a parser that
// maps the record onto a data model; unrecognized events land in "Other"
// and stay searchable by text.
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// Event is a normalized event before it is indexed.
type Event struct {
	Time   time.Time
	Model  string
	Fields map[string]any
	// DeviceTime is the event's own time when it could not be the event
	// time (too old, or too far ahead); the event is then filed under the
	// time it arrived and this is stored as device_time.
	DeviceTime time.Time
	// Received is when the event arrived, set when its own time (which
	// the sender chose) is its event time and more than receivedMark from
	// the arrival; stored as ReceivedField, so an investigator can tell a
	// sender's time from the arrival.
	Received time.Time
	// Arrived is when the event reached Signalith, when that was before
	// this write: a syslog event kept in the spool while OpenSearch
	// refused writes. Zero is now. The event's own time is still judged
	// against now (see TimeUsable), but Received, and the time an event
	// without a usable time of its own is filed under, are the arrival.
	Arrived time.Time
	// Stored is when the event is written, set when that is more than
	// receivedMark from its time; stored as StoredField, which the
	// detections look for events that came late by. It differs from
	// Received for a syslog event kept in the spool.
	Stored time.Time
	// DroppedFields counts the fields an earlier write already left out
	// of the event (a spooled event); dropped_fields adds them to those
	// this write leaves out.
	DroppedFields int64
	// Origin is where the event came from, when it differs from the
	// origin of the request (see WithOrigin), as for syslog messages,
	// whose batches mix devices. It is recorded in the event's
	// signalith_* fields.
	Origin Origin
	// ID is the event's document ID, "" to let the request's position
	// (IngestBody) or OpenSearch pick one. Parsers set it when the raw
	// line identifies the event (network sensors, see sensorDocID), so the
	// same line sent again, even in another batch, is stored once.
	ID string
	// Sensor is what a sensor's status line says (tag sensor.status), for
	// the agent inventory; it is not stored with the event.
	Sensor *SensorStatus
	// arrival is set when the record had no time of its own that could be
	// read, so Time is when it was received (see sentBeforeMidnight).
	arrival bool
}

// DefaultMaxEventAge is how old an event's own time may be and still be
// its event time, when ingest.max_event_age is not set (or the retention
// period, when that is shorter). Events go to one index per day, so
// without a bound a sender could create an index for every day it names
// and use up the cluster's shards, which stops all ingestion; older events
// are filed under the time they arrived instead.
const DefaultMaxEventAge = 7 * 24 * time.Hour

// MaxEventAhead is how far ahead of this server's clock an event's own
// time may be (clock skew) and still be its event time.
const MaxEventAhead = time.Hour

// TimeUsable reports whether t can be the event time of an event received
// at recv: set, no older than maxAge (zero: DefaultMaxEventAge) and at most
// MaxEventAhead ahead. Keeping event times in this window bounds the daily
// indices senders can make Signalith create.
func TimeUsable(t, recv time.Time, maxAge time.Duration) bool {
	if maxAge <= 0 {
		maxAge = DefaultMaxEventAge
	}
	return !t.IsZero() && !t.Before(recv.Add(-maxAge)) && !t.After(recv.Add(MaxEventAhead))
}

// slowWrite is how long a write may take before the events written next
// all say when they were written (StoredField): from the stamp to being
// searchable, an event not stamped has receivedMark and the detections'
// settle between them (30s), and one stamped the detections' overlap
// (two minutes). slowFor is how long that lasts after a slow write.
const (
	slowWrite = 10 * time.Second
	slowFor   = 5 * time.Minute
)

// noteWrite records a write that began at began and ended at ended.
func (p *Pipeline) noteWrite(began, ended time.Time) {
	if ended.Sub(began) > slowWrite {
		if p.slowAt.Swap(ended.UnixNano()) == 0 && p.Log != nil {
			p.Log.Warn("writes to OpenSearch are slow; events written meanwhile say when they were written, so the detections still find them",
				"took", ended.Sub(began).Round(time.Second))
		}
	}
}

// writesSlow says whether a write at now follows a slow one.
func (p *Pipeline) writesSlow(now time.Time) bool {
	at := p.slowAt.Load()
	if at == 0 {
		return false
	}
	if now.Sub(time.Unix(0, at)) > slowFor {
		p.slowAt.CompareAndSwap(at, 0)
		return false
	}
	return true
}

// receivedMark is how far an event's own time may be from when it
// arrived before the arrival is stored with it (Event.Received): more
// than an agent's usual delay of a few seconds, so most events don't
// carry it, and less than the detections' settle delay
// (detect.DefaultSettle), so an event that does not carry it is stored
// in time for every detection window it falls in, and one that does is
// picked up by the first run after it arrived.
const receivedMark = 30 * time.Second

// Bulker writes documents in bulk.
type Bulker interface {
	Bulk(ctx context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error)
}

// Pipeline parses records and writes them.
type Pipeline struct {
	Store  Bulker
	Prefix string
	Now    func() time.Time
	// VigilResults, when set, is given the Vigil results of each HEC
	// batch once they are stored (see parseVigil), for the
	// Vulnerabilities page. It runs before the sender is answered.
	VigilResults func(ctx context.Context, events []Event)
	// MaxEventAge is how old an event's own time may be and still be its
	// event time (zero: DefaultMaxEventAge); see TimeUsable.
	MaxEventAge time.Duration
	// Limits, when set, are the ingest slots and receive budget this
	// pipeline shares with others, such as every tenant's pipeline; then
	// MaxConcurrent and MaxReceiving are not used. nil gives the pipeline
	// Limits of its own.
	Limits *Limits
	// Tenant is the tenant whose events this pipeline takes, "" for the
	// default tenant: what its requests are counted under in Limits.
	Tenant string
	// MaxConcurrent caps the ingest requests Admit lets in at once
	// (default DefaultMaxConcurrent) when Limits is nil. Memory is capped
	// by MaxReceiving; this bounds how many bulk writes run against
	// OpenSearch together.
	MaxConcurrent int
	// MaxReceiving caps the memory request bodies hold, from their first
	// byte until they have been written (default DefaultMaxReceiving),
	// when Limits is nil; one sender may hold a quarter of it. See
	// ReadBody.
	MaxReceiving int64
	// Custom parses the records sent under a custom parser's tag
	// (CustomTagPrefix); nil leaves them to the built-in parsers. Set it
	// before the pipeline takes records.
	Custom CustomParsers
	// ByQuery, when set, runs the _update_by_query that stamps events a
	// slow write stored without StoredField (see stampSlow).
	ByQuery Doer
	// Log, when set, gets a warning (at most once a minute per kind) when
	// events are refiled under their arrival time or lose fields.
	Log *slog.Logger
	// SampleMark marks every event this pipeline writes as sample data
	// with this load ID (datamodel.SampleField). Only the sample-data
	// loader sets it, on a pipeline of its own: every other pipeline
	// removes the marker from what senders send (see Reserved).
	SampleMark string
	// Rollover, when set, picks the part of a busy day's index events go
	// to (see Rollover); nil writes every event to its day's index.
	Rollover *Rollover
	// Servers returns how many servers share each day's field-name
	// budgets: those that stored events in the last 10 minutes (see
	// cluster.Node.IndexingServers). nil is this server alone.
	Servers func() int
	// FieldCount returns how many fields an index's mapping has (see
	// MappingFieldCount); nil does not look.
	FieldCount func(ctx context.Context, index string) (int, error)
	// liveMaxAge, when set (SetMaxEventAge), replaces MaxEventAge: the
	// retention policies it follows can change while the pipeline runs.
	liveMaxAge atomic.Int64
	// urlQuery is ingest.url_query (SetURLQuery): 0 keeps the query
	// strings of web addresses, 1 hides their values, 2 drops them.
	urlQuery atomic.Int32

	stats Stats
	names fieldBudget
	procs ProcessTracker
	// slowAt is when the last write that took longer than slowWrite
	// ended, in Unix nanoseconds; zero when none lately.
	slowAt  atomic.Int64
	counter fieldCounter
	// stamps are the time ranges, by index, of events a slow write
	// stored without StoredField, still to stamp (see stampSlow).
	stampMu   sync.Mutex
	stamps    map[string]*stampSet
	stampBusy bool
	stampHeld time.Time
	// ownLimits are the pipeline's own Limits, when Limits is nil.
	ownLimitsOnce sync.Once
	ownLimits     *Limits
	warnMu        sync.Mutex
	warned        map[string]time.Time

	// plaintext lists the agents that sent over plain HTTP, and refused
	// the ones whose batches were turned away.
	plaintext, refused senderLog
}

// Stats counts what the pipeline has processed since start, for the health page.
type Stats struct {
	Received atomic.Int64
	Indexed  atomic.Int64
	// Failed counts events not stored for a reason that does not pass,
	// such as a value the index's mapping refuses or a request OpenSearch
	// refused for good (another 4xx): sending them again does not help.
	Failed atomic.Int64
	// RefusedForNow counts events not stored for a reason that may pass
	// (Temporary, TemporaryError): OpenSearch's disk was full, it was too
	// busy or it did not answer. Their senders are told to send them again
	// (503, or a syslog spool or poller that keeps them), so most are
	// stored later and then counted in Indexed; an event sent again and
	// refused again is counted again.
	RefusedForNow atomic.Int64
	LastSeen      atomic.Int64 // unix seconds
	// LastIndexed is when an event was last stored (unix seconds).
	LastIndexed atomic.Int64
	// Retimed counts events whose own time was too old or too far ahead,
	// or named a day whose index takes no more writes (WriteBlocked), so
	// they were filed under the time they arrived.
	Retimed atomic.Int64
	// FieldsDropped counts fields left out of events: invalid names, too
	// many fields, names over an index's budget, or names Signalith sets
	// itself (Reserved).
	FieldsDropped atomic.Int64
	// ValuesNotIndexed counts field values kept in the event but not
	// indexed, because the field holds another type in that index.
	ValuesNotIndexed atomic.Int64
	// ValuesCut counts events with a text value cut to MaxStoredValue.
	ValuesCut atomic.Int64
}

// Snapshot is a JSON-friendly copy of Stats.
type Snapshot struct {
	Received      int64 `json:"received"`
	Indexed       int64 `json:"indexed"`
	Failed        int64 `json:"failed"`
	RefusedForNow int64 `json:"refused_for_now"`
	Retimed       int64 `json:"retimed"`
	FieldsDropped int64 `json:"fields_dropped"`
	// ValuesNotIndexed is as in Stats.
	ValuesNotIndexed int64 `json:"values_not_indexed"`
	// ValuesCut is as in Stats.
	ValuesCut   int64     `json:"values_cut"`
	LastSeen    time.Time `json:"last_seen,omitzero"`
	LastIndexed time.Time `json:"last_indexed,omitzero"`
}

// Stats returns current counters.
func (p *Pipeline) Stats() Snapshot {
	s := Snapshot{
		Received:         p.stats.Received.Load(),
		Indexed:          p.stats.Indexed.Load(),
		Failed:           p.stats.Failed.Load(),
		RefusedForNow:    p.stats.RefusedForNow.Load(),
		Retimed:          p.stats.Retimed.Load(),
		FieldsDropped:    p.stats.FieldsDropped.Load(),
		ValuesNotIndexed: p.stats.ValuesNotIndexed.Load(),
		ValuesCut:        p.stats.ValuesCut.Load(),
	}
	if ls := p.stats.LastSeen.Load(); ls > 0 {
		s.LastSeen = time.Unix(ls, 0).UTC()
	}
	s.LastIndexed = p.LastIndexed()
	return s
}

// notStored counts n events that were not written because a write failed
// with err: as refused for now when err may pass (TemporaryError), so
// their senders send them again, and as failed otherwise.
func (p *Pipeline) notStored(n int, err error) {
	if n <= 0 {
		return
	}
	if TemporaryError(err) {
		p.stats.RefusedForNow.Add(int64(n))
	} else {
		p.stats.Failed.Add(int64(n))
	}
}

// LastIndexed returns when this pipeline last stored an event, zero
// before the first.
func (p *Pipeline) LastIndexed() time.Time {
	if t := p.stats.LastIndexed.Load(); t > 0 {
		return time.Unix(t, 0).UTC()
	}
	return time.Time{}
}

func (p *Pipeline) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// SetMaxEventAge changes MaxEventAge while the pipeline runs, as when
// the shared retention policies change; zero or less is ignored.
func (p *Pipeline) SetMaxEventAge(d time.Duration) {
	if d > 0 {
		p.liveMaxAge.Store(int64(d))
	}
}

func (p *Pipeline) maxAge() time.Duration {
	if d := p.liveMaxAge.Load(); d > 0 {
		return time.Duration(d)
	}
	if p.MaxEventAge > 0 {
		return p.MaxEventAge
	}
	return DefaultMaxEventAge
}

// maxErrors caps the rejected documents a Result lists; Rejected has the
// full count.
const maxErrors = 10

// Result reports one ingest call.
type Result struct {
	Received int `json:"received"`
	Indexed  int `json:"indexed"`
	Rejected int `json:"rejected,omitempty"`
	// Duplicates were stored by an earlier send of the same request (a
	// resend after an error); they count as indexed.
	Duplicates int `json:"duplicates,omitempty"`
	// Temporary counts rejected events OpenSearch may take if sent again
	// later, such as while its disk is full or it is too busy.
	Temporary int                   `json:"temporary,omitempty"`
	Errors    []store.BulkItemError `json:"errors,omitempty"`
	// TemporaryAt are the positions, in the events given, of those
	// rejected for now (all of them, unlike Errors), so a sender that
	// keeps events, such as syslog's spool, can send just those again.
	TemporaryAt []int `json:"-"`
	// BusyAt are those of TemporaryAt refused because OpenSearch was too
	// busy or its disk full (see Busy), not because of the event.
	BusyAt []int `json:"-"`
	// Retimed and FieldsDropped are as in Stats, for this call.
	Retimed       int `json:"retimed,omitempty"`
	FieldsDropped int `json:"fields_dropped,omitempty"`
	// ValuesCut counts the events with a text value cut to
	// MaxStoredValue.
	ValuesCut int `json:"values_cut,omitempty"`
	// CutSenders are the first few senders (token:ID or addr:address) of
	// those events, for the warning.
	CutSenders []string `json:"-"`
	// Hosts are the first few host names in the events, to tell agents
	// apart in Health page warnings (see NotePlaintext).
	Hosts []string `json:"-"`
	// Sensor is the last sensor status line among the events that were
	// stored (in the order they came), nil when there is none.
	Sensor *SensorStatus `json:"-"`
}

// ErrRefusedForNow is the error RefusedForNow wraps: OpenSearch turned
// some events away for a reason that may pass (Temporary).
var ErrRefusedForNow = errors.New("OpenSearch refused events for now")

// RefusedForNow returns an error when OpenSearch turned some of the events
// away for now (Temporary > 0), such as while its disk is full (a
// cluster_block_exception) or its write queue is full (429), and nil
// otherwise. Ingest and IngestEvents return a nil error then, as the other
// events were stored: a sender that does not resend on its own, such as a
// poller that keeps a cursor, must treat this as a failed write and read
// or send the events again later, or they are lost. Events stored with a
// document ID count as duplicates on that resend.
func (r *Result) RefusedForNow() error {
	if r == nil || r.Temporary == 0 {
		return nil
	}
	reason := ""
	for _, e := range r.Errors {
		if Temporary(e) {
			reason = e.Reason
			break
		}
	}
	if reason == "" {
		return fmt.Errorf("%w: %d of %d events", ErrRefusedForNow, r.Temporary, r.Received)
	}
	return fmt.Errorf("%w: %d of %d events (%s)", ErrRefusedForNow, r.Temporary, r.Received, reason)
}

// maxResultHosts caps Result.Hosts, and maxHostName the length of a name
// kept there: they come from the sender.
const (
	maxResultHosts = 4
	maxHostName    = 64
)

// noteHost adds an event's host name to r.Hosts, when it looks like one.
func (r *Result) noteHost(ev *Event) {
	h, _ := ev.Fields["host"].(string)
	if h == "" || len(h) > maxHostName || len(r.Hosts) >= maxResultHosts || slices.Contains(r.Hosts, h) ||
		strings.ContainsFunc(h, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		return
	}
	r.Hosts = append(r.Hosts, h)
}

func (r *Result) add(o *Result) {
	// Batches are written in the order they came: a later one's status
	// line is the newer.
	if o.Sensor != nil {
		r.Sensor = o.Sensor
	}
	r.Indexed += o.Indexed
	r.Rejected += o.Rejected
	r.Duplicates += o.Duplicates
	r.Temporary += o.Temporary
	r.Retimed += o.Retimed
	r.FieldsDropped += o.FieldsDropped
	r.ValuesCut += o.ValuesCut
	for _, c := range o.CutSenders {
		if len(r.CutSenders) < 5 && !slices.Contains(r.CutSenders, c) {
			r.CutSenders = append(r.CutSenders, c)
		}
	}
	for _, e := range o.Errors {
		if len(r.Errors) < maxErrors {
			r.Errors = append(r.Errors, e)
		}
	}
}

// Ingest normalizes records sent with a Fluent Bit tag and writes them.
func (p *Pipeline) Ingest(ctx context.Context, tag string, records []map[string]any) (*Result, error) {
	p.stats.Received.Add(int64(len(records)))
	p.stats.LastSeen.Store(p.now().Unix())
	total := &Result{Received: len(records)}
	for start := 0; start < len(records); start += batchEvents {
		end := min(start+batchEvents, len(records))
		events := make([]Event, 0, end-start)
		for _, r := range records[start:end] {
			if ev, drop := p.normalize(tag, r, p.now()); !drop {
				events = append(events, ev)
			}
		}
		if len(events) == 0 {
			continue
		}
		res, err := p.write(ctx, events, nil)
		if err != nil {
			p.notStored(len(records)-end, err)
			return nil, err
		}
		total.add(res)
	}
	return total, nil
}

// IngestEvents writes events that are already normalized, such as syslog
// messages, to the same daily data model indices as Ingest, and counts them
// in the same stats. An event with no time gets the current time, and one
// with no model goes to Other.
func (p *Pipeline) IngestEvents(ctx context.Context, events []Event) (*Result, error) {
	p.stats.Received.Add(int64(len(events)))
	p.stats.LastSeen.Store(p.now().Unix())
	res, err := p.write(ctx, events, nil)
	if err != nil {
		return nil, err
	}
	res.Received = len(events)
	return res, nil
}

// write files events under their index and writes them. An event whose own
// time is outside TimeUsable's window is filed under the time it arrived,
// with its own time kept as device_time, and sender-chosen field names go
// through the field budget. When OpenSearch turns an event away because of
// one of its fields (a clash with how the index maps it, or a full
// mapping), the event is written again with only its known fields, so junk
// fields cannot cost a legitimate event. ids, when given, are the events'
// document IDs, so a resent event already stored counts as a duplicate
// instead of being stored twice.
func (p *Pipeline) write(ctx context.Context, events []Event, ids []string) (*Result, error) {
	prefix := p.Prefix
	if prefix == "" {
		prefix = "signalith"
	}
	recv := p.now()
	// While writes are slow, every event says when it was written: one
	// that is stored well after that is then still found late by the
	// detections (see slowWrite).
	slow := p.writesSlow(recv)
	oldest := dayOf(recv.Add(-p.maxAge() - 24*time.Hour))
	res := &Result{Received: len(events)}
	docs := make([]store.IndexedDoc, 0, len(events))
	var reserved []string
	// arrived are the positions of the events with a document ID filed
	// under the time they arrived (see sentBeforeMidnight).
	var arrived []int
	ctxOrigin := OriginFrom(ctx)
	enrolled := cachedEnrolled(enrolledFrom(ctx))
	// Linux program starts, joined from their audit records, are stored
	// too. Each takes its ID from its EXECVE record's.
	for i := range min(len(ids), len(events)) {
		if events[i].ID == "" && isAuditRecord(&events[i], "EXECVE") {
			events[i].ID = ids[i]
		}
	}
	if starts := p.procs.Starts(events); len(starts) > 0 {
		events = append(events, starts...)
	}
	// Each server's share of the day's new field names, and the indices
	// whose mapping is near OpenSearch's limit, asked once per index.
	budget := namesBudget(p.servers())
	full := map[string]bool{}
	urlQuery := p.URLQuery()
	// intakes is each document's intake, for the metrics (-1: the sample
	// data, which is not counted).
	intakes := make([]int, len(events))
	for i := range events {
		ev := &events[i]
		if ev.Fields == nil {
			ev.Fields = map[string]any{}
		}
		nReserved := p.dropReserved(ev.Fields, &reserved)
		sender := ""
		ApplyURLQuery(ev.Fields, urlQuery)
		// After the drop, so only Signalith sets these. The sample data
		// carries its own marker instead, and the origin an event of it
		// names (as a sensor's token would send it), so detections that
		// believe only such events fire on the sample too.
		if p.SampleMark == "" {
			o := ev.Origin
			if o.IsZero() {
				o = ctxOrigin
			}
			o.stamp(ev.Fields)
			o.stampHost(ev.Fields, enrolled)
			setSource(ev.Fields, o.Intake)
			switch {
			case o.TokenID != "":
				sender = "token:" + o.TokenID
			case o.Sender != "":
				sender = "addr:" + o.Sender
			}
			intakes[i] = intakeIndex(o.Intake)
		} else {
			intakes[i] = -1
			ev.Origin.stamp(ev.Fields)
		}
		arrivedAt := recv
		if a := ev.Arrived; !a.IsZero() && a.Before(recv) && TimeUsable(a, recv, p.maxAge()) {
			arrivedAt = a
		}
		atArrival := ev.arrival
		ev.Received = time.Time{}
		if ev.Time.IsZero() {
			ev.Time, atArrival = arrivedAt, true
		} else if !TimeUsable(ev.Time, recv, p.maxAge()) {
			ev.DeviceTime = ev.Time
			ev.Time, atArrival = arrivedAt, true
		}
		if d := ev.Time.Sub(arrivedAt); d > receivedMark || d < -receivedMark {
			ev.Received = arrivedAt
		}
		ev.Stored = time.Time{}
		if d := ev.Time.Sub(recv); d > receivedMark || d < -receivedMark || slow {
			ev.Stored = recv
		}
		if !ev.DeviceTime.IsZero() {
			res.Retimed++
		}
		if ev.Model == "" {
			ev.Model = "Other"
		}
		day := dayOf(ev.Time)
		index := p.Rollover.IndexFor(prefix, ev.Model, ev.Time)
		isFull, asked := full[index]
		if !asked && hasUnknown(ev.Fields) {
			n, known := p.mappingFields(ctx, index)
			if known && n >= MonthFieldsClose && p.Rollover.CloseMonth(index) {
				// A monthly index with many field names: the rest of its
				// month goes to daily indices, each with room for more.
				index = p.Rollover.IndexFor(prefix, ev.Model, ev.Time)
				if isFull, asked = full[index]; !asked {
					isFull = p.mappingFull(ctx, index)
				}
			} else {
				isFull = known && n >= mappingStop
			}
			full[index] = isFull
		}
		p.names.usePins(p.Rollover)
		var lost map[string]any
		n := nReserved + p.names.limitTo(index, day, oldest, sender, ev.Fields, budget, isFull, func(k string, v any) {
			if lost == nil {
				lost = map[string]any{}
			}
			lost[k] = v
		})
		// The values of fields left out stay in the raw event (ING3-03).
		keepDropped(ev.Fields, lost)
		if cutLongValues(ev.Fields) {
			res.ValuesCut++
			if sender == "" {
				sender = "unknown sender"
			}
			if len(res.CutSenders) < 5 && !slices.Contains(res.CutSenders, sender) {
				res.CutSenders = append(res.CutSenders, sender)
			}
		}
		res.FieldsDropped += n
		if total := ev.DroppedFields + int64(n); total > 0 {
			ev.Fields["dropped_fields"] = total
		}
		doc := store.IndexedDoc{Index: index, Doc: ev.Document(), ID: ev.ID}
		if doc.ID == "" && i < len(ids) {
			doc.ID = ids[i]
		}
		docs = append(docs, doc)
		if atArrival && doc.ID != "" {
			arrived = append(arrived, i)
		}
	}
	p.sentBeforeMidnight(ctx, prefix, recv, events, docs, arrived)
	p.sentBeforeSwitch(ctx, prefix, recv, events, docs)
	start := time.Now()
	errs, err := p.Store.Bulk(ctx, docs)
	observeBulk(time.Since(start), err)
	p.noteWrite(recv, p.now())
	if err == nil && !slow && p.now().Sub(recv) > slowWrite {
		// The events not stamped may be searchable only after their
		// detections ran: stamp them now they are stored.
		p.stampSlow(docs)
	}
	if err != nil {
		p.notStored(len(docs), err)
		countFailed(intakes)
		return nil, err
	}
	if retry, pos, removed := retryable(errs, events, docs); len(retry) > 0 {
		errs = p.resend(ctx, keepOthers(errs, pos, fieldRejection), retry, pos)
		res.FieldsDropped += removed
	}
	// An event aimed at a day whose index takes no more writes (compacted,
	// or in cold storage) is filed under its arrival, with its own time
	// in device_time, as one too old is: sending it again would never
	// work, and a sender that keeps events refused for now would hold
	// back everything after it (ING3-02).
	tooOld := res.Retimed
	if refile, pos := p.refileBlocked(errs, events, docs, recv, prefix); len(refile) > 0 {
		errs = p.resend(ctx, keepOthers(errs, pos, func(string) bool { return true }), refile, pos)
		// Counted with the events refiled for their time (Stats.Retimed).
		res.Retimed += len(pos)
		p.warn("refiled", "some events were for a day whose index takes no more writes (compacted, or in cold storage); they were filed under the time they arrived, with their own time in device_time",
			"events", len(pos), "first", firstWriteBlock(events, pos))
	}
	errs, res.Duplicates = store.WithoutConflicts(errs, docs)
	res.Rejected = len(errs)
	res.Indexed = len(docs) - len(errs)
	countWritten(intakes, errs)
	res.Sensor = storedSensor(events, errs, recv)
	limited := 0
	for _, e := range errs {
		// A block on the index of the arrival day itself (with monthly
		// indices, this month's, which retention may block for a moment
		// before a last check) is not about the event: it is refused
		// for now, as for OpenSearch's load, and sent again later.
		atArrival := WriteBlocked(e) && e.Pos >= 0 && e.Pos < len(docs) && e.Pos < len(events) &&
			docs[e.Pos].Index == p.Rollover.IndexFor(prefix, events[e.Pos].Model, recv)
		if Temporary(e) || atArrival {
			res.Temporary++
			if e.Pos >= 0 && e.Pos < res.Received && !slices.Contains(res.TemporaryAt, e.Pos) {
				res.TemporaryAt = append(res.TemporaryAt, e.Pos)
				if Busy(e) || atArrival {
					res.BusyAt = append(res.BusyAt, e.Pos)
				}
			}
		}
		if shardLimit(e) {
			limited++
		}
	}
	if limited > 0 {
		p.warn("shards", "OpenSearch refused to create a new index: the cluster holds the most shards it allows (cluster.max_shards_per_node times the data nodes). "+
			"The events were refused for now and senders that retry send them again; keep fewer days, send fewer data models, add a data node, "+
			"or raise cluster.max_shards_per_node (a soft limit)",
			"events", limited, "first", firstShardLimit(errs))
	}
	if len(errs) > maxErrors {
		errs = errs[:maxErrors]
	}
	res.Errors = errs
	p.stats.Indexed.Add(int64(res.Indexed))
	if res.Indexed > 0 {
		p.stats.LastIndexed.Store(p.now().Unix())
	}
	p.stats.Failed.Add(int64(res.Rejected - res.Temporary))
	p.stats.RefusedForNow.Add(int64(res.Temporary))
	p.stats.Retimed.Add(int64(res.Retimed))
	p.stats.FieldsDropped.Add(int64(res.FieldsDropped))
	if tooOld > 0 {
		p.warn("retimed", "some events had a time too old or too far ahead; they were filed under the time they arrived, with their own time in device_time",
			"events", tooOld, "max_event_age", p.maxAge().String(), "max_ahead", MaxEventAhead.String())
	}
	if res.ValuesCut > 0 {
		p.stats.ValuesCut.Add(int64(res.ValuesCut))
		// Throttled by sender, so a second sender's cuts are recorded too.
		p.warn("valuescut|"+strings.Join(res.CutSenders, ","), fmt.Sprintf("some events had a text value longer than %d KB, or values that came to more than %d KB together; long values were stored with their start and end and a note \"Signalith cut\" between them that gives their size", MaxStoredValue>>10, MaxStoredEvent>>10),
			"audit", true, "action", "ingest.values_cut", "events", res.ValuesCut, "senders", strings.Join(res.CutSenders, ", "), "hosts", strings.Join(res.Hosts, ", "))
	}
	if res.FieldsDropped > 0 {
		p.warn("fields", "some event fields were not indexed (invalid names, too many fields, or too many new field names for one day); their values stay in the raw event",
			"fields", res.FieldsDropped)
	}
	// Each once per index and field (fieldBudget.limitTo), so a sender
	// whose values another sender's typed out of the index can be told
	// (ING-07).
	clashes, rejected := p.names.takeClashes()
	if rejected > 0 {
		p.stats.ValuesNotIndexed.Add(rejected)
		p.warn("typeclash", "some field values were not indexed: their field holds another type in that index (a number, say), so they are kept in the event but are not searchable by the field",
			"values", rejected)
	}
	for _, c := range clashes {
		if p.Log != nil {
			msg := "a field's value could not be indexed: the first value of that name sent today gave it another type (a number, say), so values of other kinds are kept in the event but are not searchable by the field"
			if c.First == PinnedBy {
				msg = "a field's value could not be indexed: Signalith pinned the field as a number in that index, so values of other kinds are kept in the event but are not searchable by the field"
			}
			p.Log.Warn(msg,
				"audit", true, "action", "ingest.type_clash", "index", c.Index, "field", c.Field, "typed_by", c.First, "sender", c.Sender)
		}
	}
	if len(reserved) > 0 {
		p.warn("reserved", "some events carried fields that only Signalith sets, such as the sample-data marker; the events were stored without those fields",
			"fields", strings.Join(reserved, ", "))
	}
	return res, nil
}

// resendWindow is how long after UTC midnight a resent event filed under
// the time it arrived is looked for in the previous day's index.
const resendWindow = 30 * time.Minute

// versionReader reads documents' versions (store.Client and
// store.BulkGroup).
type versionReader interface {
	MGetVersions(ctx context.Context, refs []store.Ref) (map[store.Ref]store.Version, error)
}

// sentBeforeMidnight keeps a resend from being stored twice when its
// index changed with the date (ING3-06). An event with no usable time of
// its own is filed under the time it arrived, so a request first sent
// just before UTC midnight and sent again just after (Fluent Bit and HEC
// senders do after a 503) would go to the next day's index, where its
// document ID is new. In the first resendWindow of a day, the events at
// arrived (positions in events and docs) are looked for, by ID, in the
// index they would have gone to before midnight; one found there is
// written to that index instead, where OpenSearch refuses it as a
// duplicate. Nothing changes when the store cannot read documents or the
// read fails: the event is written as before.
func (p *Pipeline) sentBeforeMidnight(ctx context.Context, prefix string, recv time.Time, events []Event, docs []store.IndexedDoc, arrived []int) {
	midnight := recv.UTC().Truncate(24 * time.Hour)
	if len(arrived) == 0 || recv.Sub(midnight) >= resendWindow {
		return
	}
	vr, ok := p.Store.(versionReader)
	if !ok {
		return
	}
	before := midnight.Add(-time.Nanosecond)
	refs := make([]store.Ref, 0, len(arrived))
	at := make([]int, 0, len(arrived))
	for _, i := range arrived {
		prev := p.Rollover.IndexFor(prefix, events[i].Model, before)
		if prev == docs[i].Index {
			continue // a monthly index: the same either side of midnight
		}
		refs = append(refs, store.Ref{Index: prev, ID: docs[i].ID})
		at = append(at, i)
	}
	if len(refs) == 0 {
		return
	}
	found, err := vr.MGetVersions(ctx, refs)
	if err != nil {
		return
	}
	for j, r := range refs {
		if _, ok := found[r]; ok {
			docs[at[j]].Index = r.Index
		}
	}
}

// sentBeforeSwitch keeps a resend from being stored twice when its day
// moved to a new index between the sends: its next part, or daily
// indices once its month closed (ING3-06). The events going to the new
// index that are dated before the switch (and, for SwitchWindow after
// it, all of them) are looked for, by ID, in the one they went to before
// (Rollover.Before), in one read per batch; one found there is written
// to that index instead, where OpenSearch refuses it as a duplicate.
// Nothing changes when the store cannot read documents or the read
// fails.
func (p *Pipeline) sentBeforeSwitch(ctx context.Context, prefix string, recv time.Time, events []Event, docs []store.IndexedDoc) {
	vr, ok := p.Store.(versionReader)
	if !ok || p.Rollover == nil {
		return
	}
	var refs []store.Ref
	var at []int
	for i := range docs {
		if docs[i].ID == "" || i >= len(events) {
			continue
		}
		if prev := p.Rollover.Before(prefix, events[i].Model, events[i].Time, docs[i].Index, recv); prev != "" && prev != docs[i].Index {
			refs = append(refs, store.Ref{Index: prev, ID: docs[i].ID})
			at = append(at, i)
		}
	}
	if len(refs) == 0 {
		return
	}
	found, err := vr.MGetVersions(ctx, refs)
	if err != nil {
		return
	}
	for j, r := range refs {
		if _, ok := found[r]; ok {
			docs[at[j]].Index = r.Index
		}
	}
}

// storedSensor returns the last sensor status line among the events that
// were stored (errs are the ones that were not). Which line is newest
// goes by the order they came, never by the time a line gives itself: a
// sensor whose clock ran ahead, or a sender writing a time far ahead,
// would otherwise keep its status forever. That time is kept for the
// page, but never later than when the line arrived (recv).
func storedSensor(events []Event, errs []store.BulkItemError, recv time.Time) *SensorStatus {
	var out *SensorStatus
	for i := len(events) - 1; i >= 0 && out == nil; i-- {
		s := events[i].Sensor
		if s == nil || slices.ContainsFunc(errs, func(e store.BulkItemError) bool { return e.Pos == i }) {
			continue
		}
		out = s
	}
	if out != nil && (out.At.IsZero() || out.At.After(recv)) {
		out.At = recv
	}
	return out
}

// dropReserved removes the fields a sender may not set (see Reserved)
// from an event's fields, adds the names it found to seen, and returns how
// many it removed. Ingest drops them rather than refuse the event: the
// event is real activity that must stay visible, and an agent that is
// refused sends the same batch again forever. An event that could carry
// the sample-data marker would hide from live detections and be deleted
// with the sample data. On the sample-data loader's pipeline it then
// marks the event with the load's ID; the marker the generator already
// put there is not counted.
func (p *Pipeline) dropReserved(f map[string]any, seen *[]string) int {
	n := 0
	for k := range f {
		if !Reserved(k) {
			continue
		}
		delete(f, k)
		if k == datamodel.SampleField && p.SampleMark != "" {
			continue
		}
		n++
		if !slices.Contains(*seen, k) && len(*seen) < 20 {
			*seen = append(*seen, k)
		}
	}
	if p.SampleMark != "" {
		f[datamodel.SampleField] = p.SampleMark
	}
	return n
}

// retryable returns, for events OpenSearch rejected because of a field,
// their documents with only known fields, their positions in events, and
// how many fields that left out (also added to each event's
// dropped_fields).
func retryable(errs []store.BulkItemError, events []Event, docs []store.IndexedDoc) ([]store.IndexedDoc, []int, int) {
	var retry []store.IndexedDoc
	var pos []int
	removed := 0
	for _, e := range errs {
		if !fieldRejection(e.Type) || e.Pos < 0 || e.Pos >= len(events) || containsInt(pos, e.Pos) {
			continue
		}
		ev := &events[e.Pos]
		lost := map[string]any{}
		n := onlyKnown(ev.Fields, func(k string, v any) { lost[k] = v })
		if n == 0 {
			continue // nothing to leave out; the rejection stands
		}
		keepDropped(ev.Fields, lost)
		prev, _ := ev.Fields["dropped_fields"].(int64)
		ev.Fields["dropped_fields"] = prev + int64(n)
		removed += n
		retry = append(retry, store.IndexedDoc{Index: docs[e.Pos].Index, ID: docs[e.Pos].ID, Doc: ev.Document()})
		pos = append(pos, e.Pos)
	}
	return retry, pos, removed
}

// resend writes docs again, for the events at pos (in the order given),
// and returns errs with the errors of that write added, their positions
// those in events. When the write fails as a whole, each document gets
// the error, as one refused for now.
func (p *Pipeline) resend(ctx context.Context, errs []store.BulkItemError, docs []store.IndexedDoc, pos []int) []store.BulkItemError {
	start := time.Now()
	again, err := p.Store.Bulk(ctx, docs)
	observeBulk(time.Since(start), err)
	if err != nil {
		again = make([]store.BulkItemError, len(docs))
		for i, d := range docs {
			again[i] = store.BulkItemError{Index: d.Index, Reason: err.Error(), Pos: i, Status: http.StatusServiceUnavailable}
		}
	}
	for i := range again {
		// Positions in the resend are positions in events here.
		again[i].Pos = pos[min(max(again[i].Pos, 0), len(pos)-1)]
	}
	return append(errs, again...)
}

// refileBlocked returns, for events OpenSearch refused because their
// index takes no more writes (see WriteBlocked), documents that file them
// under the time they arrived (recv), with their own time as device_time,
// and their positions in events. docs[pos].Index is changed to the new
// index. An event already filed under its arrival is left as refused,
// and write counts it, like a refiled event whose new index is blocked
// too, as refused for now: that block is not about the event.
func (p *Pipeline) refileBlocked(errs []store.BulkItemError, events []Event, docs []store.IndexedDoc, recv time.Time, prefix string) ([]store.IndexedDoc, []int) {
	var refile []store.IndexedDoc
	var pos []int
	for _, e := range errs {
		if !WriteBlocked(e) || e.Pos < 0 || e.Pos >= len(events) || containsInt(pos, e.Pos) {
			continue
		}
		ev := &events[e.Pos]
		index := p.Rollover.IndexFor(prefix, ev.Model, recv)
		if index == docs[e.Pos].Index {
			continue
		}
		if ev.DeviceTime.IsZero() {
			ev.DeviceTime = ev.Time
		}
		// The arrival day's index. Retention may block even that for a
		// moment (with monthly indices it is this month's, blocked before
		// a last check), so a refusal there is one for now (see write). A
		// spooled event keeps its arrival in Received.
		ev.Time, ev.Received, ev.Stored = recv, time.Time{}, time.Time{}
		if a := ev.Arrived; !a.IsZero() && recv.Sub(a) > receivedMark {
			ev.Received = a
		}
		docs[e.Pos].Index = index
		docs[e.Pos].Doc = ev.Document()
		refile = append(refile, docs[e.Pos])
		pos = append(pos, e.Pos)
	}
	return refile, pos
}

// firstWriteBlock returns the device time of the first refiled event, for
// the log.
func firstWriteBlock(events []Event, pos []int) string {
	if len(pos) == 0 {
		return ""
	}
	return events[pos[0]].DeviceTime.UTC().Format(time.RFC3339)
}

// WriteBlocked reports whether OpenSearch refused an event because its
// index takes no writes for good: index.blocks.write (FORBIDDEN/8, which
// retention's compaction sets), index.blocks.read_only (FORBIDDEN/5), or
// a searchable snapshot mounted from cold storage. Unlike the flood-stage
// block (read_only_allow_delete, FORBIDDEN/12 or TOO_MANY_REQUESTS/12),
// which OpenSearch lifts once its disk has room, and the blocks on the
// whole cluster, sending the event again does not help: Temporary is
// false for it.
func WriteBlocked(e store.BulkItemError) bool {
	if e.Type != "cluster_block_exception" {
		return false
	}
	r := e.Reason
	return strings.Contains(r, "/index write (api)") || strings.Contains(r, "/index read-only (api)") ||
		strings.Contains(r, "remote index is read-only") || strings.Contains(r, "searchable snapshot")
}

// Temporary reports whether OpenSearch turned an event away for a reason
// that may pass, so the sender should send it again later: too busy
// (429, es_rejected_execution_exception), a write block such as a full
// disk (cluster_block_exception, but not a block on the event's index
// alone, see WriteBlocked), no room for the day's new index under the
// shard limit (see shardLimit), or a failure on its side (5xx).
func Temporary(e store.BulkItemError) bool {
	if shardLimit(e) {
		return true
	}
	if WriteBlocked(e) {
		return false
	}
	switch e.Type {
	case "cluster_block_exception", "es_rejected_execution_exception", "circuit_breaking_exception",
		"unavailable_shards_exception", "process_cluster_event_timeout_exception", "timeout_exception":
		return true
	}
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// Busy reports whether OpenSearch refused an event for now because of
// its load rather than the event: too busy (429,
// es_rejected_execution_exception, circuit_breaking_exception), shards
// unavailable or slow, a failure on its side (5xx), or the flood-stage
// block of a full disk (read_only_allow_delete, block 12) or another
// block on the whole cluster (a block on the event's index alone is
// WriteBlocked, not temporary), or no room for a new index under the
// shard limit (max_event_age keeps the event's day within the last few
// days the cluster keeps, so it is room the cluster lacks, not a fault
// of the event, and a spool must keep it until room is made). Such a refusal says
// nothing about the event, so a sender keeping events must not give up
// on it however often it happens.
func Busy(e store.BulkItemError) bool {
	if shardLimit(e) {
		return true
	}
	switch e.Type {
	case "es_rejected_execution_exception", "circuit_breaking_exception", "unavailable_shards_exception",
		"process_cluster_event_timeout_exception", "timeout_exception":
		return true
	case "cluster_block_exception":
		return !WriteBlocked(e)
	}
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// TemporaryError reports whether a whole write failed for a reason that
// may pass, as Temporary does for one event: OpenSearch could not be
// reached or did not answer in time, or it answered 429, a 5xx, a
// cluster block or 413 (the request was larger than its
// http.max_content_length: store.BulkGroup splits such requests, and
// sent again in smaller requests the events are taken). A request it
// refused for good (another 4xx, such as a wrong password) is not.
func TemporaryError(err error) bool {
	if err == nil {
		return false
	}
	var se *store.Error
	if errors.As(err, &se) {
		return se.Status == http.StatusTooManyRequests || se.Status >= 500 || se.Status == http.StatusRequestEntityTooLarge ||
			strings.Contains(se.Body, "cluster_block_exception") || strings.Contains(se.Body, "es_rejected_execution_exception")
	}
	return true
}

// shardLimit reports whether OpenSearch refused to create the event's
// index because the cluster holds the most shards it allows
// (cluster.max_shards_per_node times the data nodes). Like a full disk,
// it passes once room is made, so the event is sent again rather than
// dropped.
func shardLimit(e store.BulkItemError) bool {
	return e.Type == "validation_exception" && strings.Contains(e.Reason, "maximum") && strings.Contains(e.Reason, "shards open")
}

// firstShardLimit returns the reason of the first shard-limit refusal.
func firstShardLimit(errs []store.BulkItemError) string {
	for _, e := range errs {
		if shardLimit(e) {
			return e.Reason
		}
	}
	return ""
}

// fieldRejection reports whether OpenSearch turned a document away because
// of one of its fields: a value the mapping cannot take, or a full mapping.
func fieldRejection(errType string) bool {
	switch errType {
	case "mapper_parsing_exception", "illegal_argument_exception", "document_parsing_exception", "strict_dynamic_mapping_exception":
		return true
	}
	return false
}

// keepOthers returns the errors not about the documents at pos.
func keepOthers(errs []store.BulkItemError, pos []int, retried func(errType string) bool) []store.BulkItemError {
	var out []store.BulkItemError
	for _, e := range errs {
		if !containsInt(pos, e.Pos) || !retried(e.Type) {
			out = append(out, e)
		}
	}
	return out
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// warn logs at most once a minute per kind.
// maxWarnKinds is how many kinds of warning warn keeps the time of
// before it forgets old ones.
const maxWarnKinds = 1000

func (p *Pipeline) warn(kind, msg string, args ...any) {
	if p.Log == nil {
		return
	}
	now := time.Now()
	p.warnMu.Lock()
	if p.warned == nil {
		p.warned = map[string]time.Time{}
	}
	last, seen := p.warned[kind]
	if seen && now.Sub(last) < time.Minute {
		p.warnMu.Unlock()
		return
	}
	if len(p.warned) >= maxWarnKinds {
		// Kinds keyed by sender: forget those not seen this minute.
		for k, t := range p.warned {
			if now.Sub(t) >= time.Minute {
				delete(p.warned, k)
			}
		}
	}
	p.warned[kind] = now
	p.warnMu.Unlock()
	p.Log.Warn(msg, args...)
}

// ErrBusy means too many ingest requests are being written already; the
// sender should retry shortly (Fluent Bit does on a 503).
var ErrBusy = errors.New("Signalith is busy writing other events; send again in a few seconds")

// DefaultMaxConcurrent is how many ingest requests are decoded and written
// at once when Pipeline.MaxConcurrent is not set. Each request waits on its
// bulk write to OpenSearch, so too few slots leave both the server's CPU
// and OpenSearch idle: in the lab load test 8 slots held one 2-core server
// to about 11,000 events a second with OpenSearch mostly idle. The bodies
// those requests hold stay capped by MaxReceiving whatever this is.
const DefaultMaxConcurrent = 32

// Document returns the OpenSearch document for an event, dropping empty
// values so searches like user=* only match real values. The event time,
// data model and device time always come from the event itself, never
// from a field of the same name.
func (e Event) Document() map[string]any {
	doc := map[string]any{}
	for k, v := range e.Fields {
		switch k {
		case "@timestamp", "datamodel", "device_time":
			continue
		}
		if s, ok := v.(string); ok {
			s = strings.TrimSpace(s)
			if s == "" || s == "-" {
				continue
			}
			v = s
		}
		if v == nil {
			continue
		}
		doc[k] = v
	}
	doc["@timestamp"] = e.Time.UTC().Format(time.RFC3339Nano)
	doc["datamodel"] = e.Model
	if !e.DeviceTime.IsZero() {
		doc["device_time"] = e.DeviceTime.UTC().Format(time.RFC3339Nano)
	}
	if !e.Received.IsZero() {
		doc[ReceivedField] = e.Received.UTC().Format(time.RFC3339Nano)
	}
	if !e.Stored.IsZero() {
		doc[StoredField] = FormatStored(e.Stored)
	}
	return doc
}

// Normalize maps one record to an event. tag is the Fluent Bit tag, which
// says what kind of source the record came from.
func Normalize(tag string, r map[string]any, now time.Time) Event {
	ev := parseRecord(tag, r, now)
	if ev.Model == "" {
		ev.Model = "Other"
	}
	if ev.Fields == nil {
		ev.Fields = map[string]any{}
	}
	if ev.Time.IsZero() {
		ev.Time = recordTime(r, now, ev.Fields)
		ev.arrival = ev.Time.Equal(now)
	}
	if _, ok := ev.Fields["message"]; !ok {
		raw, _ := json.Marshal(r)
		ev.Fields["message"] = string(raw)
	}
	if !hasSource(ev.Fields) {
		// Where the agent read it: the file (the tail inputs' Path_Key),
		// or the journal.
		if f := str(r, "file"); f != "" {
			ev.Fields["source"] = truncateUTF8(CapValue(f), maxSourceLen)
		} else if strings.HasPrefix(tag, "linux.journal") {
			ev.Fields["source"] = "journald"
		}
	}
	return ev
}

// maxSourceLen caps a source taken from a file path.
const maxSourceLen = 1024

func hasSource(f map[string]any) bool {
	s, ok := f["source"].(string)
	return ok && s != ""
}

// setSource gives an event without a source one, as Splunk's source field
// reads: a Windows event's log (WinEventLog:Security), else how it arrived.
func setSource(f map[string]any, intake string) {
	if hasSource(f) {
		return
	}
	if st, _ := f["sourcetype"].(string); strings.HasPrefix(st, "WinEventLog:") {
		f["source"] = st
	} else if intake != "" {
		f["source"] = intake
	}
}

func sourcetypeForTag(tag string) string {
	switch {
	case strings.HasPrefix(tag, "linux.auth"):
		return "linux:auth"
	case strings.HasPrefix(tag, "syslog"):
		return "syslog"
	case strings.HasPrefix(tag, "linux."):
		return "linux:" + strings.TrimPrefix(tag, "linux.")
	}
	return "syslog"
}

func parseGeneric(r map[string]any) Event {
	fields := map[string]any{"sourcetype": "json"}
	for k, v := range r {
		if k == "date" || k == "@timestamp" {
			continue // the record's time; see recordTime
		}
		switch v.(type) {
		case map[string]any, []any:
			b, _ := json.Marshal(v)
			fields[k] = string(b)
		default:
			fields[k] = v
		}
	}
	return Event{Model: "Other", Fields: fields}
}

// recordTime reads Fluent Bit's "date" key, or "@timestamp" when a record
// has no usable date (JSON sent by a script or another shipper): epoch
// seconds, milliseconds or microseconds, as a number or a string, or a
// string in one of timeLayouts or recordLayouts, falling back to now.
// Like every event time, it is then kept within ingest's window (see
// TimeUsable).
//
// A string with no time zone, such as "2026-10-30 12:00:00", could be in
// any zone, so it is treated as a syslog line's is: the event takes the
// collector's time (Fluent Bit's date) or when it arrived, and fields
// gets the time as written in DeviceClockField (ING-214). A time that
// cannot be read at all is kept there as it was sent (ING3-04), so the
// event's own time is never lost.
func recordTime(r map[string]any, now time.Time, fields map[string]any) time.Time {
	for _, k := range []string{"date", "@timestamp"} {
		if t, ok := timeValue(r[k]); ok {
			return t
		}
	}
	if fields == nil {
		return now.UTC()
	}
	if _, set := fields[DeviceClockField]; set {
		return now.UTC()
	}
	for _, k := range []string{"date", "@timestamp"} {
		if s, ok := r[k].(string); ok {
			if t, ok := zonelessTime(s); ok {
				fields[DeviceClockField] = FormatDeviceClock(t)
				return now.UTC()
			}
		}
	}
	for _, k := range []string{"date", "@timestamp"} {
		if s, ok := keptValue(r[k]); ok {
			fields[DeviceClockField] = truncateUTF8(strings.TrimSpace(s), maxDeviceClockLen)
			break
		}
	}
	return now.UTC()
}

// maxDeviceClockLen caps a time kept as sent in DeviceClockField.
const maxDeviceClockLen = 256

// timeValue reads a record's time: epoch seconds, milliseconds or
// microseconds as a number or a numeric string (see epochTime), or a
// string in one of timeLayouts or recordLayouts. Any other number is
// read as seconds, as before, so the event is retimed with that time in
// device_time.
func timeValue(v any) (time.Time, bool) {
	switch d := v.(type) {
	case float64:
		return numberTime(d)
	case json.Number:
		if f, err := d.Float64(); err == nil {
			return numberTime(f)
		}
	case string:
		if t, ok := parseTime(d); ok {
			return t, true
		}
		s := strings.TrimSpace(d)
		if f, err := strconv.ParseFloat(s, 64); err == nil && s != "" && (s[0] >= '0' && s[0] <= '9') {
			return epochTime(f)
		}
		for _, l := range recordLayouts {
			t, err := time.Parse(l, s)
			if err != nil {
				continue
			}
			if strings.HasSuffix(l, "MST") && !knownZone(t) {
				return time.Time{}, false
			}
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// numberTime reads a number as epochTime does, and any other number but
// NaN as epoch seconds.
func numberTime(f float64) (time.Time, bool) {
	if t, ok := epochTime(f); ok {
		return t, true
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return time.Time{}, false
	}
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC(), true
}

// epochTime reads an epoch time by its size, as senders mean it: seconds
// up to the year 2286 (1e10), milliseconds from 1e11 to 1e13 and
// microseconds from 1e14 to 1e16, each with a fraction for finer times. A
// number between those, zero or less, NaN or an infinity is no time: read
// as seconds, a time in milliseconds was the year 57879.
func epochTime(f float64) (time.Time, bool) {
	switch {
	case math.IsNaN(f) || f <= 0:
		return time.Time{}, false
	case f <= 1e10:
		sec := int64(f)
		return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC(), true
	case f >= 1e11 && f <= 1e13:
		ms := int64(f)
		return time.UnixMilli(ms).Add(time.Duration((f - float64(ms)) * 1e6)).UTC(), true
	case f >= 1e14 && f <= 1e16:
		us := int64(f)
		return time.UnixMicro(us).Add(time.Duration((f - float64(us)) * 1e3)).UTC(), true
	}
	return time.Time{}, false
}

// recordLayouts are further ways JSON senders write a record's time:
// offsets without a colon (Java and .NET loggers), a space before the
// time with Z or an offset, Apache's common log format and RFC 1123 (HTTP
// dates). A fraction of a second after the seconds is read too.
var recordLayouts = []string{
	"2006-01-02T15:04:05Z0700",
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05Z0700",
	"02/Jan/2006:15:04:05 -0700",
	time.RFC1123Z,
	time.RFC1123,
}

var timeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05.000000000 -0700",
	"2006-01-02 15:04:05 MST",
	"2006-01-02T15:04:05.000000000Z",
}

// zonelessLayouts are times with no zone, which parseTime does not take.
var zonelessLayouts = []string{"2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999"}

// zonelessTime reads a time with no zone, as its wall clock.
func zonelessTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, l := range zonelessLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, l := range timeLayouts {
		t, err := time.Parse(l, s)
		if err != nil {
			continue
		}
		if strings.HasSuffix(l, "MST") && !knownZone(t) {
			// Go reads a zone name it doesn't know (one that isn't this
			// server's, or "XYZ") as UTC, which could be hours off: the
			// time isn't used, and the receive time is.
			return time.Time{}, false
		}
		return t.UTC(), true
	}
	return time.Time{}, false
}

// knownZone reports whether a time parsed with a zone name has the offset
// that name stands for: UTC and GMT, or this server's own zone names. Go
// gives any other name an offset of zero.
func knownZone(t time.Time) bool {
	name, off := t.Zone()
	if off != 0 || name == "UTC" || name == "GMT" {
		return true
	}
	local, _ := t.In(time.Local).Zone()
	return name == local
}

func has(r map[string]any, k string) bool {
	_, ok := r[k]
	return ok
}

// str returns the first present key as a string.
func str(r map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := r[k]; ok && v != nil {
			switch x := v.(type) {
			case string:
				return x
			case json.Number:
				return x.String()
			case float64:
				return strconv.FormatFloat(x, 'f', -1, 64)
			default:
				return fmt.Sprint(x)
			}
		}
	}
	return ""
}

// atoi returns a number for numeric strings, or nil.
func atoi(s string) any {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if n, err := strconv.ParseInt(s[2:], 16, 64); err == nil {
			return n
		}
	}
	return nil
}

// baseName returns the file name of a Windows or Unix path.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// parseRecord runs the parser for a record's kind of source. A parser that
// panics on a crafted record stores the record as a generic event instead,
// so one bad record cannot fail the batch it came in or stop the server.
func parseRecord(tag string, r map[string]any, now time.Time) (ev Event) {
	defer func() {
		if p := recover(); p != nil {
			parserPanics.Add(1)
			if last := lastParserPanicLog.Load(); now.Unix()-last >= 60 && lastParserPanicLog.CompareAndSwap(last, now.Unix()) {
				slog.Warn("a record stopped its parser; stored it as a generic event (logged once a minute)", "tag", tag, "panic", fmt.Sprint(p))
			}
			ev = parseGeneric(r)
		}
	}()
	switch {
	case tag == SensorStatusTag:
		ev = parseSensorStatus(r)
	case isGitHubTag(tag) && isGitHubEvent(r):
		// Sent as GitHub's and shaped like a GitHub event: GitHub's, even
		// when its keys also look like another source's (ts and uid, as
		// Zeek's lines have).
		ev = ParseGitHub(r)
	case isWazuhTag(tag) || IsWazuhAlert(r):
		ev = parseWazuhRecord(r)
	case isZeekTag(tag) || (!isSuricataTag(tag) && IsZeekRecord(r)):
		ev = parseZeekRecord(tag, r)
	case isSuricataTag(tag) || IsSuricataEVE(r):
		ev = parseSuricataRecord(r)
	case tag == CloudTrailTag || strings.HasPrefix(tag, CloudTrailTag+".") || IsCloudTrailRecord(r):
		ev = ParseCloudTrail(r)
	case tag == AzureTag || strings.HasPrefix(tag, AzureTag+".") || IsAzureRecord(r):
		ev = ParseAzure(r)
	case tag == O365Tag || strings.HasPrefix(tag, O365Tag+".") || IsO365Record(r):
		ev = ParseO365(r)
	case tag == GCPTag || strings.HasPrefix(tag, GCPTag+".") || IsGCPRecord(r):
		ev = ParseGCP(r)
	case tag == OktaTag || strings.HasPrefix(tag, OktaTag+".") || IsOktaRecord(r):
		ev = ParseOkta(r)
	case isKubernetesTag(tag) || IsKubernetesRecord(r):
		ev = ParseKubernetes(kubeLine(r))
	case isGitHubTag(tag) || githubSniffTag(tag) && IsGitHubRecord(r):
		ev = ParseGitHub(r)
	case isWindowsRecord(tag, r):
		ev = parseWindows(r)
	case strings.HasPrefix(tag, "linux.clamav"):
		ev = parseClamAVRecord(r)
	case strings.HasPrefix(tag, WebTag):
		ev = parseWebRecord(r)
	case strings.HasPrefix(tag, "linux.audit"):
		ev = parseAuditdRecord(r)
	case strings.HasPrefix(tag, "linux.journal") || has(r, "MESSAGE"):
		ev = parseJournal(r)
	case strings.HasPrefix(tag, "linux.") || strings.HasPrefix(tag, "syslog") || has(r, "log"):
		ev = parseSyslogLine(str(r, "log", "message"), sourcetypeForTag(tag), now)
	default:
		ev = parseGeneric(r)
	}
	return ev
}

var (
	// parserPanics counts records whose parser panicked.
	parserPanics atomic.Int64
	// lastParserPanicLog is when a parser panic was last logged, in Unix
	// seconds.
	lastParserPanicLog atomic.Int64
)
