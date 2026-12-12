// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/signalith/internal/assets"
	"github.com/jrsamsanchez/signalith/internal/geoip"
	"github.com/jrsamsanchez/signalith/internal/intel"
	"github.com/jrsamsanchez/signalith/internal/lookuptables"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/store"
	sumidx "github.com/jrsamsanchez/signalith/internal/summary"
)

// Options tune query execution.
type Options struct {
	IndexPrefix     string // default "signalith"
	DefaultEarliest string // used when a query has no earliest=; "" means all time
	DefaultEvents   int    // events returned when no head is given (default 100)
	MaxEvents       int    // events fetched for in-memory post-processing (default and at most 10000)
	MaxBuckets      int    // stats rows fetched before truncating (default 50000)
	// MaxSearches caps the searches running at once (default 8), apart
	// from the detection scheduler's (see Background). Each can hold up to
	// MaxEvents rows in memory and keep a CPU busy.
	MaxSearches int
	// QueueWait is how long a search waits for its turn before failing
	// with ErrBusy (default 15s).
	QueueWait time.Duration
	// SummaryDays is search.summary_days: how far back summary indexes
	// reach, 0 for none (searches then read events only).
	SummaryDays int
}

// maxEventsLimit bounds the rows commands such as join and append keep.
const maxEventsLimit = 100000

// MaxFetchEvents bounds MaxEvents however it is set: one search request
// fetches them, and OpenSearch refuses a request for more than
// index.max_result_window (10,000 unless changed) hits.
const MaxFetchEvents = 10000

// MaxRowsLimit bounds the stats rows a caller may ask for with
// query.Query.MaxRows.
const MaxRowsLimit = 500000

// Engine runs queries.
type Engine struct {
	Store store.Searcher
	// Opt is set before use; SetDefaults changes it afterwards.
	Opt Options
	// Assets backs the enrich command; nil makes enrich an error.
	Assets *assets.Store
	// Intel backs the intel and threatmatch commands; nil makes them errors.
	Intel *intel.Store
	// Lookups backs the lookup command; nil makes it an error.
	Lookups *lookuptables.Store
	// GeoIP backs the iplocation command; nil makes it an error.
	GeoIP *geoip.Store
	// Summaries says which slots summary indexes cover; nil reads
	// events only.
	Summaries *sumidx.Coverage

	optMu   sync.RWMutex
	slotsMu sync.Mutex
	slots   chan struct{}
	perUser map[string]*userSlots
}

// userSlots is one user's share of the search slots, kept while any of
// the user's searches holds or waits for one of them, so users who have
// stopped searching are not remembered (SRCH-03).
type userSlots struct {
	ch   chan struct{}
	refs int
}

// SetDefaults changes the default time range, the most events a search
// fetches and how far back summaries reach, for searches that start
// after it returns.
func (e *Engine) SetDefaults(earliest string, maxEvents, summaryDays int) {
	e.optMu.Lock()
	defer e.optMu.Unlock()
	e.Opt.DefaultEarliest, e.Opt.MaxEvents, e.Opt.SummaryDays = earliest, maxEvents, summaryDays
}

// SummaryDays returns search.summary_days as last set.
func (e *Engine) SummaryDays() int {
	e.optMu.RLock()
	defer e.optMu.RUnlock()
	return e.Opt.SummaryDays
}

// ErrBusy is returned when MaxSearches searches are already running and
// none finished within QueueWait.
var ErrBusy = errors.New("Signalith is busy running other searches; try again in a few seconds")

// QueryError is a query that cannot run as written, such as one naming an
// index outside Signalith's events, as opposed to OpenSearch failing; the
// API answers it with 400. Err, when set, is the cause callers can test
// with errors.Is, such as geoip.ErrLoading, which passes.
type QueryError struct {
	Msg string
	Err error
	// data is set when the search failed on what some indices hold
	// rather than on what it asks: shards failed on it, or OpenSearch
	// could not merge what the shards gave. partial says some shards
	// answered, indices names those that failed.
	data, partial bool
	indices       []string
}

func (e *QueryError) Error() string { return e.Msg }

func (e *QueryError) Unwrap() error { return e.Err }

// OnData reports whether the search failed on what the indices hold
// rather than on what it asks, so the same search may run once they
// hold something else.
func (e *QueryError) OnData() bool { return e.data }

type backgroundKey struct{}

// Background marks ctx as the detection scheduler's own work. Those
// searches do not count against MaxSearches: the scheduler runs a bounded
// number of them itself, and busy analysts must not hold up detections.
func Background(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundKey{}, true)
}

type userKey struct{}

// ForUser marks ctx as a signed-in user's work. One user's searches hold
// at most half of the MaxSearches slots at once, so one user (or one
// stolen sign-in) cannot keep everyone else waiting.
func ForUser(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, userKey{}, user)
}

// ErrUserBusy is returned when a user's own searches already hold their
// share of the slots and none finished within QueueWait.
var ErrUserBusy = errors.New("You already have several searches running; wait for one to finish, then try again")

// perUserSearches is how many of MaxSearches slots one user's searches
// may hold at once.
func perUserSearches(total int) int {
	return max(1, total/2)
}

// acquire waits for one of MaxSearches slots, and for one of the user's
// own share of them when ctx names a user (see ForUser), and returns the
// function that frees them.
func (e *Engine) acquire(ctx context.Context) (func(), error) {
	if bg, _ := ctx.Value(backgroundKey{}).(bool); bg {
		return func() {}, nil
	}
	o := e.opts()
	user, _ := ctx.Value(userKey{}).(string)
	e.slotsMu.Lock()
	if e.slots == nil {
		e.slots = make(chan struct{}, o.MaxSearches)
	}
	slots := e.slots
	var mine chan struct{}
	if user != "" {
		if e.perUser == nil {
			e.perUser = map[string]*userSlots{}
		}
		u := e.perUser[user]
		if u == nil {
			u = &userSlots{ch: make(chan struct{}, perUserSearches(cap(slots)))}
			e.perUser[user] = u
		}
		u.refs++
		mine = u.ch
	}
	e.slotsMu.Unlock()
	// done forgets the user's share once nothing of theirs holds or
	// waits for it.
	done := func() {
		if user == "" {
			return
		}
		e.slotsMu.Lock()
		if u := e.perUser[user]; u != nil {
			if u.refs--; u.refs <= 0 {
				delete(e.perUser, user)
			}
		}
		e.slotsMu.Unlock()
	}

	t := time.NewTimer(o.QueueWait)
	defer t.Stop()
	take := func(c chan struct{}, busy error) error {
		select {
		case c <- struct{}{}:
			return nil
		default:
		}
		select {
		case c <- struct{}{}:
			return nil
		case <-t.C:
			return busy
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if mine != nil {
		if err := take(mine, ErrUserBusy); err != nil {
			done()
			return nil, err
		}
	}
	if err := take(slots, ErrBusy); err != nil {
		if mine != nil {
			<-mine
		}
		done()
		return nil, err
	}
	return func() {
		<-slots
		if mine != nil {
			<-mine
		}
		done()
	}, nil
}

// Row is one result row.
type Row map[string]any

// Result is a query result.
type Result struct {
	Kind      string   `json:"kind"` // events, table, timechart
	Columns   []string `json:"columns"`
	Rows      []Row    `json:"rows"`
	Matched   int64    `json:"matched"` // events matching the search
	Truncated bool     `json:"truncated,omitempty"`
	// Ranked is set when there were more groups than the server keeps,
	// so it kept those that rank first (the most events, or the order
	// of the sort that follows) rather than the first by name.
	Ranked bool `json:"ranked,omitempty"`
	// IDs are the stored events' index and ID, one per row, for a plain
	// event search whose rows are its hits in order; nil otherwise, or
	// when commands changed the rows (len(IDs) != len(Rows)).
	IDs []string `json:"-"`
	// Sampled is set when more events matched than the commands after
	// the search could take: it is how many, the newest, they ran over.
	// Their rows (counts, groups, filters) cover only those.
	Sampled int `json:"sampled,omitempty"`
	// ReadFewer is set when the matching events were too large to read
	// as many as the search asks for (fetchFewer): it is how many, the
	// newest, it read. A detection's run says so (DATA-05).
	ReadFewer int `json:"read_fewer,omitempty"`
	// Approximate is set when OpenSearch could not be sure the series
	// a timechart split by a field shows are those with the most events.
	Approximate bool `json:"approximate,omitempty"`
	// Estimated is set when OpenSearch estimated some numbers: a
	// percentile or median, or a distinct count above 3,000.
	Estimated bool `json:"estimated,omitempty"`
	// MixedFields lists fields that some indices store as numbers or
	// booleans and others as text: text comparisons on them skipped the
	// indices where they cannot run, groups by them used their values as
	// text, and sums and the like read their numbers from text.
	MixedFields []string `json:"mixed_fields,omitempty"`
	// MixedCompared are those of MixedFields that a text comparison
	// could not run on everywhere, so it matched nothing on some days.
	MixedCompared []string `json:"-"`
	// SkippedIndices lists indices the search failed on and so left out,
	// as a field one sender stores differently can make a search fail
	// there: the result covers the rest.
	SkippedIndices []string `json:"skipped_indices,omitempty"`
	// IntelCaseLimited lists the fields on which threatmatch, past
	// OpenSearch's clause limit, matched some domains or emails only in
	// lower or upper case; OlderDataNote marks those where that is so
	// only in data stored before their lowercased copy.
	IntelCaseLimited []string `json:"intel_case_limited,omitempty"`
	// TimeZone is the time zone the search ran in, when not UTC.
	TimeZone string `json:"time_zone,omitempty"`
	// Summaries lists the data models whose summary indexes answered
	// whole 5-minute slots of the search.
	Summaries []string `json:"summaries,omitempty"`
	TookMS    int64    `json:"took_ms"`
	// Drill finds the events behind the numbers in a summary; the search
	// API sets it.
	Drill *query.Drill `json:"drill,omitempty"`
}

// Plan is the OpenSearch request a query compiles to, for "show the
// OpenSearch query" in the UI and for tests.
type Plan struct {
	Index string         `json:"index"`
	Body  map[string]any `json:"body"`
	Mode  string         `json:"mode"` // events, stats, timechart, top, inputlookup, makeresults, eventcount

	// Summaries lists the data models whose summary indexes the search
	// reads for whole 5-minute slots.
	Summaries []string `json:"summaries,omitempty"`

	// SampleLimit is set when the commands after the search need every
	// event it matches but run over at most this many, the newest.
	SampleLimit int `json:"sample_limit,omitempty"`

	transform query.Command
	// intelLimited is Result.IntelCaseLimited of a threatmatch.
	intelLimited []string
	// headCapped is set when a leading head asks for more events than a
	// search returns, so a result with fewer rows than matched is cut.
	headCapped bool
	post       []query.Command
	threat     *query.ThreatMatch
	sum        *summaryUse
	// fill is a fillnull of by fields just before stats, run in
	// OpenSearch as buckets for events that lack those fields.
	fill *query.Fillnull
	// split is a timechart by a field's date histogram, run once Body
	// has found its series.
	split map[string]any
	// maxRows is how many stats rows are read before the result is
	// truncated: MaxBuckets, or more when the query asks.
	maxRows int
}

func (e *Engine) opts() Options {
	e.optMu.RLock()
	o := e.Opt
	e.optMu.RUnlock()
	if o.IndexPrefix == "" {
		o.IndexPrefix = "signalith"
	}
	if o.DefaultEvents <= 0 {
		o.DefaultEvents = 100
	}
	if o.MaxEvents <= 0 {
		o.MaxEvents = 10000
	}
	if o.MaxBuckets <= 0 {
		o.MaxBuckets = 50000
	}
	o.MaxEvents = min(o.MaxEvents, MaxFetchEvents)
	if o.MaxSearches <= 0 {
		o.MaxSearches = 8
	}
	if o.QueueWait <= 0 {
		o.QueueWait = 15 * time.Second
	}
	return o
}

// IndexPattern returns the index pattern for a query. Searches only reach
// Signalith's daily event and risk indices, "<prefix>-<model>-<day>":
// datamodel= must be a built-in data model, and index= one pattern under
// "<prefix>-". Everything else OpenSearch holds (Signalith's own findings,
// cases and intel in "<prefix>_*", other applications' indices, system
// indices, other clusters) is refused with a *QueryError, whoever asks and
// however the query arrived (search, dashboards, detections, the API).
func (e *Engine) IndexPattern(q *query.Query) (string, error) {
	o := e.opts()
	// index= terms (index=a OR index=b) filter inside the pattern, so
	// each must name Signalith's indices as a leading index= would.
	terms := indexTerms(q.Search)
	for _, v := range terms {
		v = strings.ToLower(v)
		if v == "*" {
			continue
		}
		if err := query.CheckIndex(v); err != nil {
			return "", &QueryError{Msg: err.Error()}
		}
		if !strings.HasPrefix(v, o.IndexPrefix+"-") {
			return "", &QueryError{Msg: fmt.Sprintf("index=%q is outside Signalith's events: index patterns must start with %q, for example %s-* or %s-authentication-*", v, o.IndexPrefix+"-", o.IndexPrefix, o.IndexPrefix)}
		}
	}
	if q.Index != "" && q.Index != "*" {
		v := strings.ToLower(q.Index)
		if err := query.CheckIndex(v); err != nil {
			return "", &QueryError{Msg: err.Error()}
		}
		if !strings.HasPrefix(v, o.IndexPrefix+"-") {
			return "", &QueryError{Msg: fmt.Sprintf("index=%q is outside Signalith's events: index patterns must start with %q, for example %s-* or %s-authentication-*", q.Index, o.IndexPrefix+"-", o.IndexPrefix, o.IndexPrefix)}
		}
		return v, nil
	}
	if q.Datamodel != "" {
		if err := query.CheckDatamodel(q.Datamodel); err != nil {
			return "", &QueryError{Msg: err.Error()}
		}
		return o.IndexPrefix + "-" + strings.ToLower(q.Datamodel) + "-*", nil
	}
	// All data except risk events, which are derived from other events;
	// index=* means the same. An index= term that names risk events
	// reads them too.
	if namesRisk(terms, o.IndexPrefix) {
		return o.IndexPrefix + "-*", nil
	}
	return o.IndexPrefix + "-*,-" + o.IndexPrefix + "-risk-*", nil
}

// indexTerms returns the values of the index= terms of a search, not
// those under NOT, which only leave indices out.
func indexTerms(e query.Expr) []string {
	var out []string
	var walk func(query.Expr)
	walk = func(e query.Expr) {
		switch e := e.(type) {
		case *query.And:
			for _, c := range e.Children {
				walk(c)
			}
		case *query.Or:
			for _, c := range e.Children {
				walk(c)
			}
		case *query.Compare:
			if strings.EqualFold(e.Field, IndexField) && !e.Ref && e.Op == "=" {
				out = append(out, e.Value)
			}
		}
	}
	walk(e)
	return out
}

// namesRisk reports whether an index pattern among terms matches the
// risk events' indices.
func namesRisk(terms []string, prefix string) bool {
	for _, v := range terms {
		v = strings.ToLower(v)
		for _, name := range []string{prefix + "-risk-2026.01.01", prefix + "-risk-2026.01"} {
			if ok, _ := path.Match(v, name); ok && v != "*" {
				return true
			}
		}
	}
	return false
}

// Compile builds the OpenSearch request for a query without running it.
func (e *Engine) Compile(q *query.Query) (*Plan, error) {
	if hasSubsearchTerms(q) {
		// The subsearches among the terms run when the search does;
		// until then they compile on their own and match everything.
		var bad error
		check := func(s *query.Subsearch) {
			if _, err := e.Compile(subsearch(s.Query, q)); err != nil && bad == nil {
				bad = err
			}
		}
		query.WalkSubsearches(q.Search, check)
		for _, c := range q.Commands {
			if w, ok := c.(*query.Where); ok {
				query.WalkSubsearches(w.Expr, check)
			}
		}
		if bad != nil {
			return nil, bad
		}
		q = withoutSubsearches(q)
	}
	p, err := e.compile(q)
	if err != nil {
		// A search that does not compile is the user's to fix
		// (SRCH3-08).
		var qe *QueryError
		if !errors.As(err, &qe) {
			err = &QueryError{Msg: err.Error(), Err: err}
		}
		return nil, err
	}
	// A subsearch that does not compile fails the search before it runs.
	cmds := p.post
	switch t := p.transform.(type) {
	case *query.MultiSearch, *query.Set:
		cmds = append([]query.Command{t}, cmds...)
	}
	if err := e.compileSubsearches(cmds, q); err != nil {
		return nil, err
	}
	return p, nil
}

func (e *Engine) compileSubsearches(cmds []query.Command, q *query.Query) error {
	for _, c := range cmds {
		var sub *query.Query
		switch c := c.(type) {
		case *query.Join:
			sub = c.Sub
		case *query.Append:
			sub = c.Sub
		case *query.Union:
			for _, s := range c.Subs {
				if _, err := e.Compile(subsearch(s, q)); err != nil {
					return err
				}
			}
		case *query.MultiSearch:
			for _, s := range c.Subs {
				if _, err := e.Compile(subsearch(s, q)); err != nil {
					return err
				}
			}
		case *query.Set:
			for _, s := range c.Subs {
				if _, err := e.Compile(subsearch(s, q)); err != nil {
					return err
				}
			}
		case *query.AppendPipe:
			if err := e.compileSubsearches(c.Commands, q); err != nil {
				return err
			}
		}
		if sub != nil {
			if _, err := e.Compile(subsearch(sub, q)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) compile(q *query.Query) (*Plan, error) {
	return e.compilePlan(q, false)
}

// compileSub compiles a subsearch whose rows join, append, union,
// multisearch or set combine with others: a plain event search takes up
// to search.max_events, as when later commands look at them all, not the
// newest 100, and its result is marked Sampled when more match.
func (e *Engine) compileSub(q *query.Query) (*Plan, error) {
	return e.compilePlan(q, true)
}

// compilePlan compiles q; whole plans a plain event search as one whose
// events are all used (see compileSub).
func (e *Engine) compilePlan(q *query.Query, whole bool) (*Plan, error) {
	o := e.opts()
	cmds := q.Commands
	if len(cmds) > 0 {
		if c, ok := cmds[0].(*query.InputLookup); ok {
			// The rows come from a lookup table, not from OpenSearch.
			return &Plan{Mode: "inputlookup", transform: c, post: cmds[1:]}, nil
		}
		if c, ok := cmds[0].(*query.MakeResults); ok {
			return &Plan{Mode: "makeresults", transform: c, post: cmds[1:]}, nil
		}
		if c, ok := cmds[0].(*query.MultiSearch); ok {
			// The rows come from the subsearches.
			return &Plan{Mode: "multisearch", transform: c, post: cmds[1:]}, nil
		}
		if c, ok := cmds[0].(*query.Set); ok {
			return &Plan{Mode: "set", transform: c, post: cmds[1:]}, nil
		}
		if c, ok := cmds[0].(*query.EventCount); ok {
			return e.eventCountPlan(c, cmds[1:])
		}
	}

	// where commands before any transforming command filter raw events, so
	// they run inside OpenSearch.
	filters := []query.Expr{}
	if q.Search != nil {
		filters = append(filters, q.Search)
	}
	for len(cmds) > 0 {
		w, ok := cmds[0].(*query.Where)
		if !ok {
			break
		}
		if _, expr := w.Expr.(*query.Cond); expr || comparesCatalogFields(w.Expr) {
			break // runs in the server, over the events OpenSearch returns
		}
		filters = append(filters, w.Expr)
		cmds = cmds[1:]
	}
	// threatmatch right after the search becomes a filter too.
	var threat *query.ThreatMatch
	var threatDSL map[string]any
	var intelLimited []string
	if len(cmds) > 0 {
		if tm, ok := cmds[0].(*query.ThreatMatch); ok {
			var err error
			if threatDSL, intelLimited, err = e.threatFilter(tm); err != nil {
				return nil, err
			}
			threat = tm
			cmds = cmds[1:]
		}
	}
	if err := checkThreatMatch(cmds); err != nil {
		return nil, err
	}
	earliest := q.Earliest
	if earliest == "" {
		earliest = o.DefaultEarliest
	}
	var fs []any
	for _, f := range filters {
		c, err := compileExpr(f)
		if err != nil {
			return nil, err
		}
		fs = append(fs, c)
	}
	if threatDSL != nil {
		fs = append(fs, threatDSL)
	}
	var sum *summaryUse
	if threat == nil && len(cmds) > 0 {
		first := cmds[0]
		if c, ok := first.(*query.Chart); ok {
			first = chartCommands(c)[0]
		}
		sum = e.summaryPlan(q, filters, first, earliest, time.Now().UTC())
	}
	loc := zoneOf(q.TimeZone)
	timeRange := searchRange(earliest, q.Latest, loc)
	switch {
	case sum != nil:
		fs = append(fs, sum.timeFilter(), sum.clause())
	case len(timeRange) > 0:
		fs = append(fs, timeRange...)
	}
	index, err := e.IndexPattern(q)
	if err != nil {
		return nil, err
	}
	if q.Index != "" && q.Index != "*" {
		month, spans, ok, err := monthOfDays(index)
		if err != nil {
			return nil, &QueryError{Msg: err.Error()}
		}
		if ok {
			fs = append(fs, indexDaysQuery(equalsQuery(IndexField, index), month, spans))
			index += "," + month
		}
	}
	var dsl map[string]any
	if len(fs) == 0 {
		dsl = map[string]any{"match_all": map[string]any{}}
	} else {
		dsl = boolQuery("filter", fs)
	}
	if from, to, ok := searchSpan(earliest, q.Latest, time.Now(), zoneOf(q.TimeZone)); ok {
		index = narrowToDays(index, o.IndexPrefix, from, to)
	}
	if err := checkPatterns(q); err != nil {
		return nil, err
	}
	p := &Plan{Index: index, threat: threat, sum: sum, maxRows: o.MaxBuckets, intelLimited: intelLimited}
	if q.MaxRows > p.maxRows {
		p.maxRows = min(q.MaxRows, MaxRowsLimit)
	}
	body := map[string]any{"query": dsl, "track_total_hits": true}
	p.Body = body
	summed := sum != nil
	if summed {
		p.Index += "," + sumidx.IndexPattern(o.IndexPrefix)
		p.Summaries = sum.models()
	}

	if len(cmds) > 0 {
		if c, ok := cmds[0].(*query.Chart); ok {
			// chart is stats, which runs in OpenSearch, then a pivot.
			cmds = append(chartCommands(c), cmds[1:]...)
		}
		fill := statsFill(cmds)
		if fill != nil {
			cmds = cmds[1:]
		}
		switch c := cmds[0].(type) {
		case *query.Stats:
			if hasWildcardAgg(c.Aggs) {
				// Which fields values(*) covers is known only from the
				// events, so stats runs on them in memory.
				if fill != nil {
					cmds = append([]query.Command{fill}, cmds...)
				}
				break
			}
			p.Mode, p.transform, p.post, p.fill = "stats", c, cmds[1:], fill
			body["size"] = 0
			if len(c.By) == 0 {
				aggs, err := metricAggsFor(c.Aggs, summed)
				if err != nil {
					return nil, err
				}
				if len(aggs) > 0 {
					body["aggs"] = aggs
				}
			} else {
				comp, err := compositeAggFor(c.By, c.Aggs, o.MaxBuckets, summed)
				if err != nil {
					return nil, err
				}
				if fill != nil {
					missingBuckets(comp, c.By, fill.Fields)
				}
				body["aggs"] = map[string]any{"groups": comp}
			}
			addEventsAgg(body, summed)
			return p, nil
		case *query.Top:
			p.Mode, p.transform, p.post = "top", c, cmds[1:]
			body["size"] = 0
			comp, err := compositeAgg(append(append([]string{}, c.By...), c.Fields...), []query.Agg{{Func: "count"}}, o.MaxBuckets)
			if err != nil {
				return nil, err
			}
			body["aggs"] = map[string]any{"groups": comp}
			return p, nil
		case *query.Timechart:
			p.Mode, p.transform, p.post = "timechart", c, cmds[1:]
			body["size"] = 0
			span := c.Span
			if span == "" {
				span = autoSpan(earliest)
			}
			interval, err := spanInterval(span)
			if err != nil {
				return nil, err
			}
			hist := map[string]any{"field": TimeField, "min_doc_count": 0}
			if loc != time.UTC {
				hist["time_zone"] = loc.String()
			}
			for k, v := range interval {
				hist[k] = v
			}
			sub, err := metricAggsFor(c.Aggs, summed)
			if err != nil {
				return nil, err
			}
			ts := map[string]any{"date_histogram": hist}
			if c.By != "" {
				// The series are the by field's largest values over
				// the whole range, asked for first; then each time
				// bucket counts those, the rest (OTHER) and events
				// without the field (NULL). See timechartSplit.
				size := 10
				switch {
				case c.Limit == query.NoTimechartLimit:
					size = maxTimechartSeries
				case c.Limit > 0:
					size = min(c.Limit, maxTimechartSeries)
				}
				// Each shard sends its counts of up to
				// maxRankedGroups values, not OpenSearch's default
				// of a few more than size, so the series are the
				// largest over every index of the range; when a
				// shard has more values the result says it may not
				// be (SRCH3-10).
				terms := map[string]any{"field": storedField(c.By), "size": size, "shard_size": maxRankedGroups}
				series := map[string]any{"terms": terms}
				if summed {
					// A summary row stands for many events: the
					// largest values are those with the most events,
					// not the most rows.
					terms["order"] = map[string]any{"m0": "desc"}
					series["aggs"] = map[string]any{"m0": countAgg()}
				}
				if len(sub) > 0 {
					ts["aggs"] = sub // moved under the series by timechartSplit
				}
				p.split = ts
				body["aggs"] = map[string]any{"series": series}
			} else {
				if len(sub) > 0 {
					ts["aggs"] = sub
				}
				body["aggs"] = map[string]any{"time": ts}
			}
			addEventsAgg(body, summed)
			return p, nil
		}
	}

	p.Mode, p.post = "events", cmds
	size := o.DefaultEvents
	if n, ok := leadingHead(cmds); ok {
		// A head after commands that work row by row, or on the rows
		// above (accum), needs only that many events.
		size = min(n, o.MaxEvents)
		if n > size {
			p.headCapped = true
		}
	} else if needsAllEvents(cmds) {
		size = o.MaxEvents
		p.SampleLimit = size
	} else if whole {
		size = o.MaxEvents
		p.SampleLimit = size
	}
	body["size"] = size
	body["sort"] = []any{map[string]any{TimeField: map[string]any{"order": "desc", "unmapped_type": "date"}}}
	if q.From > 0 && len(cmds) == 0 && !summed {
		// OpenSearch answers at most MaxFromEvents events deep.
		body["from"] = min(q.From, MaxFromEvents-size)
	}
	return p, nil
}

// MaxFromEvents is how deep into a search's events OpenSearch answers
// (index.max_result_window).
const MaxFromEvents = 10000

// needsAllEvents reports whether later commands look at the whole event set
// (sorting, filtering, aggregating, totalling or reshaping), not just the
// newest few. TestEveryCommandSaysWhichEventsItNeeds holds every command
// to its answer here.
func needsAllEvents(cmds []query.Command) bool {
	for _, c := range cmds {
		switch c := c.(type) {
		case *query.Head:
			return false
		case *query.Join:
			// An inner join drops the events without a match.
			if !c.Left {
				return true
			}
		case *query.AddTotals:
			// The row of column totals adds up every event.
			if c.Col {
				return true
			}
		case *query.Reverse, *query.Uniq, *query.Accum, *query.Transpose, *query.Untable, *query.XYSeries, *query.Map, *query.Return, *query.Timechart:
			return true
		case *query.Sort, *query.Where, *query.Stats, *query.Top, *query.Dedup, *query.EventStats, *query.Transaction,
			*query.StreamStats, *query.Regex, *query.AppendPipe, *query.Chart, *query.Tail, *query.MVCombine, *query.FieldSummary,
			*query.Concurrency, *query.Contingency, *query.Format, *query.MakeContinuous, *query.Geostats, *query.Outlier, *query.Timewrap, *query.Cluster, *query.AnomalyDetection, *query.Correlate, *query.Predict, *query.KMeans, *query.OutputLookup:
			return true
		}
	}
	return false
}

func leadingHead(cmds []query.Command) (int, bool) {
	for _, c := range cmds {
		switch c := c.(type) {
		case *query.Head:
			return c.N, true
		case *query.Table, *query.Rename, *query.Enrich, *query.Intel, *query.Eval, *query.Rex, *query.Fillnull, *query.Lookup,
			*query.Bin, *query.FieldsRemove, *query.Spath, *query.FromJSON, *query.MakeMV, *query.Convert,
			*query.NoMV, *query.StrCat, *query.RangeMap, *query.ForEach, *query.Replace, *query.XMLKV, *query.IPLocation,
			*query.Accum, *query.Delta, *query.AutoRegress, *query.FillDown, *query.Trendline, *query.AddInfo, *query.Extract, *query.XPath, *query.Abstract, *query.Highlight, *query.SetFields:
			continue
		}
		return 0, false
	}
	return 0, false
}

func metricAggs(aggs []query.Agg) (map[string]any, error) { return metricAggsFor(aggs, false) }

// metricAggsFor is metricAggs for a search that may read summary rows
// (summed), where a bare count is a sum of the events each stands for.
func metricAggsFor(aggs []query.Agg, summed bool) (map[string]any, error) {
	out := map[string]any{}
	for i, a := range aggs {
		if summed && a.Func == "count" && a.Field == "" {
			out[fmt.Sprintf("m%d", i)] = countAgg()
			continue
		}
		m, err := metricAgg(a)
		if err != nil {
			return nil, err
		}
		if m != nil {
			out[fmt.Sprintf("m%d", i)] = m
		}
	}
	return out, nil
}

// addEventsAgg adds, to a search that reads summary rows, the count of
// the events it matched (hits counts rows as one each).
func addEventsAgg(body map[string]any, summed bool) {
	if !summed {
		return
	}
	aggs, _ := body["aggs"].(map[string]any)
	if aggs == nil {
		aggs = map[string]any{}
		body["aggs"] = aggs
	}
	aggs[eventsAgg] = countAgg()
}

// maxTimechartSeries bounds the series of a timechart by a field.
const maxTimechartSeries = 100

// statsFill returns the fillnull that starts cmds when stats by fields
// follows it and every field it fills is one of those by fields: stats
// can then run in OpenSearch, with a bucket for the events missing each
// field, keyed by the fill value. It returns nil otherwise.
func statsFill(cmds []query.Command) *query.Fillnull {
	if len(cmds) < 2 {
		return nil
	}
	f, ok := cmds[0].(*query.Fillnull)
	st, isStats := cmds[1].(*query.Stats)
	if !ok || !isStats || len(f.Fields) == 0 || len(st.By) == 0 {
		return nil
	}
	for _, x := range f.Fields {
		if !slices.Contains(st.By, x) {
			return nil
		}
	}
	return f
}

// missingBuckets turns on the missing bucket of comp's sources for fields.
func missingBuckets(comp map[string]any, by, fields []string) {
	sources, _ := comp["composite"].(map[string]any)["sources"].([]any)
	for i, f := range by {
		if !slices.Contains(fields, f) || i >= len(sources) {
			continue
		}
		src, _ := sources[i].(map[string]any)[fmt.Sprintf("k%d", i)].(map[string]any)
		if terms, ok := src["terms"].(map[string]any); ok {
			terms["missing_bucket"] = true
		}
	}
}

func compositeAgg(by []string, aggs []query.Agg, maxBuckets int) (map[string]any, error) {
	return compositeAggFor(by, aggs, maxBuckets, false)
}

func compositeAggFor(by []string, aggs []query.Agg, maxBuckets int, summed bool) (map[string]any, error) {
	var sources []any
	for i, f := range by {
		sources = append(sources, map[string]any{fmt.Sprintf("k%d", i): map[string]any{"terms": map[string]any{"field": storedField(f)}}})
	}
	size := min(maxBuckets, 10000)
	comp := map[string]any{"composite": map[string]any{"size": size, "sources": sources}}
	sub, err := metricAggsFor(aggs, summed)
	if err != nil {
		return nil, err
	}
	if len(sub) > 0 {
		comp["aggs"] = sub
	}
	return comp, nil
}

// Run parses and executes a query.
func (e *Engine) Run(ctx context.Context, src string) (*Result, error) {
	q, err := query.Parse(src)
	if err != nil {
		return nil, err
	}
	return e.Execute(ctx, q)
}

// Execute runs a parsed query. It waits for a turn when MaxSearches are
// running (ErrBusy after QueueWait), and stops when ctx ends, including
// during the commands that run over results in memory.
func (e *Engine) Execute(ctx context.Context, q *query.Query) (res *Result, err error) {
	// A bug in a command must fail this search, not the process: the
	// detection scheduler runs searches outside any HTTP handler, so a
	// panic there would stop the server, and again at every run.
	defer func() {
		if r := recover(); r != nil {
			slog.Error("a search stopped on an internal error", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			res, err = nil, ErrInternal
		}
	}()
	return e.execute(ctx, q)
}

// ErrInternal is a search that stopped on a bug in Signalith rather than
// in the query; the details are in the server log.
var ErrInternal = errors.New("the search stopped on an internal error; the details are in the server log")

func (e *Engine) execute(ctx context.Context, q *query.Query) (*Result, error) {
	start := time.Now()
	ctx, doneBudget := WithRequestBudget(ctx)
	defer doneBudget()
	ctx, notes := withNotes(ctx)
	// A search a search runs (a subsearch, map) keeps its time zone.
	if z := zoneFrom(ctx); q.TimeZone == "" && z != time.UTC {
		withZoneName := *q
		withZoneName.TimeZone = z.String()
		q = &withZoneName
	}
	ctx = withZone(ctx, zoneOf(q.TimeZone))
	p, err := e.Compile(q)
	if err != nil {
		return nil, err
	}
	release, err := e.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = withEvaluator(ctx)
	if hasSubsearchTerms(q) {
		if q, err = e.resolveSubsearches(ctx, q); err != nil {
			return nil, err
		}
		if p, err = e.Compile(q); err != nil {
			return nil, err
		}
	}
	notes.addIntel(p.intelLimited)
	res, err := e.run(ctx, q, p)
	if err != nil {
		return nil, err
	}
	// The result is written out after the search frees its slot, so a
	// user's search may answer with only so much, however little the
	// search built: rows can share one value many times (RT-02), and one
	// row or its field names can be as large as many (DATA-03, DATA-04).
	if bg, _ := ctx.Value(backgroundKey{}).(bool); !bg {
		if err := checkResultSize(res); err != nil {
			return nil, err
		}
	}
	evaluatorFor(ctx).sub.mark(res)
	notes.apply(res)
	res.TookMS = time.Since(start).Milliseconds()
	if loc := zoneOf(q.TimeZone); loc != time.UTC {
		res.TimeZone = loc.String()
	}
	return res, nil
}

// run gets a compiled query's rows and runs its commands over them. A
// join's subsearch runs here too, within the search's slot and limits.
func (e *Engine) run(ctx context.Context, q *query.Query, p *Plan) (*Result, error) {
	var res *Result
	var err error
	switch c := p.transform.(type) {
	case *query.InputLookup:
		res, err = e.inputLookup(ctx, c)
	case *query.MakeResults:
		res = makeResults(c)
	case *query.MultiSearch:
		res, err = e.multiSearch(ctx, c, q)
	case *query.Set:
		res, err = e.setSearch(ctx, c, q)
	case *query.EventCount:
		res, err = e.eventCount(ctx, p)
	default:
		res, err = e.fetch(ctx, p)
		if err == nil && (p.Mode == "stats" || p.Mode == "timechart") {
			res.Estimated = estimatedAggs(p.transform, res.Rows)
		}
	}
	if err != nil {
		return nil, err
	}
	if p.threat != nil {
		e.threatAnnotate(res, p.threat, p.Mode == "events")
	}
	if p.SampleLimit > 0 && p.Mode == "events" && res.Matched > int64(len(res.Rows)) {
		res.Sampled = len(res.Rows)
	}
	if p.headCapped && res.Matched > int64(len(res.Rows)) {
		// head asked for more events than a search returns (SRCH3-12).
		res.Truncated = true
	}
	if len(p.post) == 0 {
		return res, nil
	}
	before := resultBytes(res)
	if err := e.post(ctx, res, p.post, q); err != nil {
		return nil, err
	}
	// Commands such as rex and fillnull can put one value in many fields
	// without building anything, but each copy is written out with the
	// result.
	if grown := resultBytes(res) - before; grown > maxResultGrowth {
		return nil, &QueryError{Msg: fmt.Sprintf("the search's commands add more than %d MB to its results; narrow the search first", maxResultGrowth>>20)}
	}
	return res, nil
}

// fetchFewer fetches an event search's events again, a quarter as many
// each time, when their answer is larger than the search may read, or was
// given up for searches waiting on each other (errStuck): large
// events must not make a search, or a detection, fail (the newest of
// them are read, and the result is marked truncated).
func (e *Engine) fetchFewer(ctx context.Context, p *Plan) (map[string]any, error) {
	size, _ := p.Body["size"].(int)
	for size > 1 {
		size = max(1, size/4)
		body := maps.Clone(p.Body)
		body["size"] = size
		resp, err := e.searchStore(ctx, p.Index, body)
		if !errors.Is(err, errAnswersTooLarge) && !errors.Is(err, errStuck) {
			return resp, err
		}
	}
	return nil, errAnswersTooLarge
}

// MaxResultBytes caps a user's search result written out as JSON
// (ResultJSONSize): what the API writes after the search has freed its
// slot. 10,000 events of several KB each fit.
const MaxResultBytes = 128 << 20

// maxResultGrowth caps how much a search's commands may add to the rows
// they were given, measured as written out.
const maxResultGrowth = maxEvalTotal

// resultBytes is about how many bytes res's rows take once written out.
func resultBytes(res *Result) int {
	n := 0
	for _, r := range res.Rows {
		for f, v := range r {
			n += len(f) + valueSize(v)
		}
	}
	return n
}

// post runs commands over rows held in memory; q is the query they belong
// to, whose time range subsearches inherit.
func (e *Engine) post(ctx context.Context, res *Result, cmds []query.Command, q *query.Query) error {
	for _, c := range cmds {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		switch c := c.(type) {
		case *query.Enrich:
			err = e.enrich(res, c)
		case *query.Lookup:
			err = e.lookup(ctx, res, c)
		case *query.Join:
			err = e.join(ctx, res, c, q)
		case *query.Append:
			err = e.appendSearch(ctx, res, c, q)
		case *query.InputLookup:
			// inputlookup append=true, after the first command.
			var sub *Result
			if sub, err = e.inputLookup(ctx, c); err == nil {
				appendRows(res, sub.Rows, sub.Columns, sub.Kind)
				res.Truncated = res.Truncated || sub.Truncated
			}
		case *query.Union:
			for _, s := range c.Subs {
				if err = e.appendSearch(ctx, res, &query.Append{Sub: s}, q); err != nil {
					break
				}
			}
		case *query.AppendPipe:
			err = e.appendPipe(ctx, res, c, q)
		case *query.Intel:
			err = e.intelEnrich(res, c)
		case *query.IPLocation:
			err = e.ipLocation(ctx, res, c)
		case *query.Map:
			err = e.mapSearch(ctx, res, c, q)
		case *query.AddInfo:
			err = e.addInfo(ctx, res, q)
		case *query.OutputLookup:
			err = e.outputLookup(ctx, res, c)
		default:
			err = applyCommand(ctx, res, c)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) fetch(ctx context.Context, p *Plan) (*Result, error) {
	o := e.opts()
	resp, err := e.searchStore(ctx, p.Index, p.Body)
	fewer := false
	if p.Mode == "events" && (errors.Is(err, errAnswersTooLarge) || errors.Is(err, errStuck)) {
		resp, err = e.fetchFewer(ctx, p)
		fewer = true
	}
	if err != nil {
		return nil, err
	}
	res := &Result{Matched: totalHits(resp), Summaries: p.Summaries, Truncated: fewer}
	summed := p.sum != nil
	if summed {
		aggs, _ := resp["aggregations"].(map[string]any)
		res.Matched = summedCount(aggs, eventsAgg)
	}
	switch p.Mode {
	case "events":
		res.Kind = "events"
		res.Rows, res.Columns = eventRows(resp)
		res.IDs = eventIDs(resp)
		if fewer {
			res.ReadFewer = len(res.Rows)
		}
		return res, nil
	case "stats":
		st := p.transform.(*query.Stats)
		res.Kind = "table"
		res.Columns = append(append([]string{}, st.By...), aggColumns(st.Aggs)...)
		if len(st.By) == 0 {
			aggs, _ := resp["aggregations"].(map[string]any)
			row := Row{}
			for i, a := range st.Aggs {
				if a.Func == "count" && a.Field == "" {
					row[a.Column()] = res.Matched
					if summed {
						row[a.Column()] = summedCount(aggs, fmt.Sprintf("m%d", i))
					}
				} else {
					row[a.Column()] = aggValue(a, aggs, fmt.Sprintf("m%d", i))
					res.Truncated = res.Truncated || aggClipped(a, aggs, fmt.Sprintf("m%d", i))
				}
			}
			res.Rows = []Row{row}
			return res, nil
		}
		buckets, truncated, err := e.allBuckets(ctx, p, resp, p.rowsMax(o))
		if err != nil {
			return nil, err
		}
		res.Truncated = truncated
		if truncated && p.fill == nil && !summed {
			if r, ok := statsRanking(st, p.post, o.MaxBuckets); ok {
				if buckets, _, err = e.rankedBuckets(ctx, p, st.By, r); err != nil {
					return nil, err
				}
				res.Ranked, res.Truncated = true, !r.complete
			}
		}
		for _, b := range buckets {
			row := bucketKeys(b, st.By)
			if p.fill != nil {
				if err := applyFillnull(evaluatorFor(ctx), &Result{Rows: []Row{row}}, p.fill); err != nil {
					return nil, err
				}
			}
			for i, a := range st.Aggs {
				switch {
				case a.Func == "count" && a.Field == "" && summed:
					row[a.Column()] = summedCount(b, fmt.Sprintf("m%d", i))
				case a.Func == "count" && a.Field == "":
					row[a.Column()] = toNumber(b["doc_count"])
				default:
					row[a.Column()] = aggValue(a, b, fmt.Sprintf("m%d", i))
					res.Truncated = res.Truncated || aggClipped(a, b, fmt.Sprintf("m%d", i))
				}
			}
			res.Rows = append(res.Rows, row)
		}
		return res, nil
	case "top":
		top := p.transform.(*query.Top)
		buckets, truncated, err := e.allBuckets(ctx, p, resp, p.rowsMax(o))
		if err != nil {
			return nil, err
		}
		res.Truncated = truncated
		keys := append(append([]string{}, top.By...), top.Fields...)
		var beyond int64
		if truncated {
			r := topRanking(top, o.MaxBuckets)
			if buckets, beyond, err = e.rankedBuckets(ctx, p, keys, r); err != nil {
				return nil, err
			}
			res.Ranked, res.Truncated = true, !r.complete
		}
		var rows []Row
		for _, b := range buckets {
			row := bucketKeys(b, keys)
			row[topCount] = toNumber(b["doc_count"])
			rows = append(rows, row)
		}
		res.Kind = "table"
		res.Rows, res.Columns = topRowsBeyond(rows, top, beyond)
		return res, nil
	case "timechart":
		res.Kind = "timechart"
		tc := p.transform.(*query.Timechart)
		if p.split != nil {
			aggs, _ := resp["aggregations"].(map[string]any)
			series, _ := aggs["series"].(map[string]any)
			if errBound, _ := asFloat(fmt.Sprint(series["doc_count_error_upper_bound"])); errBound > 0 {
				res.Approximate = true
			}
			if resp, err = e.timechartSplit(ctx, p, tc, resp); err != nil {
				return nil, err
			}
		}
		res.Rows, res.Columns = timechartRows(resp, tc, summed)
		return res, nil
	}
	return nil, fmt.Errorf("unknown plan mode %q", p.Mode)
}

// allBuckets pages through a composite aggregation.
func (e *Engine) allBuckets(ctx context.Context, p *Plan, resp map[string]any, max int) ([]map[string]any, bool, error) {
	var out []map[string]any
	for {
		aggs, _ := resp["aggregations"].(map[string]any)
		groups, _ := aggs["groups"].(map[string]any)
		bs, _ := groups["buckets"].([]any)
		for _, b := range bs {
			if m, ok := b.(map[string]any); ok {
				out = append(out, m)
			}
		}
		if len(out) >= max {
			return out[:max], true, nil
		}
		after, ok := groups["after_key"]
		if !ok || len(bs) == 0 {
			return out, false, nil
		}
		// Ask for the next page.
		next := cloneMap(p.Body)
		nextAggs := cloneMap(next["aggs"].(map[string]any))
		g := cloneMap(nextAggs["groups"].(map[string]any))
		comp := cloneMap(g["composite"].(map[string]any))
		comp["after"] = after
		g["composite"] = comp
		nextAggs["groups"] = g
		next["aggs"] = nextAggs
		next["track_total_hits"] = false
		var err error
		resp, err = e.searchStore(ctx, p.Index, next)
		if err != nil {
			return nil, false, err
		}
	}
}

// rowsMax is how many stats rows the plan reads.
func (p *Plan) rowsMax(o Options) int {
	if p.maxRows > 0 {
		return p.maxRows
	}
	return o.MaxBuckets
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func aggColumns(aggs []query.Agg) []string {
	cols := make([]string, len(aggs))
	for i, a := range aggs {
		cols[i] = a.Column()
	}
	return cols
}

func bucketKeys(b map[string]any, fields []string) Row {
	row := Row{}
	key, _ := b["key"].(map[string]any)
	for i, f := range fields {
		row[f] = normalize(key[fmt.Sprintf("k%d", i)])
		if f == "_time" {
			// OpenSearch gives a date key in milliseconds since 1970;
			// _time reads as it does on events (SRCH-211).
			if ms, ok := row[f].(int64); ok {
				row[f] = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
			}
		}
	}
	return row
}

func totalHits(resp map[string]any) int64 {
	hits, _ := resp["hits"].(map[string]any)
	switch t := hits["total"].(type) {
	case map[string]any:
		n, _ := toNumber(t["value"]).(int64)
		return n
	default:
		n, _ := toNumber(t).(int64)
		return n
	}
}

func metricValue(aggs map[string]any, name string) any {
	m, _ := aggs[name].(map[string]any)
	if m == nil {
		return nil
	}
	return toNumber(m["value"])
}

// toNumber converts decoded JSON numbers to int64 when whole, else float64.
func toNumber(v any) any {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i
		}
		if f, err := n.Float64(); err == nil {
			if f == float64(int64(f)) && f < 1e15 && f > -1e15 {
				return int64(f)
			}
			return f
		}
		return n.String()
	case float64:
		if n == float64(int64(n)) && n < 1e15 && n > -1e15 {
			return int64(n)
		}
		return n
	}
	return v
}

func normalize(v any) any {
	switch x := v.(type) {
	case json.Number, float64:
		return toNumber(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normalize(e)
		}
		return out
	}
	return v
}

// eventIDs are the index and ID of each event hit, in order.
func eventIDs(resp map[string]any) []string {
	hits, _ := resp["hits"].(map[string]any)
	hs, _ := hits["hits"].([]any)
	ids := make([]string, 0, len(hs))
	for _, h := range hs {
		hm, _ := h.(map[string]any)
		ix, _ := hm[indexMeta].(string)
		id, _ := hm["_id"].(string)
		if id == "" {
			return nil
		}
		ids = append(ids, ix+"/"+id)
	}
	return ids
}

func eventRows(resp map[string]any) ([]Row, []string) {
	hits, _ := resp["hits"].(map[string]any)
	hs, _ := hits["hits"].([]any)
	seen := map[string]bool{}
	var rows []Row
	for _, h := range hs {
		hm, _ := h.(map[string]any)
		src, _ := hm["_source"].(map[string]any)
		row := Row{}
		flatten("", src, row)
		if t, ok := row[TimeField]; ok {
			row["_time"] = t
			delete(row, TimeField)
		}
		if m, ok := row[StoredRawField]; ok {
			row[RawField] = m
			delete(row, StoredRawField)
		}
		if ix, ok := hm[indexMeta].(string); ok && ix != "" {
			row[IndexField] = ix
		}
		for k := range row {
			seen[k] = true
		}
		rows = append(rows, row)
	}
	var cols []string
	for k := range seen {
		if k != "_time" && k != RawField {
			cols = append(cols, k)
		}
	}
	sort.Strings(cols)
	if seen["_time"] {
		cols = append([]string{"_time"}, cols...)
	}
	if seen[RawField] {
		cols = append(cols, RawField)
	}
	return rows, cols
}

func flatten(prefix string, m map[string]any, out Row) {
	for k, v := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			flatten(key, sub, out)
			continue
		}
		out[key] = normalize(v)
	}
}

func timechartRows(resp map[string]any, tc *query.Timechart, summed bool) ([]Row, []string) {
	aggs, _ := resp["aggregations"].(map[string]any)
	ts, _ := aggs["time"].(map[string]any)
	bs, _ := ts["buckets"].([]any)
	var rows []Row
	cols := []string{"_time"}
	if tc.By == "" {
		cols = append(cols, aggColumns(tc.Aggs)...)
		for _, b := range bs {
			bm, _ := b.(map[string]any)
			row := Row{"_time": bm["key_as_string"]}
			for i, a := range tc.Aggs {
				switch {
				case a.Func == "count" && a.Field == "" && summed:
					row[a.Column()] = summedCount(bm, fmt.Sprintf("m%d", i))
				case a.Func == "count" && a.Field == "":
					row[a.Column()] = toNumber(bm["doc_count"])
				default:
					row[a.Column()] = aggValue(a, bm, fmt.Sprintf("m%d", i))
				}
			}
			rows = append(rows, row)
		}
		return rows, cols
	}
	// One column per series: the by field's values, ordered by overall
	// total, then OTHER and NULL when they have events.
	names, _ := resp[seriesKey].([]string)
	totals := map[string]float64{}
	seen := map[string]bool{}
	a := tc.Aggs[0]
	for _, b := range bs {
		bm, _ := b.(map[string]any)
		row := Row{"_time": bm["key_as_string"]}
		by, _ := bm["by"].(map[string]any)
		vbs, _ := by["buckets"].(map[string]any)
		for key, vb := range vbs {
			name := key
			if i, err := strconv.Atoi(strings.TrimPrefix(key, "s")); err == nil && strings.HasPrefix(key, "s") && i < len(names) {
				name = names[i]
			}
			vm, _ := vb.(map[string]any)
			n, _ := asFloat(toNumber(vm["doc_count"]))
			if (key == otherSeries || key == nullSeries) && n == 0 {
				continue
			}
			var val any
			switch {
			case a.Func == "count" && a.Field == "" && summed:
				val = summedCount(vm, "m0")
			case a.Func == "count" && a.Field == "":
				val = toNumber(vm["doc_count"])
			default:
				val = aggValue(a, vm, "m0")
			}
			row[name] = val
			seen[name] = true
			if f, ok := asFloat(val); ok {
				totals[name] += f
			}
		}
		rows = append(rows, row)
	}
	var series []string
	for _, n := range names {
		if seen[n] {
			series = append(series, n)
		}
	}
	sort.SliceStable(series, func(i, j int) bool { return totals[series[i]] > totals[series[j]] })
	for _, n := range []string{otherSeries, nullSeries} {
		if seen[n] && !slices.Contains(series, n) {
			series = append(series, n)
		}
	}
	for _, r := range rows {
		for _, n := range series {
			if _, ok := r[n]; !ok && (a.Func == "count" || a.Func == "dc") {
				r[n] = int64(0)
			}
		}
	}
	return rows, append(cols, series...)
}

// searchRange is the range filters of a search's earliest= and latest=.
// latest= is exclusive, as in Splunk: lt, which OpenSearch rounds down,
// so latest=@d or a date ends at its start, not at the end of its day
// (SRCH3-02). Times Signalith works out itself, in the search's time zone
// (epoch seconds, MM/DD/YYYY:HH:MM:SS, weeks, quarters, chained snaps),
// go as epoch milliseconds in a range of their own: OpenSearch would
// apply a range's time zone to them again (SRCH3-01). Date math and ISO
// times OpenSearch reads in the search's time zone.
func searchRange(earliest, latest string, loc *time.Location) []any {
	math := map[string]any{}
	var out []any
	bound := func(key, v string) {
		m := toDateMathIn(v, loc)
		if ms, err := strconv.ParseInt(m, 10, 64); err == nil {
			out = append(out, map[string]any{"range": map[string]any{TimeField: map[string]any{key: ms, "format": "epoch_millis"}}})
			return
		}
		math[key] = m
	}
	if earliest != "" && earliest != "0" {
		bound("gte", earliest)
	}
	if latest != "" {
		bound("lt", latest)
	}
	if len(math) > 0 {
		if loc != time.UTC {
			math["time_zone"] = loc.String()
		}
		out = append([]any{map[string]any{"range": map[string]any{TimeField: math}}}, out...)
	}
	return out
}
