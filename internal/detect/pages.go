// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/search"
)

// maxMorePages bounds the further searches one run of an event detection
// makes to look past the groups it has already seen (DATA-02).
const maxMorePages = 20

// maxLeftOut bounds the groups a further search leaves out, and
// maxClauses the clauses of that search as OpenSearch counts them (the
// rule's own and the groups'), so it stays inside OpenSearch's limit
// (1,024 on 2.17).
const (
	maxLeftOut = 200
	maxClauses = 900
)

// executeAll runs a detection's search. An event detection (a search
// with no commands after it) reads only the newest page of its matches,
// so many newer events could push another group's events off that page
// and hide them (DATA-02). When more events matched than the page holds,
// it reads on, up to maxMorePages more searches:
//
//   - First it searches again leaving out the groups (the detection's
//     throttle fields, matched exactly) it has already seen, so a flood
//     of one group, or of a few, costs one search each.
//   - When that stops helping (no group it can leave out is new, a value
//     cannot be matched exactly, too many groups or clauses), it pages
//     on through the same search's events, newest first.
//
// Rows of every search are returned once each, ordered so that every
// host (fairField) comes before
// any value's second group (fairOrder): the run's finding cap cannot be
// used up by one host's groups before another host is reached.
//
// The note says when matches were left unread, so the run is marked
// partial and the rule's health and the audit log show it rather than a
// run that looks complete.
//
// All its searches share one budget of answer bytes, as a request's do
// (search.WithRequestBudget), so the pages a run keeps cannot together
// hold more than one search may read: past it, a page fails and the run
// says what it left unread.
func (s *Scheduler) executeAll(ctx context.Context, d *Detection, q *query.Query, at time.Time) (*search.Result, string, error) {
	ctx, done := search.WithRequestBudget(ctx)
	defer done()
	res, err := s.Engine.Execute(ctx, q)
	if err != nil || res.Kind != "events" || len(q.Commands) > 0 || res.Sampled > 0 || res.Matched <= int64(len(res.Rows)) {
		return res, "", err
	}
	// Events too large to read together came a few at a time (ReadFewer):
	// the pages read on, and the note below says what they left unread.
	res.ReadFewer = 0
	size := len(res.Rows)
	rd := &pageReader{d: d, at: at, groups: map[string]bool{}, rows: map[string]bool{}}
	// cur holds the events the current search has given, by content.
	cur := map[string]bool{}
	res.Rows = rd.add(res, cur)
	unread := func(why string) string {
		return fmt.Sprintf("the search matched %d events and the run read %d of them, newest first; %s", res.Matched, len(res.Rows), why)
	}
	own, ownFrom := q.Search, q.From
	defer func() { q.Search, q.From = own, ownFrom }()
	// last is how many events the current search has given so far; once
	// paging, from is where the next page starts.
	last, from, paging := size, 0, len(d.Throttle.Fields) == 0
	if paging {
		from = last
	}
	left := 0 // groups the current search leaves out
	for n := 0; n < maxMorePages; n++ {
		if !paging {
			next, ok := s.leaveOut(rd, own, left)
			if ok {
				q.Search, left = next, len(rd.leave)
				cur = map[string]bool{}
			} else {
				paging, from = true, last
			}
		}
		q.From = 0
		if paging {
			if from+size > search.MaxFromEvents {
				return fairOrder(d, res), unread(fmt.Sprintf("it read %d events deep, as deep as one search goes", from)), nil
			}
			q.From = from
		}
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		more, err := s.Engine.Execute(ctx, q)
		if err != nil {
			return fairOrder(d, res), unread(fmt.Sprintf("a further search failed: %v", err)), nil
		}
		kept := rd.add(more, cur)
		res.Rows = append(res.Rows, kept...)
		if more.Matched <= int64(q.From+len(more.Rows)) {
			if paging && int64(len(cur)) < more.Matched {
				// Pages are in time order only: among events of the
				// same time, some may have moved between pages and
				// been read twice while others were not read.
				return fairOrder(d, res), unread(fmt.Sprintf("paging read %d different events of the %d its search matched; events of the same time can move between pages", len(cur), more.Matched)), nil
			}
			return fairOrder(d, res), "", nil
		}
		if len(more.Rows) == 0 {
			return fairOrder(d, res), unread("a further search returned no events"), nil
		}
		if paging {
			if len(kept) == 0 {
				// The page held only events read before: the
				// search's order moved under it.
				return fairOrder(d, res), unread("a further page held only events it had read"), nil
			}
			from += len(more.Rows)
		} else {
			last = len(more.Rows)
			if len(kept) < len(more.Rows) {
				// The search gave events read before: a group it
				// cannot leave out fills its pages, so leaving out
				// more groups no longer pays. Page on instead.
				paging, from = true, last
			}
		}
	}
	return fairOrder(d, res), unread(fmt.Sprintf("it searched %d more times and stopped there", maxMorePages)), nil
}

// leaveOut is the search that leaves out every group seen so far, and
// whether it is worth running: it must leave out more groups than the
// current search (left), and stay within maxLeftOut and maxClauses.
func (s *Scheduler) leaveOut(rd *pageReader, own query.Expr, left int) (query.Expr, bool) {
	if len(rd.leave) <= left || len(rd.leave) > maxLeftOut {
		return nil, false
	}
	next := andExpr(own, &query.Not{Child: &query.Or{Children: rd.leave}})
	if n, err := search.Clauses(next); err != nil || n > maxClauses {
		return nil, false
	}
	return next, true
}

// pageReader keeps what a run has read across its searches.
type pageReader struct {
	d  *Detection
	at time.Time
	// groups are the group keys seen; leave, the groups a search can
	// leave out exactly; rows, the events read (by index and ID), so a page
	// that overlaps another adds nothing twice.
	groups map[string]bool
	leave  []query.Expr
	rows   map[string]bool
}

// add keeps the rows not read before, and notes their groups. A group is
// left out of later searches only once a row of it was not suppressed,
// so suppressed events cannot hide others of their group; one whose
// values cannot be matched exactly (a list, a field stored lowercased)
// is never left out, and paging reads past it.
func (r *pageReader) add(res *search.Result, cur map[string]bool) (kept []search.Row) {
	rows := res.Rows
	ids := res.IDs
	if len(ids) != len(rows) {
		ids = nil
	}
	for i, row := range rows {
		var id string
		if ids != nil {
			id = "id\x00" + ids[i]
		} else {
			// No IDs: by content, so identical events count once.
			b, _ := json.Marshal(row)
			sum := sha256.Sum256(b)
			id = string(sum[:])
		}
		cur[id] = true
		if r.rows[id] {
			continue
		}
		r.rows[id] = true
		kept = append(kept, row)
		if r.d.Suppressing(row, r.at) != nil {
			continue
		}
		key := GroupKey(r.d, row)
		if r.groups[key] {
			continue
		}
		r.groups[key] = true
		if e, ok := groupExpr(r.d.Throttle.Fields, row); ok {
			r.leave = append(r.leave, e)
		}
	}
	return kept
}

// fairField is the throttle field the finding cap is shared by: dest or
// host when the rule throttles on one, else its first throttle field.
func fairField(d *Detection) string {
	for _, want := range []string{"dest", "host"} {
		for _, f := range d.Throttle.Fields {
			if f == want {
				return f
			}
		}
	}
	if len(d.Throttle.Fields) > 0 {
		return d.Throttle.Fields[0]
	}
	return "dest"
}

// fairOrder orders res's rows so that the first group of every value of
// the detection's fairField comes before the second group of
// any, and so on; rows of one group stay together, newest first. The
// order depends only on the rows, so a run of the same slot again goes
// the same way.
func fairOrder(d *Detection, res *search.Result) *search.Result {
	if len(d.Throttle.Fields) == 0 {
		return res
	}
	first := fairField(d)
	type group struct{ rows []search.Row }
	byKey := map[string]*group{}
	byHost := map[string][]*group{}
	var hosts []string
	for _, row := range res.Rows {
		key := GroupKey(d, row)
		g := byKey[key]
		if g == nil {
			g = &group{}
			byKey[key] = g
			h := fmt.Sprint(row[first])
			if _, ok := byHost[h]; !ok {
				hosts = append(hosts, h)
			}
			byHost[h] = append(byHost[h], g)
		}
		g.rows = append(g.rows, row)
	}
	out := make([]search.Row, 0, len(res.Rows))
	for round := 0; len(out) < len(res.Rows); round++ {
		for _, h := range hosts {
			if gs := byHost[h]; round < len(gs) {
				out = append(out, gs[round].rows...)
			}
		}
	}
	res.Rows = out
	return res
}

// cappedNote says how many groups the run's finding cap left unchecked,
// and names the first few by their host (fairField).
func cappedNote(d *Detection, at time.Time, rest []search.Row, seen map[string]bool, maxF int, mark string) string {
	field := fairField(d)
	left := map[string]bool{}
	var names []string
	named := map[string]bool{}
	for _, row := range rest {
		if d.Suppressing(row, at) != nil {
			continue
		}
		key := GroupKey(d, row)
		if mark != "" {
			key = sampleGroupKey(key, mark)
		}
		if seen[key] || left[key] {
			continue
		}
		left[key] = true
		v := fmt.Sprint(row[field])
		if row[field] == nil {
			v = "(none)"
		}
		v = clip(v, maxNoteValue)
		if !named[v] && len(names) < maxNoteNames {
			named[v] = true
			names = append(names, v)
		}
	}
	if len(left) == 0 {
		return ""
	}
	return fmt.Sprintf("the run raised the most findings one run may (%d), and %d more groups were not checked, with %s %s",
		maxF, len(left), field, strings.Join(names, ", "))
}

// maxNoteNames and maxNoteValue bound what a capped run's note names.
const (
	maxNoteNames = 10
	maxNoteValue = 64
)

// clip cuts s to n characters and turns control characters, such as
// line breaks, into spaces: the note reaches the audit log and alerts,
// and a value a sender chose must not look like more lines there.
func clip(s string, n int) string {
	r := []rune(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			return ' '
		}
		return c
	}, s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

// groupExpr matches the events of a row's group: every throttle field
// equal to the row's value, taken as it is (no wildcards), or absent
// when the row has none. Text matches in its own letter case only, so
// the events left out are never more than the group GroupKey names: one
// group must not hide another that differs only in case. ok is false for a value that is a list or an
// object, or for a field stored lowercased (folded).
func groupExpr(fields []string, row search.Row) (query.Expr, bool) {
	var and []query.Expr
	for _, f := range fields {
		if folded(f) {
			return nil, false
		}
		v, ok := scalar(row[f])
		if !ok {
			return nil, false
		}
		if row[f] == nil {
			and = append(and, &query.Not{Child: &query.Compare{Field: f, Op: "=", Value: "*"}})
			continue
		}
		and = append(and, &query.Compare{Field: f, Op: "=", Value: v, Exact: true, Cased: true})
	}
	if len(and) == 1 {
		return and[0], true
	}
	return &query.And{Children: and}, true
}

// folded reports whether OpenSearch stores field lowercased, so even a
// term in the value's own case matches every case of it: a wildcard field
// (the index template gives them the lowercase normalizer) or a lowercased
// copy of a field. Such a field cannot leave out exactly one group.
func folded(field string) bool {
	if t, ok := ingest.FieldType(field); ok && t == "wildcard" {
		return true
	}
	return strings.HasSuffix(field, "."+datamodel.FoldedSub)
}

func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", true
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case json.Number:
		return x.String(), true
	}
	return "", false
}

// joinNotes joins the non-empty notes.
func joinNotes(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}
