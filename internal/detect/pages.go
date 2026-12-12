// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/search"
)

// maxMorePages bounds the further searches one run of an event detection
// makes to look past the groups it has already seen (DATA-02).
const maxMorePages = 20

// maxLeftOut bounds the groups one further search leaves out, and
// maxClauses the clauses of that search as OpenSearch counts them (the
// rule's own and the groups'), so it stays inside OpenSearch's limit
// (1,024 on 2.17).
const (
	maxLeftOut = 200
	maxClauses = 900
)

// executeAll runs a detection's search. An event detection (a search
// with no commands after it) reads only the newest page of its matches,
// so many events of one group, such as one host that sends the same
// event again and again, could push another group's events off that
// page and hide them (DATA-02). When more events matched than the page
// holds, it searches again leaving out the groups (the detection's
// throttle fields) it has already seen, until every group is seen, or
// maxLeftOut groups or maxMorePages more searches are reached. It does not
// stop at the run's finding cap: groups an earlier run raised are held by
// their throttle and raise nothing, so they must not use up the cap.
// The rows of every search are returned together, newest page first.
//
// The note says when matches were left unread, so the run is marked
// partial and the rule's health and the audit log show it rather than a
// run that looks complete.
func (s *Scheduler) executeAll(ctx context.Context, d *Detection, q *query.Query, at time.Time) (*search.Result, string, error) {
	res, err := s.Engine.Execute(ctx, q)
	if err != nil || res.Kind != "events" || len(q.Commands) > 0 || res.Sampled > 0 || res.Matched <= int64(len(res.Rows)) {
		return res, "", err
	}
	unread := func(why string) string {
		return fmt.Sprintf("the search matched %d events and the run read %d of them, newest first; %s", res.Matched, len(res.Rows), why)
	}
	if len(d.Throttle.Fields) == 0 {
		return res, unread("give the rule throttle fields so a run can read past events of one group"), nil
	}
	seen := map[string]bool{}
	var leave []query.Expr
	// note records the groups of rows; a group is left out of later
	// searches only once a row of it was not suppressed, so suppressed
	// events cannot hide others of their group.
	note := func(rows []search.Row) (fresh int, ok bool) {
		ok = true
		for _, row := range rows {
			if d.Suppressing(row, at) != nil {
				continue
			}
			key := GroupKey(d, row)
			if seen[key] {
				continue
			}
			seen[key] = true
			fresh++
			e, fine := groupExpr(d.Throttle.Fields, row)
			if !fine {
				ok = false
				continue
			}
			leave = append(leave, e)
		}
		return fresh, ok
	}
	_, ok := note(res.Rows)
	own := q.Search
	defer func() { q.Search = own }()
	for page := 0; ; page++ {
		switch {
		case !ok:
			return res, unread("some of its throttle fields hold lists or objects, or are stored in one letter case, so a further search cannot leave out exactly the groups it saw"), nil
		case len(leave) > maxLeftOut:
			return res, unread(fmt.Sprintf("it saw %d groups, more than one further search can leave out", len(leave))), nil
		case page >= maxMorePages:
			return res, unread(fmt.Sprintf("it searched %d more times, leaving out the groups it had seen, and stopped there", maxMorePages)), nil
		}
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		q.Search = andExpr(own, &query.Not{Child: &query.Or{Children: leave}})
		if n, err := search.Clauses(q.Search); err == nil && n > maxClauses {
			return res, unread(fmt.Sprintf("leaving out the %d groups it saw would take %d search clauses, more than one search may have", len(leave), n)), nil
		}
		more, err := s.Engine.Execute(ctx, q)
		if err != nil {
			return res, unread(fmt.Sprintf("a further search failed: %v", err)), nil
		}
		res.Rows = append(res.Rows, more.Rows...)
		if more.Matched <= int64(len(more.Rows)) {
			return res, "", nil
		}
		fresh, fine := note(more.Rows)
		ok = fine
		if fresh == 0 {
			return res, unread("a further search found no group it had not seen"), nil
		}
	}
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
