// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package search compiles parsed queries into OpenSearch requests, runs them,
// and applies the remaining pipe commands to the results in Go.
package search

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jrsamsanchez/signalith/internal/query"
)

// TimeField is the event timestamp field in every Signalith index.
const TimeField = "@timestamp"

// IndexField is the search field that holds the index an event is stored
// in, as in Splunk (stats count by index). OpenSearch keeps it as the
// metadata field _index, which no event's own fields can change.
const IndexField = "index"

// indexMeta is OpenSearch's name for IndexField.
const indexMeta = "_index"

// storedField returns the name OpenSearch keeps a search field under.
func storedField(f string) string {
	switch f {
	case "_time":
		return TimeField
	case IndexField:
		return indexMeta
	}
	return f
}

// RawField is the name users see for the original event text. It is stored
// as StoredRawField because OpenSearch reserves leading-underscore names.
const RawField = "_raw"

// StoredRawField is where the original event text lives in OpenSearch.
const StoredRawField = "message"

// compileExpr turns a filter expression into OpenSearch query DSL.
func compileExpr(e query.Expr) (map[string]any, error) {
	switch e := e.(type) {
	case nil:
		return map[string]any{"match_all": map[string]any{}}, nil
	case *query.And:
		var fs []any
		for _, c := range e.Children {
			q, err := compileExpr(c)
			if err != nil {
				return nil, err
			}
			fs = append(fs, q)
		}
		return boolQuery("filter", fs), nil
	case *query.Or:
		if len(e.Children) == 0 {
			// A subsearch with no rows.
			return map[string]any{"match_none": map[string]any{}}, nil
		}
		var ss []any
		for _, c := range e.Children {
			q, err := compileExpr(c)
			if err != nil {
				return nil, err
			}
			ss = append(ss, q)
		}
		return map[string]any{"bool": map[string]any{"should": ss, "minimum_should_match": 1}}, nil
	case *query.Not:
		q, err := compileExpr(e.Child)
		if err != nil {
			return nil, err
		}
		return boolQuery("must_not", []any{q}), nil
	case *query.Text:
		return textQuery(e.Value), nil
	case *query.In:
		var ss []any
		for _, v := range e.Values {
			ss = append(ss, equalsQuery(e.Field, v))
		}
		return map[string]any{"bool": map[string]any{"should": ss, "minimum_should_match": 1}}, nil
	case *query.Compare:
		return compareQuery(e)
	}
	return nil, fmt.Errorf("unsupported expression %T", e)
}

func boolQuery(clause string, qs []any) map[string]any {
	return map[string]any{"bool": map[string]any{clause: qs}}
}

func compareQuery(c *query.Compare) (map[string]any, error) {
	if c.Field == RawField && (c.Op == "=" || c.Op == "!=") {
		q := textQuery(c.Value)
		if c.Exact {
			// A phrase has no wildcards.
			q = map[string]any{"match_phrase": map[string]any{StoredRawField: c.Value}}
		}
		if c.Op == "!=" {
			return boolQuery("must_not", []any{q}), nil
		}
		return q, nil
	}
	switch c.Op {
	case "=", "!=":
		q := equalsQuery(c.Field, c.Value)
		if c.Exact {
			q = exactQuery(c.Field, c.Value)
			if c.Cased {
				q = casedQuery(q)
			}
		}
		if c.Op == "!=" {
			if c.Field == IndexField {
				// Every event has an index; _index takes no exists.
				return boolQuery("must_not", []any{q}), nil
			}
			// f!=v needs f, as in Splunk and in memory; NOT f=v
			// does not (SRCH3-05).
			return map[string]any{"bool": map[string]any{
				"filter":   []any{map[string]any{"exists": map[string]any{"field": storedField(c.Field)}}},
				"must_not": []any{q},
			}}, nil
		}
		return q, nil
	case "=~":
		if c.Field == IndexField {
			return nil, indexOnlyEquals()
		}
		if c.Field == RawField || c.Field == "_time" {
			return nil, fmt.Errorf("a regular expression (=~) needs a field other than %s", c.Field)
		}
		re, err := ParseRegex(c.Value)
		if err != nil {
			return nil, err
		}
		return map[string]any{"regexp": map[string]any{c.Field: map[string]any{"value": re.Lucene}}}, nil
	case "<", "<=", ">", ">=":
		key := map[string]string{"<": "lt", "<=": "lte", ">": "gt", ">=": "gte"}[c.Op]
		var v any = c.Value
		if n, ok := parseNumber(c.Value); ok {
			v = n
		}
		if c.Field == IndexField {
			return nil, indexOnlyEquals()
		}
		field := c.Field
		if field == "_time" {
			field = TimeField
			if n, ok := parseNumber(c.Value); ok {
				// A number is epoch seconds, as _time is in Splunk and
				// in where; OpenSearch reads a bare number as milliseconds.
				if f, _ := asFloat(n); math.Abs(f) < 1e15 {
					v = int64(math.Round(f * 1000))
				}
			} else {
				v = toDateMath(c.Value)
			}
		} else if n, ok := parseNumber(c.Value); ok && field != RawField && compareByScript(field) {
			f, _ := asFloat(n)
			return compareScript(field, key, f, c.Value), nil
		}
		return map[string]any{"range": map[string]any{field: map[string]any{key: v}}}, nil
	}
	return nil, fmt.Errorf("unsupported operator %q", c.Op)
}

// WildcardFields are the fields the index template maps as OpenSearch
// wildcard fields (ingest.IndexTemplate): long text, such as a PowerShell
// script block, searched for words inside it.
var WildcardFields = map[string]bool{
	"script_block_text": true, "task_content": true, "ad_value": true, "file_contents": true,
	"service_principal_names": true, "cert_attributes": true, "system_message": true, "event_data": true, "security_template_content": true, "security_new_template_content": true, "security_old_template_content": true, "security_conditions": true,
	"auditd_execve_command": true, "auditd_proctitle": true, "auditd_data": true,
	"request_parameters": true, "response_elements": true, "properties.targetResources": true,
	"requestParameters.containerDefinitions": true,
}

func indexOnlyEquals() error {
	return errors.New("index can be compared only with = and != (with * wildcards), as in index=signalith-authentication-*")
}

func equalsQuery(field, value string) map[string]any {
	if field == IndexField {
		// Index names are lower case. OpenSearch takes term and
		// wildcard queries on _index, not exists.
		value = strings.ToLower(value)
		if value == "*" {
			return map[string]any{"match_all": map[string]any{}}
		}
		q := map[string]any{"term": map[string]any{indexMeta: map[string]any{"value": value}}}
		if strings.ContainsAny(value, "*?") {
			q = map[string]any{"wildcard": map[string]any{indexMeta: map[string]any{"value": value}}}
		}
		if month, spans, ok, _ := monthOfDays(value); ok {
			return indexDaysQuery(q, month, spans)
		}
		return q
	}
	if field == "_time" {
		field = TimeField
	}
	if field == RawField {
		field = StoredRawField
	}
	if value == "*" {
		return map[string]any{"exists": map[string]any{"field": field}}
	}
	if q, ok := cidrQuery(field, value); ok {
		return q
	}
	if strings.ContainsAny(value, "*?") {
		// Backslash is the wildcard escape character; Windows paths need it literal.
		escaped := strings.ReplaceAll(value, `\`, `\\`)
		q := map[string]any{"wildcard": map[string]any{field: map[string]any{"value": escaped, "case_insensitive": true}}}
		if WildcardFields[field] && escaped != value {
			// A wildcard field takes backslash literally, and older days
			// or an OpenSearch before 2.15 have the field as a keyword:
			// match either way.
			raw := map[string]any{"wildcard": map[string]any{field: map[string]any{"value": value, "case_insensitive": true}}}
			return boolQuery("should", []any{q, raw})
		}
		return q
	}
	if _, ok := parseNumber(value); ok {
		// Numbers match both numeric and keyword fields exactly.
		return map[string]any{"term": map[string]any{field: map[string]any{"value": value}}}
	}
	return map[string]any{"term": map[string]any{field: map[string]any{"value": value, "case_insensitive": true}}}
}

// exactQuery is equalsQuery for a value taken as it is: * and ? in it
// are not wildcards, and neither ranges nor "exists" are read into it.
func exactQuery(field, value string) map[string]any {
	switch field {
	case IndexField:
		value = strings.ToLower(value)
		q := map[string]any{"term": map[string]any{indexMeta: map[string]any{"value": value}}}
		if month, spans, ok, _ := monthOfDays(value); ok && !strings.Contains(month, "*") {
			return indexDaysQuery(q, month, spans)
		}
		return q
	case "_time":
		field = TimeField
	}
	if _, ok := parseNumber(value); ok {
		return map[string]any{"term": map[string]any{field: map[string]any{"value": value}}}
	}
	return map[string]any{"term": map[string]any{field: map[string]any{"value": value, "case_insensitive": true}}}
}

// casedQuery drops case_insensitive from an exact term, so it matches the
// value in its own letter case only.
func casedQuery(q map[string]any) map[string]any {
	term, ok := q["term"].(map[string]any)
	if !ok {
		return q
	}
	out := map[string]any{}
	for f, v := range term {
		spec, ok := v.(map[string]any)
		if !ok {
			out[f] = v
			continue
		}
		cp := map[string]any{}
		for k, x := range spec {
			if k != "case_insensitive" {
				cp[k] = x
			}
		}
		out[f] = cp
	}
	return map[string]any{"term": out}
}

// cidrQuery matches an IPv4 range such as 10.0.0.0/8 against a field that
// stores addresses as text. The range becomes at most 128 prefix patterns
// ("10.*", "10.0.4.*") or, below /24, exact addresses. An IPv6 range is
// a regular expression for its addresses' text (see ipv6RangePattern).
func cidrQuery(field, value string) (map[string]any, bool) {
	p, err := netip.ParsePrefix(value)
	if err != nil {
		return nil, false
	}
	if !p.Addr().Is4() {
		return ipv6Query(field, p)
	}
	p = p.Masked()
	bits := p.Bits()
	a := p.Addr().As4()
	if bits == 0 {
		return map[string]any{"exists": map[string]any{"field": field}}, true
	}
	// Round the prefix up to the next octet; the partial octet takes any
	// of its values. More than one value is one regular expression, not a
	// prefix query each: OpenSearch expands each into the terms it
	// matches, and a few wide ranges in one search could pass its limit
	// of 1,024 clauses.
	octets := (bits + 7) / 8
	free := octets*8 - bits
	base := int(a[octets-1])
	parts := make([]string, 0, 4)
	for k := 0; k < octets-1; k++ {
		parts = append(parts, strconv.Itoa(int(a[k])))
	}
	if free == 0 {
		v := strings.Join(append(parts, strconv.Itoa(base)), ".")
		if octets == 4 {
			return map[string]any{"term": map[string]any{field: map[string]any{"value": v}}}, true
		}
		return map[string]any{"prefix": map[string]any{field: map[string]any{"value": v + "."}}}, true
	}
	values := make([]string, 0, 1<<free)
	for i := 0; i < 1<<free; i++ {
		values = append(values, strconv.Itoa(base+i))
	}
	re := strings.Join(append(parts, "("+strings.Join(values, "|")+")"), `\.`)
	if octets < 4 {
		re += `\..*`
	}
	return map[string]any{"regexp": map[string]any{field: map[string]any{"value": re}}}, true
}

// ipv6Query matches an IPv6 range against a field that stores addresses
// as text.
func ipv6Query(field string, p netip.Prefix) (map[string]any, bool) {
	p = p.Masked()
	if p.Bits() == 0 {
		return map[string]any{"exists": map[string]any{"field": field}}, true
	}
	pat, err := ipv6RangePattern(p)
	if err != nil {
		return nil, false
	}
	re, err := ParseRegex(pat)
	if err != nil {
		return nil, false
	}
	return map[string]any{"regexp": map[string]any{field: map[string]any{"value": re.Lucene}}}, true
}

var queryStringReserved = regexp.MustCompile(`[+\-=&|><!(){}\[\]^"~:\\/]`)

// plainWord is a search word of letters, digits and underscores only.
var plainWord = regexp.MustCompile(`^[\pL\pN_]+$`)

// dottedWord is a word that the raw text's analyzer keeps whole, dots
// and underscores in it.
var dottedWord = regexp.MustCompile(`^[\pL\pN_]+(\.[\pL\pN_]+)+$`)

func textQuery(v string) map[string]any {
	if strings.ContainsAny(v, " \t") {
		return map[string]any{"match_phrase": map[string]any{StoredRawField: v}}
	}
	if !plainWord.MatchString(v) && !strings.ContainsAny(v, "*?") {
		// A word with punctuation, such as user=admin or sshd[999], is
		// its parts in order, not any one of them (INS3-06).
		q := map[string]any{"match_phrase": map[string]any{StoredRawField: v}}
		if !dottedWord.MatchString(v) {
			return q
		}
		// A dotted name also matches the start of a longer one, as a
		// plain word does: 10.0.1 finds 10.0.1.5 (SRCH3-09).
		w := strings.ToLower(v)
		return map[string]any{"bool": map[string]any{"should": []any{q,
			map[string]any{"prefix": map[string]any{StoredRawField: map[string]any{"value": w + "."}}},
			map[string]any{"prefix": map[string]any{StoredRawField: map[string]any{"value": w + "_"}}},
		}, "minimum_should_match": 1}}
	}
	escaped := queryStringReserved.ReplaceAllString(v, `\$0`)
	q := map[string]any{"query_string": map[string]any{
		"query":                  escaped,
		"default_field":          StoredRawField,
		"default_operator":       "AND",
		"analyze_wildcard":       true,
		"allow_leading_wildcard": true,
	}}
	if !plainWord.MatchString(v) {
		return q
	}
	// The raw text is split into words where Splunk splits it too, except
	// at dots and underscores, which stay inside a word: mimikatz.exe is
	// one. A plain word also matches the start of such a word, as it does
	// in Splunk, so mimikatz finds mimikatz.exe (LP-04).
	w := strings.ToLower(v)
	return map[string]any{"bool": map[string]any{"should": []any{q,
		map[string]any{"prefix": map[string]any{StoredRawField: map[string]any{"value": w + "."}}},
		map[string]any{"prefix": map[string]any{StoredRawField: map[string]any{"value": w + "_"}}},
	}, "minimum_should_match": 1}}
}

func parseNumber(s string) (any, bool) {
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !strings.ContainsAny(s, "eEnN") {
		return f, true
	}
	return nil, false
}

// ---- time ----

var relTime = regexp.MustCompile(`^([+-]?)(\d*)([a-zA-Z]*)(?:@([a-zA-Z]+))?$`)

var unitMap = map[string]string{
	"s": "s", "sec": "s", "secs": "s", "second": "s", "seconds": "s",
	"m": "m", "min": "m", "mins": "m", "minute": "m", "minutes": "m",
	"h": "h", "hr": "h", "hrs": "h", "hour": "h", "hours": "h",
	"d": "d", "day": "d", "days": "d",
	"w": "w", "week": "w", "weeks": "w",
	"mon": "M", "month": "M", "months": "M",
	"q": "q", "qtr": "q", "qtrs": "q", "quarter": "q", "quarters": "q",
	"y": "y", "yr": "y", "year": "y", "years": "y",
}

// ValidEarliest checks a default time range: a time in the past relative
// to now, such as -24h, -7d@d or @d (today), or empty or 0 for all time.
func ValidEarliest(v string) error {
	v = strings.TrimSpace(v)
	if v == "" || v == "0" {
		return nil
	}
	m := relTime.FindStringSubmatch(v)
	ok := m != nil
	if ok && (m[2] != "" || m[3] != "") {
		_, unit := unitMap[strings.ToLower(m[3])]
		ok = unit && m[1] == "-"
	}
	if ok && m[4] != "" {
		_, ok = unitMap[strings.ToLower(m[4])]
	}
	if !ok {
		return fmt.Errorf("%q is not a time in the past; use one like -24h, -7d or @d (today)", v)
	}
	return nil
}

// toDateMath converts SPL-style relative times ("-24h", "-7d@d", "@w",
// "now") to OpenSearch date math. Absolute times pass through unchanged.
func toDateMath(v string) string { return toDateMathIn(v, time.UTC) }

// toDateMathIn is toDateMath for a search in the time zone loc; the range
// it goes in names that zone too, for OpenSearch's rounding.
func toDateMathIn(v string, loc *time.Location) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "now") {
		return "now"
	}
	if strings.HasPrefix(v, "now") {
		return v
	}
	m := relTime.FindStringSubmatch(v)
	if m == nil || (m[1] == "" && m[4] == "") || strings.EqualFold(m[4], "w") || strings.HasPrefix(strings.ToLower(m[4]), "q") || strings.HasPrefix(strings.ToLower(m[3]), "q") {
		// OpenSearch reads ISO 8601 as it is; anything else Signalith
		// works out: epoch seconds, chained modifiers (@d-1h), weeks
		// from Sunday (OpenSearch's start on Monday), quarters.
		if isoDateMath(v) {
			return v
		}
		if t, ok := query.ResolveTimeIn(v, time.Now(), loc); ok {
			return strconv.FormatInt(t.UnixMilli(), 10)
		}
		return v
	}
	out := "now"
	if m[3] != "" || m[2] != "" {
		unit, ok := unitMap[strings.ToLower(m[3])]
		if !ok {
			return v
		}
		n := m[2]
		if n == "" {
			n = "1"
		}
		sign := m[1]
		if sign == "" {
			sign = "+"
		}
		out += sign + n + unit
	}
	if m[4] != "" {
		unit, ok := unitMap[strings.ToLower(m[4])]
		if !ok {
			return v
		}
		out += "/" + unit
	}
	return out
}

// isoDateMath reports whether OpenSearch reads v as it is: an ISO 8601
// date or date and time.
func isoDateMath(v string) bool {
	return len(v) >= 10 && v[4] == '-' && v[7] == '-' && !strings.ContainsAny(v, "/@")
}

// relativeDuration estimates how far back a relative time reaches, for
// choosing a timechart span. ok is false for absolute times.
func relativeDuration(v string) (time.Duration, bool) {
	m := relTime.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil || m[1] != "-" {
		return 0, false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		n = 1
	}
	unit := map[string]time.Duration{
		"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour,
		"w": 7 * 24 * time.Hour, "M": 30 * 24 * time.Hour, "q": 91 * 24 * time.Hour, "y": 365 * 24 * time.Hour,
	}[unitMap[strings.ToLower(m[3])]]
	if unit == 0 {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

// autoSpan picks a timechart bucket size for a time range, as SPL does.
func autoSpan(earliest string) string {
	d, ok := relativeDuration(earliest)
	switch {
	case !ok:
		return "1h"
	case d <= 4*time.Hour:
		return "1m"
	case d <= 24*time.Hour:
		return "30m"
	case d <= 7*24*time.Hour:
		return "3h"
	case d <= 31*24*time.Hour:
		return "12h"
	}
	return "1d"
}

// spanInterval converts a span to a date_histogram interval setting.
func spanInterval(span string) (map[string]any, error) {
	m := regexp.MustCompile(`^(\d+)([a-zA-Z]+)$`).FindStringSubmatch(span)
	if m == nil {
		return nil, fmt.Errorf("invalid span %q; use forms like 30m, 1h, 1d", span)
	}
	unit, ok := unitMap[strings.ToLower(m[2])]
	if !ok {
		return nil, fmt.Errorf("invalid span unit in %q", span)
	}
	n, _ := strconv.Atoi(m[1])
	switch unit {
	case "w":
		// Weeks start on Sunday, as @w and bin's do; OpenSearch counts
		// fixed intervals from Unix time 0, a Thursday.
		return map[string]any{"fixed_interval": strconv.Itoa(n*7) + "d", "offset": "+3d"}, nil
	case "M", "y", "q":
		if n != 1 {
			return nil, fmt.Errorf("span %q: months, quarters and years support a span of 1 only", span)
		}
		return map[string]any{"calendar_interval": map[string]string{"M": "month", "q": "quarter", "y": "year"}[unit]}, nil
	}
	return map[string]any{"fixed_interval": strconv.Itoa(n) + unit}, nil
}

// WildcardFieldTerms estimates how many index terms a filter's searches of
// wildcard fields expand to. OpenSearch finds a value in a wildcard field
// by the three-character pieces of its literal parts, and one search may
// use at most indices.query.bool.max_clause_count of them (1,024 by
// default), so a rule listing many long script snippets can be refused.
func WildcardFieldTerms(e query.Expr) int {
	cost := func(field, value string) int {
		if !WildcardFields[field] {
			return 0
		}
		n := 0
		for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == '*' || r == '?' }) {
			if l := utf8.RuneCountInString(part); l > 2 {
				n += l - 2
			}
		}
		if strings.ContainsAny(value, "*?") && strings.Contains(value, `\`) {
			n *= 2 // searched both ways (see equalsQuery)
		}
		return n
	}
	switch x := e.(type) {
	case *query.And:
		n := 0
		for _, c := range x.Children {
			n += WildcardFieldTerms(c)
		}
		return n
	case *query.Or:
		n := 0
		for _, c := range x.Children {
			n += WildcardFieldTerms(c)
		}
		return n
	case *query.Not:
		return WildcardFieldTerms(x.Child)
	case *query.Compare:
		return cost(x.Field, x.Value)
	case *query.In:
		n := 0
		for _, v := range x.Values {
			n += cost(x.Field, v)
		}
		return n
	}
	return 0
}

// Clauses estimates the clauses OpenSearch counts against its limit of
// 1024 (indices.query.bool.max_clause_count) for a search: each query the
// search compiles to, plus the pieces a wildcard field's patterns are
// split into (WildcardFieldTerms).
func Clauses(e query.Expr) (int, error) {
	q, err := compileExpr(e)
	if err != nil {
		return 0, err
	}
	var count func(v any) int
	count = func(v any) int {
		switch x := v.(type) {
		case []any:
			n := 0
			for _, c := range x {
				n += count(c)
			}
			return n
		case map[string]any:
			if b, ok := x["bool"].(map[string]any); ok {
				n := 0
				for _, k := range []string{"filter", "must", "should", "must_not"} {
					n += count(b[k])
				}
				return n
			}
			return 1
		}
		return 0
	}
	return count(q) + WildcardFieldTerms(e), nil
}
