// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Events are stored in the daily index of their own time (UTC), and a busy
// day continues in parts, <prefix>-<model>-YYYY.MM.DD-2 and so on. A search
// over the last hour therefore needs only today's indices, but a pattern
// such as signalith-* makes OpenSearch send it to every shard of every day
// it keeps, each of which then finds nothing. Naming the days instead lets
// the search reach the few shards that can hold its events.

// maxEventAhead is how far past its receipt an event's time may be
// (ingest.MaxEventAhead); a search without latest= reads that far ahead.
const maxEventAhead = time.Hour

// dayPad widens the days a search names past its time range, as OpenSearch
// resolves relative times like -24h on its own clock.
const dayPad = time.Hour

// maxIndexList bounds the index list a search names, escaped as it goes
// into the request's URL, well under OpenSearch's 4 KB request line. A
// longer range keeps the whole pattern.
const maxIndexList = 2048

// modelPattern matches the model part of <prefix>-<model>-*.
var modelPattern = regexp.MustCompile(`^[a-z0-9_]+$`)

// searchSpan returns the times a search's events fall between, from its
// earliest= and latest=, or ok false when it has no start or a time that
// is not understood here.
func searchSpan(earliest, latest string, now time.Time, loc *time.Location) (from, to time.Time, ok bool) {
	if earliest == "" || strings.TrimSpace(earliest) == "0" {
		return time.Time{}, time.Time{}, false
	}
	from, ok = resolveTimeIn(earliest, now, loc)
	if !ok || from.IsZero() {
		return time.Time{}, time.Time{}, false
	}
	if strings.TrimSpace(latest) == "" {
		// No upper bound: events up to the newest ingest stores.
		to = now.Add(maxEventAhead)
	} else if to, ok = resolveTimeIn(latest, now, loc); !ok {
		return time.Time{}, time.Time{}, false
	}
	return from.UTC(), to.UTC(), true
}

// narrowToDays limits the index pattern of a search to the daily indices,
// and their parts, of the days from from through to, and the monthly
// indices of their months. Whole months and
// years in the range are named as one pattern each. Patterns it does not
// know, ranges that end before they start and ranges too long to list are
// returned unchanged.
func narrowToDays(index, prefix string, from, to time.Time) string {
	parts := strings.Split(index, ",")
	base := parts[0]
	for _, p := range parts[1:] {
		if !strings.HasPrefix(p, "-") {
			return index
		}
	}
	var stem string
	switch m, ok := strings.CutPrefix(base, prefix+"-"); {
	case !ok:
		return index
	case m == "*":
		stem = prefix + "-*-"
	case strings.HasSuffix(m, "-*") && modelPattern.MatchString(strings.TrimSuffix(m, "-*")):
		stem = strings.TrimSuffix(base, "*")
	default:
		return index
	}
	day := func(t time.Time) time.Time {
		t = t.UTC()
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	start, end := day(from.Add(-dayPad)), day(to.Add(dayPad))
	if end.Before(start) || start.Year() < 1000 || end.Year() > 9999 {
		return index
	}
	var list []string
	size := 0
	add := func(p string) bool {
		size += len(url.PathEscape(p)) + len("%2C")
		list = append(list, p)
		return size <= maxIndexList
	}
	month := ""
	for d := start; !d.After(end); {
		var period string
		var next time.Time
		year := false
		switch {
		case d.YearDay() == 1 && !d.AddDate(1, 0, -1).After(end):
			// Its days and its months (YYYY.MM), both.
			period, next, year = d.Format("2006")+".*", d.AddDate(1, 0, 0), true
		case d.Day() == 1 && !d.AddDate(0, 1, -1).After(end):
			period, next = d.Format("2006.01")+".*", d.AddDate(0, 1, 0)
		default:
			// The day's index and its parts, YYYY.MM.DD-2 and on.
			period, next = d.Format("2006.01.02")+"*", d.AddDate(0, 0, 1)
		}
		if !add(stem + period) {
			return index
		}
		// A quiet model's month is one index, <prefix>-<model>-YYYY.MM
		// (see ingest.Rollover.IndexFor), which no day's pattern names.
		if m := d.Format("2006.01"); !year && m != month {
			month = m
			if !add(stem + m) {
				return index
			}
		}
		d = next
	}
	return strings.Join(append(list, parts[1:]...), ",")
}

// A quiet data model keeps a month in one index, <prefix>-<model>-YYYY.MM,
// so a pattern naming days, <prefix>-<model>-YYYY.MM.DD or -YYYY.MM.*,
// matches none of it. Such a pattern also reaches the month's index,
// limited to the events of the days it names (STO3-02).

// dayPatternRE splits an index pattern that names days of one month:
// everything up to the year, the year, the month, and the days.
var dayPatternRE = regexp.MustCompile(`^(.*)([0-9]{4})\.([0-9]{2})\.([0-9*]+(?:-[0-9*]*)?)$`)

// datePartsRE matches a pattern whose last part names days, year.month.day,
// with wildcards anywhere in it.
var datePartsRE = regexp.MustCompile(`(^|-)[0-9*]*\.[0-9*]*\.[0-9*]+(-[0-9*]*)?$`)

// monthOfDays returns, for an index pattern naming days of one month, the
// month's index (a pattern when the model part has wildcards) and the
// times, from and before, of the runs of days it names. ok is false for a
// pattern that does not name days. A pattern that names days without a
// plain year and month, such as -2026.*.01, returns an error: it cannot
// reach the months stored as one index.
func monthOfDays(pattern string) (month string, spans [][2]time.Time, ok bool, err error) {
	pattern = strings.ToLower(pattern)
	m := dayPatternRE.FindStringSubmatch(pattern)
	if m == nil {
		if datePartsRE.MatchString(pattern) && strings.Contains(pattern, "*") {
			return "", nil, false, fmt.Errorf("index pattern %q names days without naming one year and month, so it cannot reach data models stored by month: name them, as in -2026.11.*, or use earliest= and latest=", pattern)
		}
		return "", nil, false, nil
	}
	year, _ := strconv.Atoi(m[2])
	mon, _ := strconv.Atoi(m[3])
	if mon < 1 || mon > 12 {
		return "", nil, false, nil
	}
	first := time.Date(year, time.Month(mon), 1, 0, 0, 0, 0, time.UTC)
	var open time.Time
	for d := first; d.Month() == first.Month(); d = d.AddDate(0, 0, 1) {
		named, _ := path.Match(m[4], d.Format("02"))
		switch {
		case named && open.IsZero():
			open = d
		case !named && !open.IsZero():
			spans = append(spans, [2]time.Time{open, d})
			open = time.Time{}
		}
	}
	if !open.IsZero() {
		spans = append(spans, [2]time.Time{open, first.AddDate(0, 1, 0)})
	}
	if len(spans) == 0 {
		// Only parts of busy days (-DD-2), which are stored by day.
		return "", nil, false, nil
	}
	return m[1] + m[2] + "." + m[3], spans, true, nil
}

// indexDaysQuery matches events of the indices an index pattern names, and
// of the days it names in a month stored as one index. index is the
// query for the pattern itself.
func indexDaysQuery(index map[string]any, month string, spans [][2]time.Time) map[string]any {
	var days []any
	for _, s := range spans {
		days = append(days, map[string]any{"range": map[string]any{TimeField: map[string]any{
			"gte": s[0].UnixMilli(), "lt": s[1].UnixMilli(), "format": "epoch_millis"}}})
	}
	var monthQ map[string]any
	if strings.Contains(month, "*") {
		monthQ = map[string]any{"wildcard": map[string]any{indexMeta: map[string]any{"value": month}}}
	} else {
		monthQ = map[string]any{"term": map[string]any{indexMeta: map[string]any{"value": month}}}
	}
	inMonth := boolQuery("filter", []any{monthQ, map[string]any{"bool": map[string]any{"should": days, "minimum_should_match": 1}}})
	return map[string]any{"bool": map[string]any{"should": []any{index, inMonth}, "minimum_should_match": 1}}
}

// monthIndexRE matches the name of a month stored as one index.
var monthIndexRE = regexp.MustCompile(`-[0-9]{4}\.[0-9]{2}$`)

// dayName is the daily index name an event stored in a month's index
// would have had, from its time, or "" for an event in a daily index.
func dayName(index string, eventTime any) string {
	if !monthIndexRE.MatchString(index) {
		return ""
	}
	s, ok := eventTime.(string)
	if !ok {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return index + t.UTC().Format(".02")
}
