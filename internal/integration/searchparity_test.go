// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/search"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// The tests here hold searches to the answer they should give, against a
// real OpenSearch, and, where a search can run either way, require the
// same answer pushed down to OpenSearch as in memory (after a pipe).

// putEvents stores docs in the daily index of each one's @timestamp, as
// ingest does, under model, and refreshes.
func putEvents(t *testing.T, cl *store.Client, prefix, model string, docs []map[string]any) {
	t.Helper()
	ctx := context.Background()
	var batch []store.IndexedDoc
	for _, d := range docs {
		at, err := time.Parse(time.RFC3339Nano, d["@timestamp"].(string))
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, store.IndexedDoc{Index: prefix + "-" + model + "-" + at.UTC().Format("2006.01.02"), Doc: d})
	}
	if errs, err := cl.Bulk(ctx, batch); err != nil || len(errs) > 0 {
		t.Fatalf("bulk: %v %v", err, errs)
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
}

// countIn runs q, which ends in stats count, in the time zone tz.
func countIn(t *testing.T, eng *search.Engine, tz, q string) int {
	t.Helper()
	parsed, err := query.Parse(q)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	parsed.TimeZone = tz
	res, err := eng.Execute(context.Background(), parsed)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	if len(res.Rows) != 1 {
		t.Fatalf("%s: rows %v", q, res.Rows)
	}
	n, _ := res.Rows[0]["count"].(int64)
	return int(n)
}

// Times Signalith works out itself are not moved by the search's time
// zone (SRCH3-01), and latest= is exclusive, so a snapped or date-only end
// stops at its start (SRCH3-02).
func TestSearchTimeRanges(t *testing.T) {
	cl, eng, prefix := setup(t)
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	nyNow := now.In(ny)
	nyToday := time.Date(nyNow.Year(), nyNow.Month(), nyNow.Day(), 0, 0, 0, 0, ny)
	// An event on every hour of the last four days, and on each midnight
	// that bounds a day, UTC and New York.
	var times []time.Time
	for at := today.AddDate(0, 0, -4); !at.After(now); at = at.Add(time.Hour) {
		times = append(times, at)
	}
	for d := 0; d <= 3; d++ {
		if m := nyToday.AddDate(0, 0, -d); m.Minute() == 0 && !m.After(now) {
			times = append(times, m) // also on the hour in UTC: counted twice
		}
	}
	var docs []map[string]any
	for _, at := range times {
		docs = append(docs, map[string]any{"@timestamp": at.Format(time.RFC3339Nano), "message": "tick"})
	}
	putEvents(t, cl, prefix, "authentication", docs)
	between := func(from, to time.Time) int {
		n := 0
		for _, at := range times {
			if !at.Before(from) && at.Before(to) {
				n++
			}
		}
		return n
	}
	ix := "index=" + prefix + "-authentication-* "
	y := today.AddDate(0, 0, -1)
	yNY := nyToday.AddDate(0, 0, -1)
	epoch := func(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }
	splunk := func(t time.Time) string { return t.Format("01/02/2006:15:04:05") }
	for _, c := range []struct {
		tz, q string
		want  int
	}{
		// Yesterday: earliest=-1d@d latest=@d.
		{"UTC", "earliest=-1d@d latest=@d", between(y, today)},
		{"America/New_York", "earliest=-1d@d latest=@d", between(yNY, nyToday)},
		// A day by its dates.
		{"UTC", "earliest=" + y.Format("2006-01-02") + " latest=" + today.Format("2006-01-02"), between(y, today)},
		{"America/New_York", "earliest=" + yNY.Format("2006-01-02") + " latest=" + nyToday.Format("2006-01-02"), between(yNY, nyToday)},
		// Epoch seconds name an instant, whatever the zone.
		{"America/New_York", "earliest=" + epoch(y) + " latest=" + epoch(today), between(y, today)},
		{"Asia/Kolkata", "earliest=" + epoch(y) + " latest=" + epoch(today), between(y, today)},
		// MM/DD/YYYY:HH:MM:SS is in the search's zone.
		{"America/New_York", "earliest=" + splunk(yNY) + " latest=" + splunk(nyToday), between(yNY, nyToday)},
		{"UTC", "earliest=" + splunk(y) + " latest=" + splunk(today), between(y, today)},
		// Chained snaps.
		{"America/New_York", "earliest=-2d@d+6h latest=-1d@d+6h", between(nyToday.AddDate(0, 0, -2).Add(6*time.Hour), yNY.Add(6*time.Hour))},
	} {
		if got := countIn(t, eng, c.tz, ix+c.q+" | stats count"); got != c.want {
			t.Errorf("%s in %s: %d, want %d", c.q, c.tz, got, c.want)
		}
	}
}

// parityDocs are events with fields some of them lack, numbers stored
// as text and as numbers, and text with punctuation.
func parityDocs(now time.Time) []map[string]any {
	var docs []map[string]any
	users := []any{"alice", "bob", "Alice", nil}
	codes := []any{"3", "99", "200", "404", "500", "1000", nil}
	for i := 0; i < 56; i++ {
		d := map[string]any{
			"@timestamp": now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339Nano),
			"host":       "h" + strconv.Itoa(i%3),
			"message":    "seq=A" + strconv.Itoa(i) + " sshd[" + strconv.Itoa(100+i%5) + "]: user u0" + strconv.Itoa(i%10) + " from 10.0.1." + strconv.Itoa(i%20),
		}
		if u := users[i%len(users)]; u != nil {
			d["user"] = u
		}
		if c := codes[i%len(codes)]; c != nil {
			d["code"] = c
		}
		if i%4 != 0 {
			d["bytes"] = i % 7
		}
		docs = append(docs, d)
	}
	return docs
}

// The same filter gives the same events pushed down to OpenSearch as in
// memory after a pipe.
func TestSearchParity(t *testing.T) {
	cl, eng, prefix := setup(t)
	putEvents(t, cl, prefix, "authentication", parityDocs(time.Now().UTC()))
	base := "index=" + prefix + "-authentication-* earliest=-2h "
	for _, f := range []string{
		"bytes=5", "bytes!=5", "NOT bytes=5",
		"user=alice", "user!=alice", "NOT user=alice", "user=a*", "user!=a*",
		"user=*", "NOT user=*",
		"host=h1 bytes!=3", "(user!=bob OR bytes!=2)",
		// Numbers sent as text compare as numbers (SRCH3-06).
		"code>100", "code>=200", "code<99", "code<=99", "code>99.5", "NOT code>100", "user>b", "bytes>3",
	} {
		pushed := countIn(t, eng, "UTC", base+f+" | stats count")
		inMemory := countIn(t, eng, "UTC", base+"| eval _parity=1 | search "+f+" | stats count")
		if pushed != inMemory {
			t.Errorf("%s: %d pushed down, %d in memory", f, pushed, inMemory)
		}
	}
	// field!=value needs the field (SRCH3-05).
	for f, want := range map[string]int{"code>100": 32, "code<=99": 16, "bytes!=5": 36, "user!=alice": 14, "NOT user=alice": 28, "NOT bytes=5": 50} {
		if got := countIn(t, eng, "UTC", base+f+" | stats count"); got != want {
			t.Errorf("%s: %d, want %d", f, got, want)
		}
	}
}

// Text compared with a field that some days store as a number matches
// nothing on those days, as in Splunk, instead of failing the search
// (SRCH3-08), so a detection over such days keeps running; a search that
// still fails on some shards fails, never returning the rest as the whole
// answer (SRCH3-04); and mistakes in a search are the user's to fix, not
// a server error (SRCH3-08).
func TestSearchFailuresAreNotPartial(t *testing.T) {
	cl, eng, prefix := setup(t)
	now := time.Now().UTC()
	day := func(d int) string { return now.AddDate(0, 0, -d).Format(time.RFC3339Nano) }
	// mixf is text on one day and a number on another, as dynamic
	// mapping makes it.
	putEvents(t, cl, prefix, "authentication", []map[string]any{
		{"@timestamp": day(2), "mixf": "abc", "bytes": 1},
		{"@timestamp": day(1), "mixf": 5, "bytes": 2},
		{"@timestamp": day(1), "mixf": 7, "bytes": 3},
	})
	base := "index=" + prefix + "-authentication-* earliest=-3d "
	for q, want := range map[string]int{
		"(mixf=abc OR mixf=5)": 2, "NOT mixf=abc": 2, "mixf=ab*": 1, "mixf=abc": 1, "mixf=5": 1,
		"mixf!=abc": 2, "bytes>abc": 0, "NOT bytes=abc": 3,
	} {
		if got := countIn(t, eng, "UTC", base+q+" | stats count"); got != want {
			t.Errorf("%s: %d, want %d", q, got, want)
		}
	}
	// A detection's search over those days runs and finds its event.
	res, err := eng.Run(context.Background(), base+"mixf=abc | stats count by bytes")
	if err != nil || len(res.Rows) != 1 {
		t.Fatalf("detection search: %v %v", res, err)
	}
	// The result says which field it skipped on some days.
	if fmt.Sprint(res.MixedFields) != "[mixf]" {
		t.Errorf("mixed fields %v, want [mixf]", res.MixedFields)
	}
	if res, err := eng.Run(context.Background(), base+"mixf=5 | stats count"); err != nil || len(res.MixedFields) != 0 {
		t.Errorf("a number compared: mixed fields %v, %v", res.MixedFields, err)
	}
	for _, q := range []string{
		`user=~"(" | stats count`,
		"| eval z=1 | timechart count",
	} {
		parsed, err := query.Parse(base + q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		res, err := eng.Execute(context.Background(), parsed)
		var qe *search.QueryError
		if !errors.As(err, &qe) {
			t.Errorf("%s: %v %v, want a query error", q, res, err)
		}
	}
}

// A number field keeps its fractions whatever the first value of the day
// was (SRCH3-07).
func TestNumbersKeepFractions(t *testing.T) {
	cl, eng, prefix := setup(t)
	now := time.Now().UTC()
	var docs []map[string]any
	for i, d := range []float64{7, 2.9, 1.5, 7} {
		docs = append(docs, map[string]any{"@timestamp": now.Add(-time.Duration(i) * time.Second).Format(time.RFC3339Nano), "dur": d})
	}
	// One at a time, so 7 is the first value the index sees.
	for _, d := range docs {
		putEvents(t, cl, prefix, "authentication", []map[string]any{d})
	}
	base := "index=" + prefix + "-authentication-* earliest=-1h "
	res := run(t, eng, base+"| stats sum(dur) as s max(dur) as m min(dur) as n")
	if len(res.Rows) != 1 || fmt.Sprint(res.Rows[0]["s"]) != "18.4" || fmt.Sprint(res.Rows[0]["n"]) != "1.5" {
		t.Errorf("stats: %v", res.Rows)
	}
	for f, want := range map[string]int{"dur=7": 2, "dur>2.5": 3, "dur=2.9": 1} {
		if got := countIn(t, eng, "UTC", base+f+" | stats count"); got != want {
			t.Errorf("%s: %d, want %d", f, got, want)
		}
	}
}

// Words in the raw text match as OpenSearch and Splunk read them.
func TestSearchWords(t *testing.T) {
	cl, eng, prefix := setup(t)
	putEvents(t, cl, prefix, "authentication", parityDocs(time.Now().UTC()))
	base := "index=" + prefix + "-authentication-* earliest=-2h "
	for f, want := range map[string]int{
		// A word with punctuation is its parts in order (INS3-06).
		`"seq=A17"`: 1, "sshd[999]": 0, "sshd[101]": 11, `"seq=Z*"`: 0, `"seq=A1*"`: 11,
		"u03": 6, "u0*": 56, "10.0.1.1": 3, "10.0.1": 56, "from": 56,
	} {
		if got := countIn(t, eng, "UTC", base+f+" | stats count"); got != want {
			t.Errorf("%s: %d, want %d", f, got, want)
		}
		// After a pipe, in memory, the same (SRCH3-09).
		if got := countIn(t, eng, "UTC", base+"| eval _parity=1 | search "+f+" | stats count"); got != want {
			t.Errorf("| search %s: %d, want %d", f, got, want)
		}
	}
	// After stats, a wildcard word finds the rows it names.
	if got := countIn(t, eng, "UTC", base+`| rex "user (?<u>u0\d)" | stats count by u | search u0* | stats count`); got != 10 {
		t.Errorf("stats | search u0*: %d rows, want 10", got)
	}
}

// timechart by a field shows the values with the most events over the
// whole range, though no one day's index ranks them first (SRCH3-10).
func TestTimechartSeriesOverManyDays(t *testing.T) {
	cl, eng, prefix := setup(t)
	now := time.Now().UTC()
	var docs []map[string]any
	for d := 1; d <= 8; d++ {
		at := now.AddDate(0, 0, -d).Format(time.RFC3339Nano)
		for k := 0; k < 20; k++ {
			for i := 0; i < 10; i++ {
				docs = append(docs, map[string]any{"@timestamp": at, "user": fmt.Sprintf("d%d_%d", d, k)})
			}
		}
		for i := 0; i < 9; i++ {
			docs = append(docs, map[string]any{"@timestamp": at, "user": "steady"})
		}
	}
	putEvents(t, cl, prefix, "authentication", docs)
	res := run(t, eng, "index="+prefix+"-authentication-* earliest=-10d | timechart span=1d limit=5 count by user")
	found := false
	for _, c := range res.Columns {
		found = found || c == "steady"
	}
	if !found {
		t.Errorf("series %v leave out steady, the user with the most events", res.Columns)
	}
}

// A field one sender stores as a number or true/false on some days and as
// text on others never stops a search: text comparisons run where they
// can, groups by it group its values as text, and a search that still
// fails on some indices runs without them and names them. Each says so on
// the result, so a detection keeps running and shows why.
func TestMixedTypesKeepSearchesRunning(t *testing.T) {
	cl, eng, prefix := setup(t)
	now := time.Now().UTC()
	day := func(d int) string { return now.AddDate(0, 0, -d).Format(time.RFC3339Nano) }
	putEvents(t, cl, prefix, "authentication", []map[string]any{
		{"@timestamp": day(3), "flag": "yes", "mixs": "7", "grp": "a"},
		{"@timestamp": day(2), "flag": true, "mixs": 10, "grp": 5},
		{"@timestamp": day(1), "flag": false, "mixs": 20, "grp": 5},
	})
	putEvents(t, cl, prefix, "risk", []map[string]any{{"@timestamp": day(1), "risk_score": 10}})
	base := "index=" + prefix + "-authentication-* earliest=-4d "
	run := func(q string) *search.Result {
		t.Helper()
		res, err := eng.Run(context.Background(), q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return res
	}
	for q, want := range map[string]int{
		"flag=yes": 1, "flag=true": 1, "(flag=yes OR grp=5)": 3, "NOT flag=yes": 2,
	} {
		if got := countIn(t, eng, "UTC", base+q+" | stats count"); got != want {
			t.Errorf("%s: %d, want %d", q, got, want)
		}
	}
	if res := run(base + "flag=yes | stats count"); fmt.Sprint(res.MixedFields) != "[flag]" {
		t.Errorf("flag=yes: mixed fields %v", res.MixedFields)
	}
	res := run(base + "| stats count by grp | sort grp")
	if fmt.Sprint(res.Rows) != "[map[count:2 grp:5] map[count:1 grp:a]]" || fmt.Sprint(res.MixedFields) != "[grp]" {
		t.Errorf("stats by grp: %v, mixed %v", res.Rows, res.MixedFields)
	}
	// sum() reads mixs as a number where it is stored as text, so no day
	// is left out, and a text comparison was not needed.
	res = run(base + "| stats sum(mixs) avg(mixs) max(mixs)")
	if fmt.Sprint(res.Rows) != "[map[avg(mixs):12.333333333333334 max(mixs):20 sum(mixs):37]]" || len(res.SkippedIndices) != 0 ||
		fmt.Sprint(res.MixedFields) != "[mixs]" || len(res.MixedCompared) != 0 {
		t.Errorf("sum over mixed days: %v, skipped %v, mixed %v %v", res.Rows, res.SkippedIndices, res.MixedFields, res.MixedCompared)
	}
	// The same on one day only, where every shard stores it as text.
	one := "index=" + prefix + "-authentication-" + now.AddDate(0, 0, -3).Format("2006.01.02") + "* earliest=-4d "
	if res := run(one + "| stats sum(mixs) by grp"); fmt.Sprint(res.Rows) != "[map[grp:a sum(mixs):7]]" || len(res.SkippedIndices) != 0 {
		t.Errorf("sum over one text day: %v, skipped %v", res.Rows, res.SkippedIndices)
	}
	// The note reaches timechart by, which searches again per series.
	if res := run(base + "| timechart span=1d count by grp"); fmt.Sprint(res.MixedFields) != "[grp]" {
		t.Errorf("timechart by grp: mixed fields %v", res.MixedFields)
	}
	// index= in OR form reads risk events when it names them, and a
	// pattern outside Signalith's indices is refused as it is alone.
	if got := countIn(t, eng, "UTC", "earliest=-4d index="+prefix+"-risk-* OR index="+prefix+"-authentication-* | stats count"); got != 4 {
		t.Errorf("risk OR authentication: %d, want 4", got)
	}
	_, err := eng.Run(context.Background(), "earliest=-4d index=other-* OR index="+prefix+"-authentication-* | stats count")
	var qe *search.QueryError
	if !errors.As(err, &qe) {
		t.Errorf("an index outside the prefix in OR form: %v, want a query error", err)
	}
}
