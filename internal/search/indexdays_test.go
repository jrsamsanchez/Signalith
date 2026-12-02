// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"net/url"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/cluster/ostest"
	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// namesDays reports whether an index list names only days of the indices
// starting with stem, today among them, plus any exclusions.
func namesDays(index, stem string) bool {
	today := stem + time.Now().UTC().Format("2006.01.02") + "*"
	found := false
	for _, p := range strings.Split(index, ",") {
		switch {
		case strings.HasPrefix(p, "-"):
		case !strings.HasPrefix(p, stem):
			return false
		case p == today:
			found = true
		}
	}
	return found
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestNarrowToDays(t *testing.T) {
	for _, c := range []struct {
		index, from, to, want string
	}{
		// All data and one data model, within a day.
		{"signalith-*,-signalith-risk-*", "2026-10-17T10:00:00Z", "2026-10-17T12:00:00Z",
			"signalith-*-2026.10.17*,signalith-*-2026.10,-signalith-risk-*"},
		{"signalith-network-*", "2026-10-17T10:00:00Z", "2026-10-17T12:00:00Z", "signalith-network-2026.10.17*,signalith-network-2026.10"},
		// An hour either side reaches the day before and after.
		{"signalith-network-*", "2026-10-17T00:30:00Z", "2026-10-17T23:30:00Z",
			"signalith-network-2026.10.16*,signalith-network-2026.10,signalith-network-2026.10.17*,signalith-network-2026.10.18*"},
		// Whole months and years are one pattern each, and each month
		// names its monthly index (a whole year's pattern covers them).
		{"signalith-network-*", "2026-09-30T12:00:00Z", "2026-11-02T12:00:00Z",
			"signalith-network-2026.09.30*,signalith-network-2026.09,signalith-network-2026.10.*,signalith-network-2026.10," +
				"signalith-network-2026.11.01*,signalith-network-2026.11,signalith-network-2026.11.02*"},
		{"signalith-network-*", "2024-12-31T12:00:00Z", "2026-01-01T12:00:00Z",
			"signalith-network-2024.12.31*,signalith-network-2024.12,signalith-network-2025.*,signalith-network-2026.01.01*,signalith-network-2026.01"},
		// Patterns it does not know stay as they are.
		{"signalith-network-2026.10.*", "2026-10-17T10:00:00Z", "2026-10-17T12:00:00Z", "signalith-network-2026.10.*"},
		{"signalith-net*", "2026-10-17T10:00:00Z", "2026-10-17T12:00:00Z", "signalith-net*"},
		{"signalith-a-b-*", "2026-10-17T10:00:00Z", "2026-10-17T12:00:00Z", "signalith-a-b-*"},
		{"signalith-*,signalith_summary-*", "2026-10-17T10:00:00Z", "2026-10-17T12:00:00Z", "signalith-*,signalith_summary-*"},
		{"other-*", "2026-10-17T10:00:00Z", "2026-10-17T12:00:00Z", "other-*"},
		// So do ranges that end before they start.
		{"signalith-network-*", "2026-10-17T10:00:00Z", "2026-10-14T12:00:00Z", "signalith-network-*"},
	} {
		if got := narrowToDays(c.index, "signalith", at(c.from), at(c.to)); got != c.want {
			t.Errorf("%s %s..%s:\n got %s\nwant %s", c.index, c.from, c.to, got, c.want)
		}
	}
	// A list too long for the request line keeps the whole pattern.
	long := strings.Repeat("x", 200)
	if got := narrowToDays(long+"-*", long, at("2026-10-02T12:00:00Z"), at("2026-10-29T12:00:00Z")); got != long+"-*" {
		t.Errorf("long list = %d bytes", len(got))
	}
	for _, d := range []string{"2026-10-02T12:00:00Z", "2001-03-02T12:00:00Z"} {
		got := narrowToDays("signalith-*", "signalith", at("2000-01-02T12:00:00Z"), at(d))
		if n := len(url.PathEscape(got)); n > maxIndexList {
			t.Errorf("index list of %d bytes", n)
		}
	}
}

func TestNarrowedPatternsMatchDayParts(t *testing.T) {
	got := narrowToDays("signalith-*,-signalith-risk-*", "signalith", at("2026-10-17T10:00:00Z"), at("2026-10-17T12:00:00Z"))
	matches := func(name string) bool {
		for _, p := range strings.Split(got, ",") {
			if ok, _ := path.Match(p, name); ok {
				return true
			}
		}
		return false
	}
	for _, name := range []string{"signalith-network-2026.10.17", "signalith-network-2026.10.17-2", "signalith-network-2026.10.17-999"} {
		if !matches(name) {
			t.Errorf("%s is not searched", name)
		}
	}
	for _, name := range []string{"signalith-network-2026.10.16", "signalith-network-2026.10.18-2", "signalith_cases"} {
		if matches(name) {
			t.Errorf("%s is searched", name)
		}
	}
}

func TestSearchSpan(t *testing.T) {
	now := at("2026-10-17T12:00:00Z")
	from, to, ok := searchSpan("-24h", "", now, time.UTC)
	if !ok || !from.Equal(at("2026-10-16T12:00:00Z")) || !to.Equal(now.Add(ingest.MaxEventAhead)) {
		t.Errorf("-24h = %v %v %v", from, to, ok)
	}
	from, to, ok = searchSpan("2026-10-01T00:00:00Z", "-7d@d", now, time.UTC)
	if !ok || !from.Equal(at("2026-10-01T00:00:00Z")) || !to.Equal(at("2026-10-10T00:00:00Z")) {
		t.Errorf("absolute = %v %v %v", from, to, ok)
	}
	for _, earliest := range []string{"", "0", "yesterday"} {
		if _, _, ok := searchSpan(earliest, "", now, time.UTC); ok {
			t.Errorf("%q has a span", earliest)
		}
	}
	if _, _, ok := searchSpan("-24h", "tomorrow", now, time.UTC); ok {
		t.Error("latest=tomorrow has a span")
	}
}

// A search finds the events of every part of a busy day and asks only
// for that day's indices.
func TestSearchReadsOnlyItsDays(t *testing.T) {
	fake := ostest.New(t)
	fake.Put("signalith-network_traffic-2026.10.17", "a", map[string]any{"@timestamp": "2026-10-17T05:00:00Z", "src": "10.0.0.1"})
	fake.Put("signalith-network_traffic-2026.10.17-2", "b", map[string]any{"@timestamp": "2026-10-17T06:00:00Z", "src": "10.0.0.2"})
	fake.Put("signalith-network_traffic-2026.09.01", "c", map[string]any{"@timestamp": "2026-10-17T05:30:00Z", "src": "10.0.0.3"})
	e := &Engine{Store: store.New(store.Config{URL: fake.URL}), Opt: Options{IndexPrefix: "signalith"}}
	res, err := e.Run(context.Background(), `datamodel=Network_Traffic earliest=2026-10-17T04:00:00Z latest=2026-10-17T08:00:00Z`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res.Rows {
		got = append(got, r["src"].(string))
	}
	if strings.Join(got, ",") != "10.0.0.2,10.0.0.1" && strings.Join(got, ",") != "10.0.0.1,10.0.0.2" {
		t.Errorf("rows = %v", got)
	}
	for _, r := range fake.Requests() {
		if strings.Contains(r, "_search") && !strings.Contains(r, "2026.10.17") {
			t.Errorf("request %s", r)
		}
	}
}

func TestMonthOfDays(t *testing.T) {
	for _, c := range []struct {
		pattern, month, spans string
		refused               bool
	}{
		{"signalith-authentication-2026.11.*", "signalith-authentication-2026.11", "11-01..12-01", false},
		{"signalith-authentication-2026.11.28", "signalith-authentication-2026.11", "11-28..11-29", false},
		{"signalith-authentication-2026.11.28*", "signalith-authentication-2026.11", "11-28..11-29", false},
		{"signalith-*-2026.11.2*", "signalith-*-2026.11", "11-20..11-30", false},
		{"signalith-*-2026.02.*", "signalith-*-2026.02", "02-01..03-01", false},
		{"signalith-web-2026.10.0*", "signalith-web-2026.10", "10-01..10-10", false},
		{"signalith-web-2026.10.*1", "signalith-web-2026.10", "10-01..10-02,10-11..10-12,10-21..10-22,10-31..11-01", false},
		// Parts of busy days are stored by day only.
		{"signalith-web-2026.10.17-2", "", "", false},
		// Not day patterns.
		{"signalith-web-*", "", "", false},
		{"signalith-web-2026.10", "", "", false},
		{"signalith-web-2026.10*", "", "", false},
		{"signalith-*", "", "", false},
		{"signalith-web-2026.13.01", "", "", false},
		// Days without one year and month.
		{"signalith-web-2026.*.01", "", "", true},
		{"signalith-web-*.*.28", "", "", true},
	} {
		month, spans, ok, err := monthOfDays(c.pattern)
		if (err != nil) != c.refused {
			t.Errorf("%s: err %v", c.pattern, err)
			continue
		}
		if !ok {
			if c.month != "" {
				t.Errorf("%s: not a day pattern", c.pattern)
			}
			continue
		}
		var got []string
		for _, s := range spans {
			got = append(got, s[0].Format("01-02")+".."+s[1].Format("01-02"))
		}
		if month != c.month || strings.Join(got, ",") != c.spans {
			t.Errorf("%s: %s %v, want %s %s", c.pattern, month, got, c.month, c.spans)
		}
	}
}

// An event of a month stored as one index matches, after a pipe too, the
// day patterns of its own day and the month's own name.
func TestIndexFieldMatchesMonthDays(t *testing.T) {
	month := time.Now().UTC().AddDate(0, -1, 0)
	name := "signalith-authentication-" + month.Format("2006.01")
	day := time.Date(month.Year(), month.Month(), 10, 12, 0, 0, 0, time.UTC)
	docs := []map[string]any{{"@timestamp": day.Format(time.RFC3339), IndexField: name}}
	for q, want := range map[string]int{
		`where index="` + name + `.*"`:                                 1,
		`where index="` + name + `.10"`:                                1,
		`where index="` + name + `.1*"`:                                1,
		`where index="` + name + `.11"`:                                0,
		`where index="` + name + `"`:                                   1,
		`where index="signalith-*-` + month.Format("2006.01") + `.10"`: 1,
		`where index!="` + name + `.10"`:                               0,
		`where index!="` + name + `.11"`:                               1,
	} {
		parsed, err := query.Parse("* | " + q)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := RunCommands(context.Background(), docs, parsed.Commands)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(rows); got != want {
			t.Errorf("%s: %d rows, want %d", q, got, want)
		}
	}
}

// Several day patterns are named with OR, and each reaches its month
// stored as one index; a comma list is refused with a message, never run
// as a pattern that matches nothing (STO3-02).
func TestSeveralDayPatterns(t *testing.T) {
	month := time.Now().UTC().AddDate(0, -1, 0).Format("2006.01")
	a, b := "signalith-authentication-"+month, "signalith-network_traffic-"+month
	e := &Engine{}
	plan, err := e.Compile(mustParse(t, `index=`+a+`.01 OR index=`+b+`.02`))
	if err != nil {
		t.Fatal(err)
	}
	body := asJSON(plan.Body)
	for _, want := range []string{`"` + a + `"`, `"` + b + `"`, `"` + a + `.01"`, `"` + b + `.02"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the search does not name %s: %s", want, body)
		}
	}
	_, err = query.Parse(`index="` + a + `.01,` + b + `.02" | stats count`)
	if err == nil || !strings.Contains(err.Error(), "lists several indices") {
		t.Errorf("a comma list: %v", err)
	}
}
