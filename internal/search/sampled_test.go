// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// Commands that need every event, run over fewer than matched, mark the
// result sampled (SL-01).
func TestSampledWhenEventsAreCapped(t *testing.T) {
	three := `{"hits":{"total":{"value":100000},"hits":[
		{"_source":{"@timestamp":"2026-10-11T10:00:00Z","user":"a"}},
		{"_source":{"@timestamp":"2026-10-11T09:00:00Z","user":"a"}},
		{"_source":{"@timestamp":"2026-10-11T08:00:00Z","user":"b"}}]}}`
	for src, sampled := range map[string]bool{
		`* | eval x=1 | stats count by user`:           true,
		`* | rename user as u | stats count by u`:      true,
		`* | dedup user`:                               true,
		`* | bin span=1h _time | stats count by _time`: true,
		`* | head 3 | stats count`:                     false,
		`* | stats count by user`:                      false,
		`* | eval x=1`:                                 false,
	} {
		fs := &fakeStore{responses: []string{three}}
		res, err := (&Engine{Store: fs, Opt: Options{MaxEvents: 3}}).Run(context.Background(), src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if got := res.Sampled == 3; got != sampled {
			t.Errorf("%s: sampled %d, want %v", src, res.Sampled, sampled)
		}
	}
	fs := &fakeStore{responses: []string{strings.Replace(three, "100000", "3", 1)}}
	if res, _ := (&Engine{Store: fs, Opt: Options{MaxEvents: 3}}).Run(context.Background(), `* | dedup user`); res.Sampled != 0 {
		t.Errorf("every event was read, yet sampled %d", res.Sampled)
	}
}

func TestSortLimitAndFunctions(t *testing.T) {
	src := `| makeresults count=4 | streamstats count as n | eval v=case(n=1, "10", n=2, "9", n=3, "x", n=4, "100"), ip=case(n=1, "10.0.0.10", n=2, "10.0.0.9", n=3, "::1", n=4, "9.1.1.1")`
	for q, want := range map[string]string{
		src + ` | sort 2 -num(v) | table v`: "[map[v:x] map[v:100]]", // reversed, text before numbers
		src + ` | sort str(v) | table v`:    "[map[v:10] map[v:100] map[v:9] map[v:x]]",
		src + ` | sort num(v) | table v`:    "[map[v:9] map[v:10] map[v:100] map[v:x]]",
		src + ` | sort ip(ip) | table ip`:   "[map[ip:9.1.1.1] map[ip:10.0.0.9] map[ip:10.0.0.10] map[ip:::1]]",
	} {
		res, err := (&Engine{}).Run(context.Background(), q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := fmt.Sprint(res.Rows); got != want {
			t.Errorf("%s = %s, want %s", q, got, want)
		}
	}
}

// Rows without the sorted field come last in either order, as Splunk's
// sort treats a missing value as the smallest when descending and the
// largest when ascending (SRCH3-14).
func TestSortPutsMissingValuesLast(t *testing.T) {
	src := `| makeresults count=5 | streamstats count as n | eval v=case(n=2, 7, n=4, 30, n=5, 2)`
	for q, want := range map[string]string{
		src + ` | sort -v | table n`:          "[map[n:4] map[n:2] map[n:5] map[n:1] map[n:3]]",
		src + ` | sort v | table n`:           "[map[n:5] map[n:2] map[n:4] map[n:1] map[n:3]]",
		src + ` | sort -num(v) | table n`:     "[map[n:4] map[n:2] map[n:5] map[n:1] map[n:3]]",
		src + ` | sort -v | head 2 | table v`: "[map[v:30] map[v:7]]",
		src + ` | sort -v, -n | table n`:      "[map[n:4] map[n:2] map[n:5] map[n:3] map[n:1]]",
	} {
		res, err := (&Engine{}).Run(context.Background(), q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := fmt.Sprint(res.Rows); got != want {
			t.Errorf("%s = %s, want %s", q, got, want)
		}
	}
}

// A head beyond the events a search returns, and a join that wanted more
// matches for a row than it keeps, mark the result truncated (SRCH3-12).
func TestCapsMarkTruncated(t *testing.T) {
	three := `{"hits":{"total":{"value":100000},"hits":[
		{"_source":{"@timestamp":"2026-10-11T10:00:00Z","user":"a"}},
		{"_source":{"@timestamp":"2026-10-11T09:00:00Z","user":"a"}},
		{"_source":{"@timestamp":"2026-10-11T08:00:00Z","user":"b"}}]}}`
	for src, want := range map[string]bool{`* | head 5`: true, `* | head 3`: false, `* | head 2`: false} {
		fs := &fakeStore{responses: []string{three}}
		res, err := (&Engine{Store: fs, Opt: Options{MaxEvents: 3}}).Run(context.Background(), src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if res.Truncated != want {
			t.Errorf("%s: truncated %v, want %v", src, res.Truncated, want)
		}
	}
	join := `| makeresults count=3 | eval x=1 | join %s x [| makeresults count=200 | eval x=1]`
	for opt, want := range map[string]bool{"max=0": true, "": false, "max=50": false, "max=100": false} {
		res, err := (&Engine{}).Run(context.Background(), fmt.Sprintf(join, opt))
		if err != nil {
			t.Fatalf("join %s: %v", opt, err)
		}
		if res.Truncated != want {
			t.Errorf("join %s: truncated %v, want %v (%d rows)", opt, res.Truncated, want, len(res.Rows))
		}
	}
}

// Numbers OpenSearch estimates, percentiles and distinct counts above
// 3,000, mark the result estimated (SRCH3-12).
func TestEstimatedAggs(t *testing.T) {
	resp := func(aggs string) string {
		return `{"hits":{"total":{"value":50000},"hits":[]},"aggregations":` + aggs + `}`
	}
	for _, c := range []struct {
		src, resp string
		want      bool
	}{
		{`* | stats dc(user)`, resp(`{"m0":{"value":2999}}`), false},
		{`* | stats dc(user)`, resp(`{"m0":{"value":24006}}`), true},
		{`* | stats median(bytes)`, resp(`{"m0":{"values":[{"key":50,"value":51390}]}}`), true},
		{`* | stats perc95(bytes)`, resp(`{"m0":{"values":[{"key":95,"value":9}]}}`), true},
		{`* | stats sum(bytes)`, resp(`{"m0":{"value":123456}}`), false},
	} {
		fs := &fakeStore{responses: []string{c.resp}}
		res, err := (&Engine{Store: fs}).Run(context.Background(), c.src)
		if err != nil {
			t.Fatalf("%s: %v", c.src, err)
		}
		if res.Estimated != c.want {
			t.Errorf("%s with %s: estimated %v, want %v (%v)", c.src, c.resp, res.Estimated, c.want, res.Rows)
		}
	}
	// Computed in Signalith, after another command, they are exact.
	res, err := (&Engine{}).Run(context.Background(), `| makeresults count=5 | streamstats count as n | stats median(n)`)
	if err != nil || res.Estimated {
		t.Errorf("median in Signalith: estimated %v, %v", res.Estimated, err)
	}
}
