// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// Index patterns naming days reach the events of those days in a month
// stored as one index, alongside the days of it stored by day (STO3-02).
func TestIndexDayPatternsReachMonthlyIndices(t *testing.T) {
	cl, eng, prefix := setup(t)
	ctx := context.Background()
	m := time.Now().UTC().AddDate(0, -1, 0)
	ym := m.Format("2006.01")
	at := func(day int) string {
		return time.Date(m.Year(), m.Month(), day, 12, 0, 0, 0, time.UTC).Format(time.RFC3339)
	}
	auth := prefix + "-authentication-"
	var docs []store.IndexedDoc
	for _, d := range []struct {
		index string
		day   int
	}{{auth + ym, 10}, {auth + ym, 20}, {auth + ym + ".15", 15}, {prefix + "-network_traffic-" + ym, 10}} {
		docs = append(docs, store.IndexedDoc{Index: d.index, Doc: map[string]any{"@timestamp": at(d.day), "user": "u", "message": "event"}})
	}
	if errs, err := cl.Bulk(ctx, docs); err != nil || len(errs) > 0 {
		t.Fatalf("bulk: %v %v", err, errs)
	}
	if err := cl.Do(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", nil, nil); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		t.Helper()
		res := run(t, eng, "earliest=0 "+q+" | stats count")
		if len(res.Rows) != 1 {
			t.Fatalf("%s: rows %v", q, res.Rows)
		}
		n, _ := res.Rows[0]["count"].(int64)
		return int(n)
	}
	for q, want := range map[string]int{
		"index=" + auth + ym + ".*":                                         3,
		"index=" + auth + ym + ".10":                                        1,
		"index=" + auth + ym + ".1*":                                        2,
		"index=" + auth + ym + ".2*":                                        1,
		"index=" + auth + ym + ".15":                                        1,
		"index=" + auth + ym + ".11":                                        0,
		"index=" + auth + "*":                                               3,
		"index=" + auth + ym + "*":                                          3,
		"index=" + prefix + "-*-" + ym + ".10":                              2,
		"index=" + prefix + "-*-" + ym + ".*":                               4,
		fmt.Sprintf("(index=%s%s.10 OR index=%s%s.15)", auth, ym, auth, ym): 2,
		fmt.Sprintf("index=%s%s.10 OR index=%s%s.15", auth, ym, auth, ym):   2,
		"index=" + auth + "* NOT index=" + auth + ym + ".2*":                2,
		// After a pipe, in memory, the same.
		"index=" + auth + `* | eval z=1 | where index="` + auth + ym + `.1*"`:  2,
		"index=" + auth + `* | eval z=1 | where index!="` + auth + ym + `.10"`: 2,
	} {
		if got := count(q); got != want {
			t.Errorf("%s: %d, want %d", q, got, want)
		}
	}
	if _, err := eng.Run(ctx, "earliest=0 index="+auth+"2026.*.01"); err == nil {
		t.Error("a day pattern without a year and month ran")
	}
}
