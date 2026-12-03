// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// carryClient answers _cat/indices, the mappings of a model's days, and
// index creation, and records what it made.
type carryClient struct {
	rows    []map[string]any
	mapping string
	made    map[string]any
	exists  bool
	// use is how many events of today hold each field; a field not in
	// it is held by one, unless use is set and leaves it out.
	use      map[string]int64
	searched []string
}

func (c *carryClient) Do(_ context.Context, method, path string, body any, out any) error {
	switch {
	case strings.HasPrefix(path, "/_cat/indices/"):
		b, _ := json.Marshal(c.rows)
		return json.Unmarshal(b, out)
	case strings.Contains(path, "/_mapping"):
		return json.Unmarshal([]byte(c.mapping), out)
	case strings.Contains(path, "/_search"):
		c.searched = append(c.searched, path)
		filters := body.(map[string]any)["aggs"].(map[string]any)["use"].(map[string]any)["filters"].(map[string]any)["filters"].(map[string]any)
		buckets := map[string]any{}
		for f := range filters {
			n, ok := c.use[f]
			if !ok && c.use == nil {
				n = 1
			}
			buckets[f] = map[string]any{"doc_count": n}
		}
		b, _ := json.Marshal(map[string]any{"aggregations": map[string]any{"use": map[string]any{"buckets": buckets}}})
		return json.Unmarshal(b, out)
	case method == http.MethodPut:
		if c.exists {
			return &store.Error{Status: 400, Body: `{"error":{"type":"resource_already_exists_exception"}}`}
		}
		if c.made == nil {
			c.made = map[string]any{}
		}
		c.made[path] = body
	}
	return nil
}

// Before midnight, tomorrow's index of a model stored by day is made
// with the number fields senders added that today's and yesterday's
// indices agree on, marked as pinned; known fields, fields whose type
// differs between days, text, true or false, and fields only one of the
// days had are left out.
func TestCarryTypesToTomorrow(t *testing.T) {
	mapping := `{
	  "sig-authentication-2026.12.03": {"mappings": {"properties": {
	    "mixs": {"type": "double"}, "flag": {"type": "boolean"}, "note": {"type": "keyword"},
	    "flip": {"type": "double"}, "user": {"type": "keyword"}, "app": {"properties": {"ms": {"type": "double"}}}}}},
	  "sig-authentication-2026.12.02": {"mappings": {"properties": {
	    "mixs": {"type": "double"}, "flip": {"type": "keyword"}, "old": {"type": "double"}, "flag": {"type": "boolean"},
	    "app": {"properties": {"ms": {"type": "double"}}}}}},
	  "sig-authentication-2026.11": {"mappings": {"properties": {"new": {"type": "double"}}}}
	}`
	rows := []map[string]any{row("sig-authentication-2026.12.03", 1, 0), row("sig-authentication-2026.12.02", 1, 0)}
	at := time.Date(2026, 12, 3, 22, 30, 0, 0, time.UTC)
	c := &carryClient{rows: rows, mapping: mapping}
	r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(c.made)
	want := `{"/sig-authentication-2026.12.04":{"mappings":{"properties":{"app":{"properties":{"ms":{"meta":{"signalith_pinned":"true"},"type":"double"}}},"mixs":{"meta":{"signalith_pinned":"true"},"type":"double"}}}}}`
	if string(got) != want {
		t.Errorf("made %s\nwant %s", got, want)
	}
	// Once made, not again.
	c.made = nil
	if err := r.Check(context.Background()); err != nil || c.made != nil {
		t.Errorf("made again: %v %v", c.made, err)
	}

	// Not earlier in the day, and not when tomorrow's index exists.
	for name, tc := range map[string]struct {
		at      time.Time
		rows    []map[string]any
		byMonth bool
	}{
		"midday": {at: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC), rows: rows},
		"exists": {at: at, rows: append(rows, row("sig-authentication-2026.12.04", 1, 0))},
	} {
		c := &carryClient{rows: tc.rows, mapping: mapping}
		r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return tc.at }, ByMonth: func(string) bool { return tc.byMonth }}
		if err := r.Check(context.Background()); err != nil || c.made != nil {
			t.Errorf("%s: made %v, %v", name, c.made, err)
		}
	}
	// Made meanwhile by an early event: left as it is.
	c = &carryClient{rows: rows, mapping: mapping, exists: true}
	r = &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil || !r.carried["sig-authentication-2026.12.04"] {
		t.Errorf("already made: %v %v", r.carried, err)
	}
}

// A name that holds a value in one of today's parts and fields under it
// in another is carried as neither, and makeIndex refuses such a set
// rather than failing the check.
func TestCarryTypesValueAndObject(t *testing.T) {
	mapping := `{
	  "sig-authentication-2026.12.03": {"mappings": {"properties": {"a": {"type": "double"}, "n": {"type": "double"}}}},
	  "sig-authentication-2026.12.03-2": {"mappings": {"properties": {"a": {"properties": {"b": {"type": "double"}}}}}},
	  "sig-authentication-2026.12.02": {"mappings": {"properties": {"a": {"type": "double"}, "n": {"type": "double"}}}}
	}`
	rows := []map[string]any{row("sig-authentication-2026.12.03", 1, 0), row("sig-authentication-2026.12.03-2", 1, 0)}
	at := time.Date(2026, 12, 3, 22, 30, 0, 0, time.UTC)
	c := &carryClient{rows: rows, mapping: mapping}
	r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(c.made)
	if want := `{"/sig-authentication-2026.12.04":{"mappings":{"properties":{"n":{"meta":{"signalith_pinned":"true"},"type":"double"}}}}}`; string(got) != want {
		t.Errorf("made %s, want %s", got, want)
	}
	for _, fields := range []map[string]string{{"a": "double", "a.b": "double"}, {"a.b": "double", "a.b.c": "boolean"}} {
		if _, err := r.makeIndex(context.Background(), "x", fields); err == nil {
			t.Errorf("%v: no error", fields)
		}
	}
}

// Which fields are pinned is decided by use, which one sender cannot
// game by naming fields: a field no event of today holds is not pinned,
// the most used come first, a full budget is logged with what was left
// out, and a released field is never pinned.
func TestCarryTypesByUse(t *testing.T) {
	var today, before strings.Builder
	use := map[string]int64{"busy": 1000, "quiet": 5}
	for i := range maxCarried + 10 {
		f := fmt.Sprintf("junk%03d", i)
		fmt.Fprintf(&today, `"%s": {"type": "double"},`, f)
		fmt.Fprintf(&before, `"%s": {"type": "double"},`, f)
		use[f] = 10 // more junk than one index takes, each used a little
	}
	fmt.Fprintf(&today, `"stale": {"type": "double"}, "gone": {"type": "double"},`)
	fmt.Fprintf(&before, `"stale": {"type": "double"}, "gone": {"type": "double"},`)
	use["stale"] = 0 // pinned once, but no event holds it now
	mapping := `{
	  "sig-authentication-2026.12.03": {"mappings": {"properties": {` + today.String() + `"busy": {"type": "double"}, "quiet": {"type": "double"}}}},
	  "sig-authentication-2026.12.02": {"mappings": {"properties": {` + before.String() + `"busy": {"type": "long"}, "quiet": {"type": "double"}}}}
	}`
	rows := []map[string]any{row("sig-authentication-2026.12.03", 1, 0)}
	at := time.Date(2026, 12, 3, 22, 30, 0, 0, time.UTC)
	c := &carryClient{rows: rows, mapping: mapping, use: use}
	var logged bytes.Buffer
	r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }, Log: slog.New(slog.NewTextHandler(&logged, nil))}
	r.SetReleased([]string{"junk000"})
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	props := c.made["/sig-authentication-2026.12.04"].(map[string]any)["mappings"].(map[string]any)["properties"].(map[string]any)
	if len(props) != maxCarried {
		t.Fatalf("pinned %d fields, want %d", len(props), maxCarried)
	}
	for _, f := range []string{"busy", "junk001"} {
		if props[f] == nil {
			t.Errorf("%s not pinned", f)
		}
	}
	for _, f := range []string{"stale", "junk000", "quiet"} {
		if props[f] != nil {
			t.Errorf("%s pinned", f)
		}
	}
	l := logged.String()
	if !strings.Contains(l, "more number fields to pin than one index takes") || !strings.Contains(l, "pinned=100") || !strings.Contains(l, "quiet") {
		t.Errorf("full budget not logged: %s", l)
	}
	if !strings.Contains(l, "audit=true") || !strings.Contains(l, "action=ingest.pin_types") || !strings.Contains(l, "index=sig-authentication-2026.12.04") {
		t.Errorf("pins not audited: %s", l)
	}
	if len(c.searched) != 1 || !strings.HasPrefix(c.searched[0], "/sig-authentication-2026.12.03%2A/_search") {
		t.Errorf("use counted on %v", c.searched)
	}

	// The server that made it knows its pins at once.
	if p := r.Pinned("sig-authentication-2026.12.04"); len(p) != maxCarried || p["busy"] != kindNumber {
		t.Errorf("pins kept: %d", len(p))
	}
	// Another server reads them back once the index exists.
	r = &Rollover{Client: c, Prefix: "sig"}
	c.mapping = `{"sig-authentication-2026.12.04": {"mappings": {"properties": {"busy": {"type": "double", "meta": {"signalith_pinned": "true"}},
	  "free": {"type": "double"}, "app": {"properties": {"ms": {"type": "double", "meta": {"signalith_pinned": "true"}}}}}}}}`
	c.rows = append(rows, row("sig-authentication-2026.12.04", 1, 0))
	r.loadPins(context.Background(), []catRow{{Index: "sig-authentication-2026.12.04"}})
	if p := r.Pinned("sig-authentication-2026.12.04"); len(p) != 2 || p["busy"] != kindNumber || p["app.ms"] != kindNumber {
		t.Errorf("pins read back: %v", p)
	}
}

// A model stored by month starts its next month in a monthly index made
// with the month's pins; a monthly index is followed only at the turn of
// the month.
func TestCarryTypesMonthly(t *testing.T) {
	mapping := `{
	  "sig-authentication-2026.11": {"mappings": {"properties": {"xfer_ms": {"type": "double"}}}},
	  "sig-authentication-2026.10": {"mappings": {"properties": {"xfer_ms": {"type": "double"}}}}
	}`
	byMonth := func(string) bool { return true }
	rows := []map[string]any{row("sig-authentication-2026.11", 1, 0)}
	c := &carryClient{rows: rows, mapping: mapping}
	r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC) }, ByMonth: byMonth}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(c.made)
	if want := `{"/sig-authentication-2026.12":{"mappings":{"properties":{"xfer_ms":{"meta":{"signalith_pinned":"true"},"type":"double"}}}}}`; string(got) != want {
		t.Errorf("made %s, want %s", got, want)
	}
	// A model stored by day last month: its days are the second opinion.
	c = &carryClient{rows: rows, mapping: strings.Replace(mapping, `"sig-authentication-2026.10"`, `"sig-authentication-2026.10.31"`, 1)}
	r = &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC) }, ByMonth: byMonth}
	if err := r.Check(context.Background()); err != nil || c.made["/sig-authentication-2026.12"] == nil {
		t.Errorf("after a month by day: made %v, %v", c.made, err)
	}
	c = &carryClient{rows: rows, mapping: mapping}
	r = &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC) }, ByMonth: byMonth}
	if err := r.Check(context.Background()); err != nil || c.made != nil {
		t.Errorf("made mid-month: %v %v", c.made, err)
	}
}

// partTarget pins a day's next part from the day's parts so far, with the
// day before (by day or in its month) as the second opinion.
func TestPartTarget(t *testing.T) {
	got, ok := partTarget("sig-authentication-2026.12.01", "sig-authentication-2026.12.01-2")
	want := target{next: "sig-authentication-2026.12.01-2", from: "sig-authentication-2026.12.01*",
		before: "sig-authentication-2026.11.30*,sig-authentication-2026.11"}
	if !ok || got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if _, ok := partTarget("sig-x-notaday", "sig-x-notaday-2"); ok {
		t.Error("a name without a day")
	}
}

// A day moving to its next part makes that part first, with the day's
// number fields pinned.
func TestCarryTypesToNextPart(t *testing.T) {
	mapping := `{
	  "sig-authentication-2026.12.03": {"mappings": {"properties": {"xfer_ms": {"type": "double"}}}},
	  "sig-authentication-2026.12.02": {"mappings": {"properties": {"xfer_ms": {"type": "double"}}}}
	}`
	rows := []map[string]any{row("sig-authentication-2026.12.03", 1, 60)}
	c := &carryClient{rows: rows, mapping: mapping}
	r := &Rollover{Client: c, Prefix: "sig", MaxShardBytes: 50 << 30, Now: func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) }}
	if err := r.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.Index("sig-authentication-2026.12.03"); got != "sig-authentication-2026.12.03-2" {
		t.Fatalf("writes to %s", got)
	}
	got, _ := json.Marshal(c.made)
	if want := `{"/sig-authentication-2026.12.03-2":{"mappings":{"properties":{"xfer_ms":{"meta":{"signalith_pinned":"true"},"type":"double"}}}}}`; string(got) != want {
		t.Errorf("made %s, want %s", got, want)
	}
	if p := r.Pinned("sig-authentication-2026.12.03-2"); p["xfer_ms"] != kindNumber {
		t.Errorf("pins %v", p)
	}
}

// A sender's made-up number fields cannot keep a real one from being
// pinned: every candidate's use is counted, however many sort before it
// by name, and a field the current index has pinned stays ahead of any
// newcomer, however often that is sent.
func TestCarryTypesJunkCannotCrowdOut(t *testing.T) {
	at := time.Date(2026, 12, 3, 22, 30, 0, 0, time.UTC)
	rows := []map[string]any{row("sig-authentication-2026.12.03", 1, 0)}
	pin := `{"type": "double", "meta": {"signalith_pinned": "true"}}`
	for name, tc := range map[string]struct {
		junk  int
		uses  int64
		real  string
		today string // the real field's mapping today
		count int64
	}{
		"many names first by name": {junk: 1000, uses: 1, real: "zz_bytes", today: `{"type": "double"}`, count: 1_000_000},
		"busier newcomers":         {junk: maxCarried, uses: 501, real: "rare_ms", today: pin, count: 500},
	} {
		var today, before strings.Builder
		use := map[string]int64{tc.real: tc.count}
		for i := range tc.junk {
			f := fmt.Sprintf("a%04d", i)
			fmt.Fprintf(&today, `"%s": {"type": "double"},`, f)
			fmt.Fprintf(&before, `"%s": {"type": "double"},`, f)
			use[f] = tc.uses
		}
		mapping := `{
		  "sig-authentication-2026.12.03": {"mappings": {"properties": {` + today.String() + `"` + tc.real + `": ` + tc.today + `}}},
		  "sig-authentication-2026.12.02": {"mappings": {"properties": {` + before.String() + `"` + tc.real + `": {"type": "double"}}}}
		}`
		c := &carryClient{rows: rows, mapping: mapping, use: use}
		var logged bytes.Buffer
		r := &Rollover{Client: c, Prefix: "sig", Now: func() time.Time { return at }, Log: slog.New(slog.NewTextHandler(&logged, nil))}
		if err := r.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
		props := c.made["/sig-authentication-2026.12.04"].(map[string]any)["mappings"].(map[string]any)["properties"].(map[string]any)
		if props[tc.real] == nil || len(props) != maxCarried {
			t.Errorf("%s: %s not pinned (%d pinned)", name, tc.real, len(props))
		}
		if want := (tc.junk + 1 + countChunk - 1) / countChunk; len(c.searched) != want {
			t.Errorf("%s: %d searches, want %d", name, len(c.searched), want)
		}
		if l := logged.String(); !strings.Contains(l, "action=ingest.pin_budget_full") || !strings.Contains(l, "audit=true") {
			t.Errorf("%s: full budget not audited: %s", name, l)
		}
	}
}
