// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// A record with its own message keeps the values of the fields the name
// rules, the budget or the 200-field cap leave out in its message (_raw);
// a name with spaces is renamed with _ instead of dropped (ING3-03).
func TestDroppedFieldValuesStayInRaw(t *testing.T) {
	b := &countingBulk{keep: true}
	p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now }}
	body := `[{"message":"SP1 seq=0 order placed","User Name":"alice","client ip":"10.1.1.1","amount($)":"12","a=b":"x y","résumé":"r","_id":"abc","level":"info"}]`
	res, err := p.IngestBody(context.Background(), "app", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.docs) != 1 {
		t.Fatalf("docs: %d", len(b.docs))
	}
	doc := b.docs[0].Doc
	if doc["User_Name"] != "alice" || doc["client_ip"] != "10.1.1.1" || doc["level"] != "info" || doc["résumé"] != "r" {
		t.Errorf("renamed fields: %v", doc)
	}
	msg, _ := doc["message"].(string)
	if want := `SP1 seq=0 order placed _id=abc "a=b"="x y" amount($)=12`; msg != want {
		t.Errorf("message = %q, want %q", msg, want)
	}
	if res.FieldsDropped != 3 || doc["dropped_fields"] != int64(3) {
		t.Errorf("dropped: %d %v", res.FieldsDropped, doc["dropped_fields"])
	}

	// A sender past its share of the day's new names: the value is in
	// _raw all the same.
	b.docs = nil
	ctx := WithOrigin(context.Background(), Origin{TokenID: "t1", Intake: "agent"})
	var recs []string
	for i := range 6 {
		f := map[string]any{"message": "filler"}
		for j := range 100 {
			f[fmt.Sprintf("k%d_%d", i, j)] = j
		}
		raw, _ := json.Marshal(f)
		recs = append(recs, string(raw))
	}
	recs = append(recs, `{"message":"login","src_user_custom":"mallory"}`)
	if _, err := p.IngestBody(ctx, "app", []byte("["+strings.Join(recs, ",")+"]")); err != nil {
		t.Fatal(err)
	}
	last := b.docs[len(b.docs)-1].Doc
	if last["src_user_custom"] != nil || last["message"] != "login src_user_custom=mallory" {
		t.Errorf("over the sender's share: %v", last)
	}

	// A record stored whole as its message already holds the values.
	b.docs = nil
	if _, err := p.IngestBody(context.Background(), "app", []byte(`[{"a b$":"v1","n":1}]`)); err != nil {
		t.Fatal(err)
	}
	if msg := b.docs[0].Doc["message"]; msg != `{"a b$":"v1","n":1}` {
		t.Errorf("whole record: %q", msg)
	}
}

// An event OpenSearch turns away for a field, written again with only
// known fields, keeps the removed values in its message too.
func TestRetriedEventKeepsValuesInRaw(t *testing.T) {
	b := &countingBulk{keep: true, reject: func(d store.IndexedDoc) *store.BulkItemError {
		if d.Doc["custom"] != nil {
			return &store.BulkItemError{Type: "mapper_parsing_exception", Status: 400}
		}
		return nil
	}}
	p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now }}
	if _, err := p.IngestBody(context.Background(), "app", []byte(`[{"message":"hello","custom":"v 1"}]`)); err != nil {
		t.Fatal(err)
	}
	got := b.docs[len(b.docs)-1].Doc
	if got["custom"] != nil || got["message"] != `hello custom="v 1"` {
		t.Errorf("retried doc: %v", got)
	}
}

// TestHoldsPair: only the name with the value right after it counts.
func TestHoldsPair(t *testing.T) {
	for _, c := range []struct {
		msg, k, v string
		want      bool
	}{
		{"a=1", "a", "1", true},
		{`a="x y"`, "a", "x y", true},
		{`{"a":1}`, "a", "1", true},
		{`{"a": "v"}`, "a", "v", true},
		{"a=10", "a", "1", false},
		{"ba=1", "a", "1", false},
		{"a b 1", "a", "1", false},
		{`a:1`, "a", "1", false},
		{"x=1 a=2 a=1", "a", "1", true},
		{"", "a", "1", false},
	} {
		if got := holdsPair(c.msg, c.k, c.v); got != c.want {
			t.Errorf("holdsPair(%q, %q, %q) = %v", c.msg, c.k, c.v, got)
		}
	}
}

func TestKeepDropped(t *testing.T) {
	f := map[string]any{}
	keepDropped(f, map[string]any{"b": json.Number("2"), "a": map[string]any{"x": true}, "c": nil, "d": " "})
	if f["message"] != `a="{\"x\":true}" b=2` {
		t.Errorf("no message: %q", f["message"])
	}
	f = map[string]any{"message": "m"}
	keepDropped(f, map[string]any{"big": strings.Repeat("v", maxKeptBytes)})
	if f["message"] != "m ..." {
		t.Errorf("over the cap: %.40q", f["message"])
	}
	// A short value the message holds somewhere, but not as the pair, is
	// still added; one it holds as the pair is not.
	f = map[string]any{"message": "retry 1 of 3: ok true, count=10"}
	keepDropped(f, map[string]any{"count": int64(1), "ok": true, "retry": json.Number("3")})
	if want := "retry 1 of 3: ok true, count=10 count=1 ok=true retry=3"; f["message"] != want {
		t.Errorf("short values: %q, want %q", f["message"], want)
	}
	f = map[string]any{"message": `CEF:0|v|p|1|1|n|5|act=blocked suser=bob {"n": 1, "ok":true}`}
	keepDropped(f, map[string]any{"act": "blocked", "suser": "bob", "n": int64(1), "ok": true})
	if f["message"] != `CEF:0|v|p|1|1|n|5|act=blocked suser=bob {"n": 1, "ok":true}` {
		t.Errorf("pairs already held: %q", f["message"])
	}
	f = map[string]any{"message": "m"}
	keepDropped(f, nil)
	if f["message"] != "m" {
		t.Errorf("nothing dropped: %q", f["message"])
	}
}

// A monthly index's budget starts again each day, while a daily index's
// is its day's; names already given stay known (ING3-03).
func TestMonthlyIndexBudgetIsPerDay(t *testing.T) {
	var b fieldBudget
	day1 := dayOf(now)
	day2 := dayOf(now.Add(24 * time.Hour))
	oldest := dayOf(now.AddDate(0, 0, -8))
	fill := func(prefix string) map[string]any {
		f := map[string]any{}
		for i := range 10 {
			f[fmt.Sprintf("%s%d", prefix, i)] = "v"
		}
		return f
	}
	if n := b.limitTo("sig-x-2026.10", day1, oldest, "", fill("a"), 10, false, nil); n != 0 {
		t.Fatalf("first day: %d dropped", n)
	}
	if n := b.limitTo("sig-x-2026.10", day1, oldest, "", fill("b"), 10, false, nil); n != 10 {
		t.Errorf("same day over budget: %d dropped", n)
	}
	if n := b.limitTo("sig-x-2026.10", day2, oldest, "", fill("b"), 10, false, nil); n != 0 {
		t.Errorf("next day: %d dropped", n)
	}
	// "a0" is known in the index, so a value under it still clashes.
	if n := b.limitTo("sig-x-2026.10", day2, oldest, "", map[string]any{"a0.z": 1}, 10, false, nil); n != 1 {
		t.Errorf("object under a known value: %d dropped", n)
	}
	// A daily index written with a later day's event keeps its budget.
	daily := "sig-y-" + day1
	b.limitTo(daily, day1, oldest, "", fill("a"), 10, false, nil)
	if n := b.limitTo(daily, day2, oldest, "", fill("b"), 10, false, nil); n != 10 {
		t.Errorf("daily index: %d dropped", n)
	}
}

// Common ways JSON senders write a record's time are read; a time that
// cannot be read is kept as sent in device_clock (ING3-04).
func TestRecordTimeFormats(t *testing.T) {
	at := now.Add(-2 * time.Hour).Truncate(time.Second)
	ms := at.Add(123 * time.Millisecond)
	recv := now
	for _, c := range []struct {
		v    any
		want time.Time
	}{
		{ms.Format("2006-01-02T15:04:05.000-0700"), ms},
		{at.Format("2006-01-02T15:04:05+0000"), at},
		{at.In(time.FixedZone("", 2*3600)).Format("2006-01-02T15:04:05-0700"), at},
		{at.Format("2006-01-02 15:04:05Z"), at},
		{at.Format("2006-01-02 15:04:05+00:00"), at},
		{at.Format("02/Jan/2006:15:04:05 -0700"), at},
		{at.Format(time.RFC1123), at},
		{at.In(time.FixedZone("", -5*3600)).Format(time.RFC1123Z), at},
		{fmt.Sprint(at.Unix()), at},
		{fmt.Sprint(ms.UnixMilli()), ms},
		{fmt.Sprint(ms.UnixMicro()), ms},
		{float64(ms.UnixMilli()), ms},
		{json.Number(fmt.Sprint(ms.UnixMilli())), ms},
		{json.Number(fmt.Sprint(ms.UnixMicro())), ms},
		{float64(at.Unix()), at},
		{at.Format(time.RFC3339), at},
	} {
		fields := map[string]any{}
		got := recordTime(map[string]any{"date": c.v}, recv, fields)
		if !got.Equal(c.want) {
			t.Errorf("%v: got %v, want %v", c.v, got, c.want)
		}
		if len(fields) != 0 {
			t.Errorf("%v: fields %v", c.v, fields)
		}
	}
	for _, v := range []any{"yesterday at noon", "2026-13-45T99:00:00+0000", "12345678901234567890", "Mon, 02 Jan 2006 15:04:05 XYZ"} {
		fields := map[string]any{}
		got := recordTime(map[string]any{"@timestamp": v}, recv, fields)
		if !got.Equal(recv) || fields[DeviceClockField] != v {
			t.Errorf("%v: got %v, fields %v", v, got, fields)
		}
	}
	// A zoneless time keeps its wall clock, as before.
	fields := map[string]any{}
	recordTime(map[string]any{"date": "2026-10-30 12:00:00"}, recv, fields)
	if fields[DeviceClockField] != "2026-10-30T12:00:00" {
		t.Errorf("zoneless: %v", fields)
	}
}

// Stored through the pipeline: the millisecond epoch is the event's time,
// and an unreadable one is kept in device_clock.
func TestRecordTimeStored(t *testing.T) {
	b := &countingBulk{keep: true}
	p := &Pipeline{Store: b, Prefix: "sig", Now: func() time.Time { return now }}
	at := now.Add(-time.Hour).Truncate(time.Millisecond)
	body := fmt.Sprintf(`[{"message":"a","date":%d},{"message":"b","date":"soon"}]`, at.UnixMilli())
	res, err := p.IngestBody(context.Background(), "app", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if res.Retimed != 0 {
		t.Errorf("retimed: %d", res.Retimed)
	}
	if got := b.docs[0].Doc["@timestamp"]; got != at.UTC().Format(time.RFC3339Nano) {
		t.Errorf("ms epoch: %v", b.docs[0].Doc)
	}
	if got := b.docs[1].Doc; got[DeviceClockField] != "soon" || got["@timestamp"] != now.Format(time.RFC3339Nano) {
		t.Errorf("unreadable: %v", got)
	}
}

func TestHECTimeMicroseconds(t *testing.T) {
	at := now.Add(-time.Minute).Truncate(time.Microsecond)
	if got := hecTime(json.RawMessage(fmt.Sprint(at.UnixMicro()))); !got.Equal(at) {
		t.Errorf("µs: %v, want %v", got, at)
	}
	if got := hecTime(json.RawMessage(`"5e10"`)); !got.IsZero() {
		t.Errorf("between seconds and ms: %v", got)
	}
}
