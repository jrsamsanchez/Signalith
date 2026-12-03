// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// Regression tests for the ingest findings of the 2026-11-12 red team
// (ING-02 to ING-09).

// The events a record is split into count against MaxRecords one by one,
// and a request over it is refused before anything is written (ING-02).
func TestOTLPSplitEventsCountAgainstMaxRecords(t *testing.T) {
	// Each message stays under MaxRecordBytes; together they hold more
	// than MaxRecords records.
	const per = 12000 // under 1 MB in JSON too, where its quotes are escaped
	msg := azureMessage(per)
	if len(msg) > MaxRecordBytes {
		t.Fatalf("the message is %d bytes", len(msg))
	}
	req := tRes{recs: make([]tRec, MaxRecords/per+1)}
	for i := range req.recs {
		req.recs[i] = tRec{body: msg}
	}
	for _, isJSON := range []bool{false, true} {
		body := encodeProto(req)
		if isJSON {
			body = encodeJSON(req)
		}
		b := &sizedBulk{}
		p := &Pipeline{Store: b, Now: func() time.Time { return now }}
		_, err := p.IngestOTLP(context.Background(), body, isJSON)
		var bad *BodyError
		if !errors.As(err, &bad) || bad.Status != http.StatusRequestEntityTooLarge || !strings.Contains(bad.Msg, "log records") {
			t.Fatalf("json=%v: err = %v", isJSON, err)
		}
		if b.calls != 0 {
			t.Errorf("json=%v: %d bulk requests were written for a refused request", isJSON, b.calls)
		}
	}
}

// failAfterBulk takes its first ok bulk requests and fails the rest.
type failAfterBulk struct {
	ok, calls int
}

func (b *failAfterBulk) Bulk(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	b.calls++
	if b.calls > b.ok {
		return nil, errors.New("opensearch is down")
	}
	return nil, nil
}

// When OpenSearch fails part way, what was stored comes back with the
// error, so the handler credits the token with it (ING-02).
func TestPartialWriteIsReturned(t *testing.T) {
	recs := make([]tRec, batchEvents+10)
	for i := range recs {
		recs[i] = tRec{body: "line"}
	}
	p := &Pipeline{Store: &failAfterBulk{ok: 1}, Now: func() time.Time { return now }}
	res, err := p.IngestOTLP(context.Background(), encodeProto(tRes{recs: recs}), false)
	if err == nil || res == nil || res.Indexed != batchEvents {
		t.Fatalf("OTLP: res %+v err %v", res, err)
	}
	lines := strings.Repeat(`{"message":"line"}`+"\n", batchEvents+10)
	p = &Pipeline{Store: &failAfterBulk{ok: 1}, Now: func() time.Time { return now }}
	res, err = p.IngestBody(context.Background(), "app", []byte(lines))
	if err == nil || res == nil || res.Indexed != batchEvents {
		t.Fatalf("body: res %+v err %v", res, err)
	}
}

// A Google Cloud entry's ID covers the whole entry, so another entry with
// the same log name, insertId and time is not taken for it (ING-06).
func TestGCPIDCoversTheEntry(t *testing.T) {
	a := ParseGCP(decode(t, gcpFirewallDelete))
	again := ParseGCP(decode(t, gcpFirewallDelete))
	forged := ParseGCP(decode(t, strings.Replace(gcpFirewallDelete, "alice@example.com", "mallory@example.com", 1)))
	if a.ID == "" || a.ID != again.ID {
		t.Fatalf("the same entry has IDs %q and %q", a.ID, again.ID)
	}
	if forged.ID == a.ID {
		t.Error("an entry with another body took the real entry's ID")
	}
}

// The same body from two agent tokens gives two sets of document IDs on
// /api/ingest, as on OTLP (ING-06).
func TestIngestBodyIDsDependOnToken(t *testing.T) {
	body := []byte(`{"message":"same"}`)
	b := &idBulk{}
	p := &Pipeline{Store: b, Now: func() time.Time { return now }}
	for _, tok := range []string{"tok-a", "tok-b"} {
		ctx := WithOrigin(context.Background(), Origin{Intake: IntakeAgent, TokenID: tok})
		res, err := p.IngestBody(ctx, "app", body)
		if err != nil || res.Indexed != 1 || res.Duplicates != 0 {
			t.Fatalf("%s: %+v %v", tok, res, err)
		}
	}
	if len(b.ids) != 2 || b.ids[0] == b.ids[1] {
		t.Errorf("ids = %q", b.ids)
	}
}

// A field typed as a number by its first value is reported, once, when
// another sender's text cannot be indexed under it (ING-07).
func TestFieldTypeClashIsReported(t *testing.T) {
	var b fieldBudget
	const ix, day = "sig-other-2026.10.11", "2026.10.11"
	b.limitTo(ix, day, "", "token:first", map[string]any{"foo": int64(1), "bar": "text"}, 1000, false, nil)
	b.limitTo(ix, day, "", "token:other", map[string]any{"foo": "12", "bar": int64(3)}, 1000, false, nil)
	if c, _ := b.takeClashes(); len(c) != 0 {
		t.Fatalf("values that fit were reported: %+v", c)
	}
	f := map[string]any{"foo": "not a number"}
	if n := b.limitTo(ix, day, "", "token:other", f, 1000, false, nil); n != 0 || f["foo"] == nil {
		t.Fatalf("the value was dropped (%d): %v", n, f)
	}
	b.limitTo(ix, day, "", "token:third", map[string]any{"foo": "again"}, 1000, false, nil)
	c, _ := b.takeClashes()
	if len(c) != 1 || c[0] != (TypeClash{Index: ix, Field: "foo", First: "token:first", Sender: "token:other"}) {
		t.Fatalf("clashes = %+v", c)
	}
}

// A record of many tiny values is rejected on its own before it is
// decoded (ING-08).
func TestOTLPJSONCapsValuesPerRecord(t *testing.T) {
	// {} is an AnyValue with nothing set: 3 bytes each.
	tiny := strings.TrimSuffix(strings.Repeat("{},", maxJSONRecordNodes), ",")
	body := []byte(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"arrayValue":{"values":[` + tiny +
		`]}}},{"body":{"stringValue":"fine"}}]}]}]}`)
	p := &Pipeline{Store: &fakeBulk{}, Now: func() time.Time { return now }}
	res, err := p.IngestOTLP(context.Background(), body, true)
	if err != nil || res.Rejected != 1 || res.Indexed != 1 || !strings.Contains(res.Errors[0].Reason, "values") {
		t.Fatalf("res %+v err %v", res, err)
	}
	if n := jsonNodes([]byte(`{"a":"x,{[","b":[1,2,{}]}`)); n != 6 {
		t.Errorf("jsonNodes = %d, want 6", n)
	}
}

// Azure and CloudTrail text bodies are checked for depth like the other
// text bodies (ING-09).
func TestTextBodiesCheckDepth(t *testing.T) {
	deep := strings.Repeat(`{"a":`, MaxDepth+5) + "1" + strings.Repeat("}", MaxDepth+5)
	azure := `{"records":[{"time":1,"category":1,"operationName":1,"tenantId":1,"properties":` + deep + `}]}`
	if AzureRecords([]byte(azure)) != nil {
		t.Error("a deeply nested Azure message was decoded")
	}
	if AzureRecords([]byte(azureMessage(2))) == nil {
		t.Error("a plain Azure message was not decoded")
	}
	trail := `{"eventVersion":"1.08","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"us-east-1","eventTime":"2026-10-11T11:00:00Z","requestParameters":` + deep + `}`
	if cloudTrailText(trail) != nil {
		t.Error("a deeply nested CloudTrail record was decoded")
	}
}

// Events sent with a computer's own key name the computer, and events
// whose host is not the computer that sent them are marked (ING-03).
func TestHostMismatchMarked(t *testing.T) {
	// dc-01 and dc02.corp.example have keys; so does web-01.corp.example,
	// a computer apart from web-01.
	exact := map[string]bool{"dc-01": true, "dc02.corp.example": true, "web-01.corp.example": true}
	enrolled := Enrolled{
		Exact: func(h string) bool { return exact[h] },
		Short: func(h string) bool { return h == "dc02" || h == "web-01" },
	}
	key := Origin{TokenName: "Line", Host: "web-01"}
	fqdnKey := Origin{TokenName: "Line", Host: "dc02.corp.example"}
	token := Origin{TokenName: "Line"}
	for _, tc := range []struct {
		name string
		o    Origin
		f    map[string]any
		want string
	}{
		{"key, own host", key, map[string]any{"host": "WEB-01"}, "Line @ web-01"},
		{"key, own host, trailing dot and port", key, map[string]any{"host": "web-01.:22"}, "Line @ web-01"},
		{"key, own FQDN", key, map[string]any{"host": "web-01.lab.example"}, "Line @ web-01"},
		{"key, FQDN of another computer", key, map[string]any{"host": "web-01.corp.example"}, "Line @ web-01" + HostMismatch},
		{"key, no host", key, map[string]any{}, "Line @ web-01"},
		{"key, other host", key, map[string]any{"host": "dc-01"}, "Line @ web-01" + HostMismatch},
		{"key, prefix of another name", key, map[string]any{"host": "web-01x"}, "Line @ web-01" + HostMismatch},
		{"key, zero-width space", key, map[string]any{"host": "web-01​"}, "Line @ web-01" + HostMismatch},
		{"key, control character", key, map[string]any{"host": "web-01\x00"}, "Line @ web-01" + HostMismatch},
		{"key, other dvc", key, map[string]any{"host": "web-01", "dvc": "dc-01"}, "Line @ web-01" + HostMismatch},
		{"key, dvc address", key, map[string]any{"host": "web-01", "dvc": "10.0.0.9"}, "Line @ web-01"},
		{"key, other Computer", key, map[string]any{"Computer": "dc-01.corp.example"}, "Line @ web-01" + HostMismatch},
		{"key, dest with a host", key, map[string]any{"host": "web-01", "dest": "dc-01"}, "Line @ web-01"},
		{"key, dest without a host", key, map[string]any{"dest": "dc-01"}, "Line @ web-01" + HostMismatch},
		{"FQDN key, short name", fqdnKey, map[string]any{"host": "dc02"}, "Line @ dc02.corp.example"},
		{"FQDN key, trailing dot", fqdnKey, map[string]any{"host": "DC02.corp.example."}, "Line @ dc02.corp.example"},
		{"FQDN key, other domain", fqdnKey, map[string]any{"host": "dc02.evil"}, "Line @ dc02.corp.example" + HostMismatch},
		{"token, enrolled host", token, map[string]any{"host": "dc-01.corp.example"}, "Line" + HostMismatch},
		{"token, short name of an enrolled FQDN", token, map[string]any{"host": "dc02"}, "Line" + HostMismatch},
		{"token, enrolled FQDN with a trailing dot", token, map[string]any{"host": "dc02.corp.example."}, "Line" + HostMismatch},
		{"token, enrolled host with a port", token, map[string]any{"host": "dc-01:22"}, "Line" + HostMismatch},
		{"token, enrolled host with a zero-width space", token, map[string]any{"host": "dc-01​"}, "Line" + HostMismatch},
		{"token, other host with a zero-width space", token, map[string]any{"host": "web-02​"}, "Line" + HostMismatch},
		{"token, enrolled dvc", token, map[string]any{"dvc": "dc-01"}, "Line" + HostMismatch},
		{"token, enrolled dest without a host", token, map[string]any{"dest": "DC-01"}, "Line" + HostMismatch},
		{"token, enrolled dest with a host", token, map[string]any{"host": "fw-01", "dest": "dc-01"}, "Line"},
		{"token, other host", token, map[string]any{"host": "web-02"}, "Line"},
	} {
		tc.o.stamp(tc.f)
		tc.o.stampHost(tc.f, enrolled)
		if tc.f[TokenField] != tc.want {
			t.Errorf("%s: %s = %v, want %q", tc.name, TokenField, tc.f[TokenField], tc.want)
		}
	}

	// Without a way to tell enrolled computers, only a key's own name is
	// checked.
	f := map[string]any{"host": "dc-01"}
	token.stamp(f)
	token.stampHost(f, Enrolled{})
	if f[TokenField] != "Line" {
		t.Errorf("no enrolled check: %v", f[TokenField])
	}

	// Through the pipeline, with the check from the request's context.
	fb := &fakeBulk{}
	p := &Pipeline{Store: fb, Now: func() time.Time { return now }}
	ctx := WithEnrolled(WithOrigin(context.Background(), Origin{Intake: IntakeAgent, TokenID: "t1", TokenName: "Line"}), enrolled)
	if _, err := p.IngestBody(ctx, "app", []byte(`{"host":"dc-01","message":"x"}`+"\n"+`{"host":"web-02","message":"y"}`)); err != nil {
		t.Fatal(err)
	}
	if len(fb.docs) != 2 || fb.docs[0].Doc[TokenField] != "Line"+HostMismatch || fb.docs[1].Doc[TokenField] != "Line" {
		t.Fatalf("docs = %+v", fb.docs)
	}
}

// Values that do not fit a type Signalith pinned are counted and the
// clash names the pin, not a sender, from the first such value (ING-07).
func TestPinnedTypeClashIsCounted(t *testing.T) {
	const ix, day = "sig-other-2026.10.11", "2026.10.11"
	b := fieldBudget{pins: func(index string) map[string]byte {
		if index == ix {
			return map[string]byte{"svc.ms": kindNumber}
		}
		return nil
	}}
	for range 3 {
		f := map[string]any{"svc.ms": "slow"}
		b.limitTo(ix, day, "", "token:first", f, 1000, false, nil)
		if f["svc.ms"] != "slow" {
			t.Fatalf("the value was dropped: %v", f)
		}
	}
	b.limitTo(ix, day, "", "token:first", map[string]any{"svc.ms": 12.5}, 1000, false, nil)
	// "svc" is an object there: a value "app" cannot take its place.
	f := map[string]any{"svc": "x"}
	b.limitTo(ix, day, "", "token:first", f, 1000, false, nil)
	if _, ok := f["svc"]; ok {
		t.Errorf("a value over the pinned object was kept: %v", f)
	}
	c, n := b.takeClashes()
	if len(c) != 1 || c[0] != (TypeClash{Index: ix, Field: "svc.ms", First: PinnedBy, Sender: "token:first"}) || n != 3 {
		t.Fatalf("clashes = %+v, rejected %d", c, n)
	}
	if c, n := b.takeClashes(); len(c) != 0 || n != 0 {
		t.Errorf("taken twice: %+v %d", c, n)
	}
}

// Pins this server learns after an index's first events are still added:
// a text value sent first does not leave the index unpinned here.
func TestPinsReadAfterFirstEvents(t *testing.T) {
	const ix, day = "sig-other-2026.10.11", "2026.10.11"
	var pins map[string]byte
	b := fieldBudget{pins: func(string) map[string]byte { return pins }}
	b.limitTo(ix, day, "", "token:first", map[string]any{"xfer_ms": "slow"}, 1000, false, nil)
	pins = map[string]byte{"xfer_ms": kindNumber}
	b.limitTo(ix, day, "", "token:other", map[string]any{"xfer_ms": "slower"}, 1000, false, nil)
	c, n := b.takeClashes()
	if len(c) != 1 || c[0].First != PinnedBy || c[0].Sender != "token:other" || n != 1 {
		t.Fatalf("clashes = %+v, rejected %d", c, n)
	}
	// A true or false field refuses the event instead: not counted here.
	b.limitTo(ix, day, "", "token:first", map[string]any{"ok": true}, 1000, false, nil)
	b.limitTo(ix, day, "", "token:other", map[string]any{"ok": "maybe"}, 1000, false, nil)
	if _, n := b.takeClashes(); n != 0 {
		t.Errorf("a refused event counted as a value not indexed: %d", n)
	}
}
