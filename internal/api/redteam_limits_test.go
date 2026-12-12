// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jrsamsanchez/signalith/internal/endpoint"
	"github.com/jrsamsanchez/signalith/internal/notebooks"
)

// DATA-01: the osquery routes that carry results check the node key
// before they build the rest of the body. A body whose results could not
// even be built is answered as an unknown host, so nothing past the key
// was read into values.
func TestOsqueryKeyIsCheckedBeforeTheBody(t *testing.T) {
	ts, _ := newTestServerWith(t, func(s *Server) {
		s.Endpoints = endpoint.NewStore(endpoint.NewMemoryDocs(), "signalith")
	})
	for path, body := range map[string]string{
		"/api/osquery/distributed/write": `{"queries":{"a":"not rows"},"node_key":"nope"}`,
		"/api/osquery/log":               `{"data":{"not":"lines"},"node_key":"nope"}`,
	} {
		if code, out := do(t, ts, "POST", path, body, false); code != http.StatusUnauthorized || out["node_invalid"] != true {
			t.Errorf("%s: %d %v, want 401 node_invalid", path, code, out)
		}
	}
	// The same bodies from an enrolled host are refused as not valid.
	code, out := do(t, ts, "POST", "/api/osquery/enroll", fmt.Sprintf(enrollBody, "tok-0123456789abcdef"), false)
	key, _ := out["node_key"].(string)
	if code != http.StatusOK || key == "" {
		t.Fatalf("enroll: %d %v", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/osquery/distributed/write", `{"node_key":"`+key+`","queries":{"a":"not rows"}}`, false); code != http.StatusBadRequest {
		t.Errorf("write from a known host: %d %v, want 400", code, out)
	}
	if code, out := do(t, ts, "POST", "/api/osquery/log", `{"node_key":"`+key+`","log_type":"result","data":[]}`, false); code != http.StatusOK {
		t.Errorf("empty log: %d %v, want 200", code, out)
	}
}

// osqueryKey reads only the key, wherever it is in the body.
func TestOsqueryKey(t *testing.T) {
	for body, want := range map[string]string{
		`{"node_key":"k1","queries":{}}`:                "k1",
		`{"queries":{"a":[{"x":"y"}]},"node_key":"k2"}`: "k2",
		`{"data":[1,2,3]}`:                              "",
	} {
		if got, err := osqueryKey([]byte(body)); err != nil || got != want {
			t.Errorf("osqueryKey(%s) = %q, %v; want %q", body, got, err, want)
		}
	}
	if _, err := osqueryKey([]byte(`{"node_key":`)); err == nil {
		t.Error("a body cut short gave a key")
	}
}

// The results of a known host are built only up to the limits.
func TestOsqueryDecodeLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"node_key":"k","queries":{`)
	for i := range osqueryMaxIDs + 5 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"q%d":[]`, i)
	}
	b.WriteString(`,"big":[`)
	for i := range endpoint.MaxResultRows + 10 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"a":"1"}`)
	}
	b.WriteString(`]},"statuses":{"q1":0,"other":2},"messages":{"q1":"m"}}`)
	req, err := decodeOsqueryWrite([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Queries) != osqueryMaxIDs || req.Queries["big"] != nil {
		t.Errorf("kept %d answers (big kept: %v), want %d", len(req.Queries), req.Queries["big"] != nil, osqueryMaxIDs)
	}
	b.Reset()
	b.WriteString(`{"queries":{`)
	for i := range osqueryMaxRows/endpoint.MaxResultRows + 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"q%d":[%s]`, i, strings.TrimSuffix(strings.Repeat(`{"a":"1"},`, endpoint.MaxResultRows), ","))
	}
	b.WriteString(`}}`)
	many, err := decodeOsqueryWrite([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, rows := range many.Queries {
		total += len(rows)
	}
	if total != osqueryMaxRows || len(many.Cut) == 0 {
		t.Errorf("kept %d rows in all, want %d; cut answers %v", total, osqueryMaxRows, many.Cut)
	}
	if _, ok := req.Statuses["other"]; ok || req.Statuses["q1"] != "0" || req.Messages["q1"] != "m" {
		t.Errorf("statuses %v messages %v", req.Statuses, req.Messages)
	}

	b.Reset()
	b.WriteString(`{"queries":{"a":[`)
	for i := range endpoint.MaxResultRows + 10 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{`)
		if i == 0 {
			for c := range osqueryMaxColumns + 3 {
				fmt.Fprintf(&b, `"c%d":"v",`, c)
			}
		}
		b.WriteString(`"x":"y"}`)
	}
	b.WriteString(`]}}`)
	if req, err = decodeOsqueryWrite([]byte(b.String())); err != nil {
		t.Fatal(err)
	}
	if !req.Cut["a"] {
		t.Error("the cut answer is not marked")
	}
	if rows := req.Queries["a"]; len(rows) != endpoint.MaxResultRows || len(rows[0]) != osqueryMaxColumns {
		t.Errorf("kept %d rows, first with %d columns; want %d and %d", len(rows), len(rows[0]), endpoint.MaxResultRows, osqueryMaxColumns)
	}

	lines := `{"log_type":"result","data":[` + strings.TrimSuffix(strings.Repeat(`1,`, osqueryMaxLines+1), ",") + `]}`
	if _, err := decodeOsqueryLog([]byte(lines)); !errors.Is(err, errOsqueryTooBig) {
		t.Errorf("too many log lines: %v", err)
	}
	if l, err := decodeOsqueryLog([]byte(`{"node_key":"k","log_type":"status","data":null,"x":[1]}`)); err != nil || l.LogType != "status" || l.Data != nil {
		t.Errorf("null data: %+v %v", l, err)
	}
}

// The DATA-03 search: one row whose 120 fields share one value of
// control characters, which JSON writes six times as long. It is refused
// before anything is written.
func data03Query(fields int) string {
	var b strings.Builder
	fmt.Fprintf(&b, `| makeresults count=1 | eval s="%s" | eval b=`, strings.Repeat("\x01", 20000))
	for i := range 50 {
		if i > 0 {
			b.WriteString(" . ")
		}
		b.WriteString("s")
	}
	b.WriteString(" | eval ")
	for i := range fields {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "f%d=b", i)
	}
	b.WriteString(" | fields - s, b")
	return b.String()
}

func TestOneLargeRowIsRefused(t *testing.T) {
	ts, _ := newSensorServer(t)
	body, _ := json.Marshal(map[string]any{"query": data03Query(120), "earliest": "-1h"})
	code, out, raw := call(t, ts, "POST", "/api/search", string(body), "vera", "role-password-long", nil)
	if msg, _ := out["error"].(string); code != http.StatusBadRequest || !strings.Contains(msg, "MB a row may") {
		t.Errorf("search = %d %.200s, want 400 naming the row cap", code, raw)
	}
	body, _ = json.Marshal(map[string]any{"range": "1h", "panel": map[string]any{"title": "x", "query": data03Query(120), "viz": "table"}})
	code, out, raw = call(t, ts, "POST", "/api/panels/run", string(body), "vera", "role-password-long", nil)
	res, _ := out["result"].(map[string]any)
	if msg, _ := res["error"].(string); code != http.StatusOK || !strings.Contains(msg, "MB a row may") || res["result"] != nil {
		t.Errorf("panel = %d %.300s, want an error and no rows", code, raw[max(0, len(raw)-400):])
	}
}

// DATA-04: the search that names 1,000 columns 64 KB each. A panel, a
// dashboard and a notebook answer with an error instead of the columns.
const data04Query = `| makeresults count=1000 | streamstats count as c | eval s=printf("%1000s","a") | eval b=s . s | eval b=b . b | eval b=b . b | eval b=b . b | eval b=b . b | eval b=b . b | eval n=b . c | eval v=1 | xyseries _time n v`

func TestLongColumnNamesAreRefused(t *testing.T) {
	ts, _ := newSensorServer(t)
	body, _ := json.Marshal(map[string]any{"range": "1h", "panel": map[string]any{"title": "x", "query": data04Query, "viz": "table"}})
	code, _, raw := call(t, ts, "POST", "/api/panels/run", string(body), "vera", "role-password-long", nil)
	if code != http.StatusOK || len(raw) > 64<<10 || !strings.Contains(raw, "field name") {
		t.Errorf("panel = %d, %d bytes %.300s; want a short error naming the field name", code, len(raw), raw)
	}

	panels := []map[string]any{}
	for i := range 4 {
		panels = append(panels, map[string]any{"title": fmt.Sprint("p", i), "query": data04Query, "viz": "table"})
	}
	body, _ = json.Marshal(map[string]any{"id": "data-04", "title": "x", "time_range": "24h", "panels": panels})
	if code, _, raw := call(t, ts, "POST", "/api/dashboards", string(body), "andy", "role-password-long", nil); code/100 != 2 {
		t.Fatalf("create dashboard: %d %.300s", code, raw)
	}
	code, _, raw = call(t, ts, "POST", "/api/dashboards/data-04/run", `{}`, "vera", "role-password-long", nil)
	if code != http.StatusOK || len(raw) > 64<<10 {
		t.Errorf("dashboard = %d, %d bytes, want a short answer", code, len(raw))
	}
}

func TestNotebookKeepsNoLongColumns(t *testing.T) {
	ts, _ := newNotebookServer(t)
	body, _ := json.Marshal(map[string]any{"title": "x", "time_range": "24h", "cells": []map[string]any{{"kind": "search", "title": "c", "query": data04Query}}})
	code, out, _, raw := nb(t, ts, "andy", "POST", "/api/notebooks", string(body), "")
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("create %d %.300s", code, raw)
	}
	n := notebookOf(t, out)
	code, _, _, raw = nb(t, ts, "andy", "POST", "/api/notebooks/"+n.ID+"/run", `{}`, "")
	if code != http.StatusOK || len(raw) > notebooks.MaxResultBytes || !strings.Contains(raw, "field name") {
		t.Errorf("run = %d, %d bytes %.300s; want a short error", code, len(raw), raw)
	}
}

// DATA-06: a deeply nested search is refused at once by every route that
// reads one; DATA-07: those routes have a rate of their own.
func TestNestedSearchIsRefusedQuickly(t *testing.T) {
	ts, _ := newSensorServer(t)
	body, _ := json.Marshal(map[string]any{"query": strings.Repeat("NOT ", 2000) + "a=1"})
	for _, route := range []string{"/api/parse", "/api/explain", "/api/search"} {
		code, out, raw := call(t, ts, "POST", route, string(body), "vera", "role-password-long", nil)
		if msg, _ := out["error"].(string); code != http.StatusBadRequest || !strings.Contains(msg, "nest") {
			t.Errorf("%s = %d %.200s, want 400 about nesting", route, code, raw)
		}
	}
}

func TestParseRoutesAreRateLimited(t *testing.T) {
	ts, _ := newSensorServer(t)
	body := `{"query":"a=1"}`
	for i := range searchBurst {
		if code, _, raw := call(t, ts, "POST", "/api/parse", body, "vera", "role-password-long", nil); code != http.StatusOK {
			t.Fatalf("parse %d = %d %.200s", i+1, code, raw)
		}
	}
	if code, out, _ := call(t, ts, "POST", "/api/explain", body, "vera", "role-password-long", nil); code != http.StatusTooManyRequests || out["code"] != "search_rate" {
		t.Errorf("explain past the rate = %d %v, want 429", code, out)
	}
	// Searches have their own rate.
	if code, _, raw := call(t, ts, "POST", "/api/search", `{"query":"| makeresults"}`, "vera", "role-password-long", nil); code != http.StatusOK {
		t.Errorf("search = %d %.200s", code, raw)
	}
}
