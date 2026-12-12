// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/search"
)

// pageStore answers an events search as OpenSearch does: the newest
// "size" documents that match, with the true total. It reads the bool,
// term, exists and match_all clauses a detection's search and its
// further searches use, and takes any other clause as matching.
type pageStore struct {
	docs     []map[string]any
	searches int
}

func (s *pageStore) Search(_ context.Context, _ string, body map[string]any) (map[string]any, error) {
	s.searches++
	if _, aggs := body["aggs"]; aggs {
		return map[string]any{"hits": map[string]any{"total": map[string]any{"value": 0}, "hits": []any{}}, "aggregations": map[string]any{}}, nil
	}
	size := 10
	switch n := body["size"].(type) {
	case int:
		size = n
	case float64:
		size = int(n)
	}
	var docs []map[string]any
	for _, d := range s.docs {
		if dslMatch(body["query"], d) {
			docs = append(docs, d)
		}
	}
	sort.SliceStable(docs, func(i, j int) bool { return docs[i]["@timestamp"].(string) > docs[j]["@timestamp"].(string) })
	hits := []any{}
	for i, d := range docs {
		if i >= size {
			break
		}
		hits = append(hits, map[string]any{"_index": "signalith-malware-x", "_source": d})
	}
	return map[string]any{"hits": map[string]any{"total": map[string]any{"value": float64(len(docs)), "relation": "eq"}, "hits": hits}}, nil
}

func dslMatch(q any, doc map[string]any) bool {
	m, ok := q.(map[string]any)
	if !ok {
		return true
	}
	for kind, v := range m {
		switch kind {
		case "bool":
			b, _ := v.(map[string]any)
			for _, c := range dslList(b["filter"]) {
				if !dslMatch(c, doc) {
					return false
				}
			}
			for _, c := range dslList(b["must"]) {
				if !dslMatch(c, doc) {
					return false
				}
			}
			for _, c := range dslList(b["must_not"]) {
				if dslMatch(c, doc) {
					return false
				}
			}
			if should := dslList(b["should"]); len(should) > 0 {
				any := false
				for _, c := range should {
					any = any || dslMatch(c, doc)
				}
				if !any {
					return false
				}
			}
		case "term":
			for f, spec := range v.(map[string]any) {
				want, ci := spec, false
				if sm, ok := spec.(map[string]any); ok {
					want = sm["value"]
					ci, _ = sm["case_insensitive"].(bool)
				}
				got, ok := doc[f]
				if !ok {
					return false
				}
				a, b := fmt.Sprint(got), fmt.Sprint(want)
				if ci {
					a, b = strings.ToLower(a), strings.ToLower(b)
				}
				if a != b {
					return false
				}
			}
		case "exists":
			f, _ := v.(map[string]any)["field"].(string)
			if doc[f] == nil {
				return false
			}
		case "match_none":
			return false
		}
	}
	return true
}

func dslList(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case nil:
		return nil
	case map[string]any:
		return []any{x}
	}
	return nil
}

func ransomware(t *testing.T) *Detection {
	t.Helper()
	bs, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bs {
		if b.ID == "malware-ransomware" {
			return b
		}
	}
	t.Fatal("no malware-ransomware detection")
	return nil
}

func ransomwareEvent(at time.Time, host, sig string) map[string]any {
	return map[string]any{"@timestamp": at.UTC().Format(time.RFC3339Nano), "datamodel": "Malware", "type": "threat", "category": "ransomware",
		"dest": host, "host": host, "signature": sig, "action": "detected"}
}

func runPages(t *testing.T, d *Detection, st *pageStore, at time.Time) *RunResult {
	t.Helper()
	lib, _, err := NewLibrary(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newTestScheduler(lib, &search.Engine{Store: st}, &fakeClock{t: at})
	res, err := s.RunAt(context.Background(), d, at)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func raisedFor(res *RunResult, host string) bool {
	for _, f := range res.Findings {
		if strings.Contains(f.Title, host) {
			return true
		}
	}
	return false
}

// DATA-02: many newer events of one host must not push another host's
// event off the page an event detection reads, and the run must not stop
// at that page silently.
func TestEventDetectionReadsPastOneGroupsFlood(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	for _, flood := range []int{0, 100, 1000} {
		st := &pageStore{}
		st.docs = append(st.docs, ransomwareEvent(at.Add(-4*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
		for i := range flood {
			st.docs = append(st.docs, ransomwareEvent(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "kiosk-07", "Ransom:Test/Eicar"))
		}
		res := runPages(t, d, st, at)
		if !raisedFor(res, "fileserver01") {
			t.Errorf("flood of %d: no finding for fileserver01 (findings %d, rows %d)", flood, len(res.Findings), res.Results)
		}
		if flood > 0 && !raisedFor(res, "kiosk-07") {
			t.Errorf("flood of %d: no finding for kiosk-07", flood)
		}
		if res.Partial != "" {
			t.Errorf("flood of %d: every match was read, but the run says %q", flood, res.Partial)
		}
		if flood > 0 && st.searches > 3 {
			t.Errorf("flood of %d from one host took %d searches", flood, st.searches)
		}
	}
}

// When even further searches cannot reach every group, the run says so:
// the note marks it partial, which the rule's health and the audit log
// show.
func TestEventDetectionSaysWhenMatchesWereLeftUnread(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	st.docs = append(st.docs, ransomwareEvent(at.Add(-9*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
	// More hosts than the further searches reach, each with a full page
	// of events newer than the last.
	hosts := maxMorePages + 2
	for h := range hosts {
		for i := range 100 {
			ts := at.Add(-8*time.Minute + time.Duration(h)*time.Second + time.Duration(i)*time.Millisecond)
			st.docs = append(st.docs, ransomwareEvent(ts, fmt.Sprintf("kiosk-%02d", h), "Ransom:Test/Eicar"))
		}
	}
	res := runPages(t, d, st, at)
	if res.Partial == "" || !strings.Contains(res.Partial, fmt.Sprintf("matched %d events", len(st.docs))) {
		t.Errorf("matches were left unread, but the run's note is %q", res.Partial)
	}
	if st.searches != 1+maxMorePages {
		t.Errorf("%d searches, want %d", st.searches, 1+maxMorePages)
	}

	// A rule with no throttle fields cannot leave a group out: it says
	// at once that it read only the newest page.
	plain := *d
	plain.Throttle.Fields = nil
	st.searches = 0
	res = runPages(t, &plain, st, at)
	if !strings.Contains(res.Partial, "throttle fields") || st.searches != 1 {
		t.Errorf("rule without throttle fields: %d searches, note %q", st.searches, res.Partial)
	}
}

// A host name a sender chooses is taken as it is when it is left out:
// a name of "*" leaves out only itself, not every host.
func TestLeftOutGroupsAreExact(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	st.docs = append(st.docs, ransomwareEvent(at.Add(-4*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
	for i := range 100 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "*", "*"))
	}
	if res := runPages(t, d, st, at); !raisedFor(res, "fileserver01") {
		t.Errorf("a group named * hid fileserver01 (findings %d, note %q)", len(res.Findings), res.Partial)
	}
}

// P-01: a group left out is never more than the group: a flood from
// "KIOSK-07" must not hide an event of "kiosk-07", which raises its own
// finding.
func TestLeftOutGroupsKeepLetterCase(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	st.docs = append(st.docs, ransomwareEvent(at.Add(-4*time.Minute), "kiosk-07", "Ransom:Test/Eicar"))
	for i := range 1000 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "KIOSK-07", "Ransom:Test/Eicar"))
	}
	res := runPages(t, d, st, at)
	if res.Partial == "" && (!raisedFor(res, "kiosk-07") || !raisedFor(res, "KIOSK-07")) {
		t.Errorf("a group differing in case was left out silently (findings %d)", len(res.Findings))
	}
	if !raisedFor(res, "kiosk-07") {
		t.Errorf("no finding for kiosk-07 under a flood from KIOSK-07 (note %q)", res.Partial)
	}
}

// P-02: a further search that would take more clauses than OpenSearch
// allows is not sent; the run says why.
func TestLeftOutGroupsStayInsideTheClauseLimit(t *testing.T) {
	d := *ransomware(t)
	d.Throttle.Fields = []string{"dest", "signature", "host", "action", "type", "category"}
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	for h := range 250 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-8*time.Minute+time.Duration(h)*time.Millisecond), fmt.Sprintf("kiosk-%03d", h), "Ransom:Test/Eicar"))
	}
	res := runPages(t, &d, st, at)
	if !strings.Contains(res.Partial, "clauses") {
		t.Errorf("note %q", res.Partial)
	}
}

// P-03: a throttle field OpenSearch stores lowercased (a wildcard field)
// cannot leave out one letter case of a value, so the run says it could
// not read past the group rather than ending complete.
func TestFoldedThrottleFieldsAreNotLeftOut(t *testing.T) {
	d := *ransomware(t)
	d.Throttle.Fields = []string{"dest", "script_block_text"}
	if typ, _ := ingest.FieldType("script_block_text"); typ != "wildcard" {
		t.Fatalf("script_block_text is %q, the test needs a wildcard field", typ)
	}
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	ev := func(ts time.Time, cmd string) map[string]any {
		e := ransomwareEvent(ts, "ws01", "Ransom:Test/Eicar")
		e["script_block_text"] = cmd
		return e
	}
	st.docs = append(st.docs, ev(at.Add(-4*time.Minute), "cmd.exe /c x"))
	for i := range 100 {
		st.docs = append(st.docs, ev(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "CMD.EXE /C X"))
	}
	res := runPages(t, &d, st, at)
	if !strings.Contains(res.Partial, "letter case") || st.searches != 1 {
		t.Errorf("%d searches, note %q", st.searches, res.Partial)
	}
	if !folded("dest.lc") || folded("dest") {
		t.Error("folded copies")
	}
}
