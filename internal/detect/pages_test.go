// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"fmt"
	"math/rand/v2"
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
	// shuffle orders events of the same time differently in each
	// search, as shard copies and segment merges may.
	shuffle bool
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
	if s.shuffle {
		r := rand.New(rand.NewPCG(uint64(s.searches), 7))
		for i := 0; i < len(docs); {
			j := i
			for j < len(docs) && docs[j]["@timestamp"] == docs[i]["@timestamp"] {
				j++
			}
			r.Shuffle(j-i, func(a, b int) { docs[i+a], docs[i+b] = docs[i+b], docs[i+a] })
			i = j
		}
	}
	from := 0
	switch n := body["from"].(type) {
	case int:
		from = n
	case float64:
		from = int(n)
	}
	hits := []any{}
	for i, d := range docs {
		if i < from {
			continue
		}
		if i >= from+size {
			break
		}
		hits = append(hits, map[string]any{"_index": "signalith-malware-x", "_id": fmt.Sprintf("%p", d), "_source": d})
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
				if len(a) > 8191 {
					// The index template keeps no keyword over
					// ignore_above: a term never matches it.
					return false
				}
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

	// A rule with no throttle fields pages through its events, and
	// says so when they are more than its searches reach.
	plain := *d
	plain.Throttle.Fields = nil
	st.searches = 0
	res = runPages(t, &plain, st, at)
	if !strings.Contains(res.Partial, "20 more times") || st.searches != 1+maxMorePages {
		t.Errorf("rule without throttle fields: %d searches, note %q", st.searches, res.Partial)
	}
	small := &pageStore{docs: st.docs[:301]}
	res = runPages(t, &plain, small, at)
	if res.Partial != "" || !raisedFor(res, "fileserver01") || small.searches != 4 {
		t.Errorf("rule without throttle fields over 301 events: %d searches, note %q", small.searches, res.Partial)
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
// allows is not sent; the run pages on instead.
func TestLeftOutGroupsStayInsideTheClauseLimit(t *testing.T) {
	d := *ransomware(t)
	d.Throttle.Fields = []string{"dest", "signature", "host", "action", "type", "category"}
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	st.docs = append(st.docs, ransomwareEvent(at.Add(-9*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
	for h := range 250 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-8*time.Minute+time.Duration(h)*time.Millisecond), fmt.Sprintf("kiosk-%03d", h), "Ransom:Test/Eicar"))
	}
	res := runPages(t, &d, st, at)
	// 251 hosts, one group each: every one is read, and the finding cap
	// leaves 151 unchecked, which the run says.
	if res.Results != len(st.docs) {
		t.Errorf("read %d of %d events", res.Results, len(st.docs))
	}
	if !strings.Contains(res.Partial, "151 more groups were not checked") {
		t.Errorf("note %q", res.Partial)
	}
}

// P-03: a throttle field OpenSearch stores lowercased (a wildcard field)
// cannot leave out one letter case of a value exactly, so the run pages
// past the group instead, and raises both.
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
	if !raisedFor(res, "ws01") || len(res.Findings) != 2 || res.Partial != "" || st.searches != 2 {
		t.Errorf("%d searches, %d findings, note %q", st.searches, len(res.Findings), res.Partial)
	}
	if !folded("dest.lc") || folded("dest") {
		t.Error("folded copies")
	}
}

// DATA-02 fix check F1: groups of one host cannot use up the run's
// finding cap before another host's first group, and a run the cap cut
// says which groups it left unchecked.
func TestFindingCapIsFairAcrossHosts(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	for _, sigs := range []int{100, 201} {
		st := &pageStore{}
		st.docs = append(st.docs, ransomwareEvent(at.Add(-4*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
		for i := range sigs {
			st.docs = append(st.docs, ransomwareEvent(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "kiosk-07", fmt.Sprintf("Ransom:Test/%03d", i)))
		}
		res := runPages(t, d, st, at)
		if !raisedFor(res, "fileserver01") {
			t.Errorf("%d signatures from one host: no finding for fileserver01 (findings %d, note %q)", sigs, len(res.Findings), res.Partial)
		}
		if !res.Capped || !strings.Contains(res.Partial, fmt.Sprintf("%d more groups were not checked, with dest kiosk-07", sigs+1-100)) {
			t.Errorf("%d signatures: capped %v, note %q", sigs, res.Capped, res.Partial)
		}
	}
}

// F2: a group whose value the index cannot match (a keyword longer than
// ignore_above) cannot be left out; the run pages past it.
func TestUnmatchableGroupIsPagedPast(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	st.docs = append(st.docs, ransomwareEvent(at.Add(-4*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
	long := strings.Repeat("x", 8192)
	for i := range 250 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "kiosk-07", long))
	}
	res := runPages(t, d, st, at)
	if !raisedFor(res, "fileserver01") || res.Partial != "" {
		t.Errorf("findings %d, note %q", len(res.Findings), res.Partial)
	}
	// F5: an overlapping page adds no row twice.
	if res.Results != len(st.docs) {
		t.Errorf("read %d rows of %d events", res.Results, len(st.docs))
	}
}

// F4: a row whose throttle field holds a list cannot be left out; the
// run goes on past it.
func TestListValuedGroupDoesNotEndTheRead(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	st.docs = append(st.docs, ransomwareEvent(at.Add(-4*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
	for i := range 100 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "kiosk-07", "Ransom:Test/Eicar"))
	}
	listed := ransomwareEvent(at.Add(-time.Minute), "x", "Ransom:Test/Eicar")
	listed["dest"] = []any{"a", "b"}
	st.docs = append(st.docs, listed)
	res := runPages(t, d, st, at)
	if !raisedFor(res, "fileserver01") || res.Partial != "" {
		t.Errorf("findings %d, note %q", len(res.Findings), res.Partial)
	}
}

// A name in a capped run's note cannot add lines to the audit log or an
// alert.
func TestCappedNoteNamesAreOneLine(t *testing.T) {
	if got := clip("a\nb\r\x1b[31mc\u2028d", 64); strings.ContainsAny(got, "\n\r\x1b\u2028") {
		t.Errorf("%q", got)
	}
	if got := clip(strings.Repeat("x", 100), 64); len([]rune(got)) != 65 {
		t.Errorf("%d runes", len([]rune(got)))
	}
}

// Fix check round 2, F1: when events of the same time come back in a
// different order from page to page, paging can read some twice and miss
// others. The run must never then say it read everything.
func TestPagingNeverEndsCompleteWithEventsUnread(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	ts := at.Add(-4 * time.Minute)
	long := strings.Repeat("x", 8192)
	for _, n := range []int{150, 600} {
		for seed := range 20 {
			st := &pageStore{shuffle: true, searches: seed * 1000}
			st.docs = append(st.docs, ransomwareEvent(ts, "fileserver01", "Ransom:Win32/LockBit"))
			for range n {
				// Identical events: only their IDs tell them apart.
				st.docs = append(st.docs, ransomwareEvent(ts, "kiosk-07", long))
			}
			res := runPages(t, d, st, at)
			if !raisedFor(res, "fileserver01") && res.Partial == "" {
				t.Errorf("%d events, seed %d: fileserver01 missed and the run looks complete (read %d)", n, seed, res.Results)
			}
		}
	}
}

// F2: a group that cannot be left out filling every page must not use up
// the search budget one new group at a time.
func TestUnmatchableFloodSwitchesToPaging(t *testing.T) {
	d := ransomware(t)
	at := time.Now().UTC().Truncate(time.Minute)
	st := &pageStore{}
	st.docs = append(st.docs, ransomwareEvent(at.Add(-9*time.Minute), "fileserver01", "Ransom:Win32/LockBit"))
	for i := range 21 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-8*time.Minute+time.Duration(i)*time.Millisecond), fmt.Sprintf("small-%02d", i), "Ransom:Test/Eicar"))
	}
	long := strings.Repeat("x", 8192)
	for i := range 99 {
		st.docs = append(st.docs, ransomwareEvent(at.Add(-3*time.Minute+time.Duration(i)*time.Millisecond), "kiosk-07", long))
	}
	res := runPages(t, d, st, at)
	if !raisedFor(res, "fileserver01") || res.Partial != "" || st.searches > 4 {
		t.Errorf("%d searches, findings %d, note %q", st.searches, len(res.Findings), res.Partial)
	}
}

// The cap is shared by host even when the rule's first throttle field is
// another one.
func TestFairFieldPrefersTheHost(t *testing.T) {
	for _, c := range []struct {
		fields []string
		want   string
	}{
		{[]string{"object", "dest"}, "dest"},
		{[]string{"src_user", "host", "process"}, "host"},
		{[]string{"cve"}, "cve"},
		{nil, "dest"},
	} {
		if got := fairField(&Detection{Throttle: Throttle{Fields: c.fields}}); got != c.want {
			t.Errorf("%v: %q", c.fields, got)
		}
	}
}
