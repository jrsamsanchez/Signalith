// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// JSONSize is never less than what encoding/json writes, with or without
// HTML escaping, for every kind of value a row holds.
func TestJSONSizeIsAnUpperBound(t *testing.T) {
	pieces := []string{"a", "é", "\x00", "\x01", "\x1f", "\n", "\t", "\"", "\\", "<", ">", "&", " ", " ", "\xff", "\xe2\x80", "😀", " "}
	rng := rand.New(rand.NewPCG(1, 2))
	check := func(v any) {
		t.Helper()
		for _, html := range []bool{true, false} {
			var b strings.Builder
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(html)
			if err := enc.Encode(v); err != nil {
				t.Fatal(err)
			}
			if got, want := JSONSize(v), b.Len()-1; got < want {
				t.Errorf("JSONSize(%q) = %d, JSON takes %d", v, got, want)
			}
		}
	}
	check([]any(nil))
	check(Row(nil))
	for range 2000 {
		var b strings.Builder
		for range rng.IntN(12) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		s := b.String()
		check(s)
		check(Row{s: s, "n": float64(-1.2345678901234567e-300), "i": int64(-1 << 62), "l": []any{s, nil, true}, "m": map[string]any{s: json.Number("12345")}})
		// Typed nils are written as null.
		check(Row{s: []any(nil), "b": []string(nil), "c": map[string]any(nil), "d": []any{[]any(nil), Row(nil)}})
	}
}

// DATA-03: one row whose fields share one value is measured as written
// out, escapes included, and refused past MaxRowBytes.
func TestOneLargeRowIsRefused(t *testing.T) {
	e := &Engine{}
	src := `| makeresults | eval s="` + strings.Repeat("\x01", 20000) + `" | eval b=` + strings.TrimSuffix(strings.Repeat("s . ", 50), " . ") + ` | eval f1=b, f2=b, f3=b, f4=b, f5=b, f6=b, f7=b, f8=b, f9=b, f10=b`
	_, err := e.Run(context.Background(), src)
	var qe *QueryError
	if !errors.As(err, &qe) || !strings.Contains(err.Error(), "MB a row may") {
		t.Fatalf("err = %v, want the row cap", err)
	}
	// Plain text of the same length is under the cap.
	if _, err := e.Run(context.Background(), strings.ReplaceAll(src, "\x01", "a")); err != nil {
		t.Errorf("10 MB of plain text in 10 fields: %v", err)
	}
}

// DATA-04: field and column names past MaxFieldNameBytes are refused,
// and columns count toward the result cap.
func TestLongFieldNamesAreRefused(t *testing.T) {
	e := &Engine{}
	long := `| makeresults count=3 | streamstats count as c | eval s=printf("%1000s", "a") | eval n=s . s . c | eval v=1 | xyseries _time n v`
	if _, err := e.Run(context.Background(), long); err == nil || !strings.Contains(err.Error(), "field name") {
		t.Errorf("err = %v, want the field name cap", err)
	}
	short := `| makeresults count=3 | streamstats count as c | eval n=printf("%1000s", "a") . c | eval v=1 | xyseries _time n v`
	if _, err := e.Run(context.Background(), short); err != nil {
		t.Errorf("names under the cap: %v", err)
	}
	cols := make([]string, 0, MaxResultBytes/MaxFieldNameBytes+1)
	name := strings.Repeat("c", MaxFieldNameBytes-2)
	for range cap(cols) {
		cols = append(cols, name)
	}
	if err := checkResultSize(&Result{Columns: cols}); err == nil {
		t.Error("columns past MaxResultBytes were let through")
	}
}

// fakeEvents is an OpenSearch that holds n events of 100 KB and answers
// each search with as many of them as it asks for.
func fakeEvents(t *testing.T, n *int) *store.Client {
	blob := strings.Repeat("A", 100_000)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Size *int `json:"size"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		k := *n
		if body.Size != nil {
			k = min(k, *body.Size)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"hits":{"total":{"value":%d,"relation":"eq"},"hits":[`, *n)
		for i := range k {
			if i > 0 {
				io.WriteString(w, ",")
			}
			fmt.Fprintf(w, `{"_index":"signalith-other-2026.12.12","_id":"%d","_source":{"@timestamp":"2026-12-12T10:00:00Z","host":"h%d","message":"%s"}}`, i, i, blob)
		}
		io.WriteString(w, `]}}`)
	}))
	t.Cleanup(ts.Close)
	return store.New(store.Config{URL: ts.URL})
}

func smallBudgets(t *testing.T) {
	oldAnswer, oldRequest, oldPool := maxStoreAnswer, maxRequestAnswers, answersInFlight
	maxStoreAnswer, maxRequestAnswers, answersInFlight = 1<<20, 3<<20, &answerPool{size: 8 << 20}
	t.Cleanup(func() { maxStoreAnswer, maxRequestAnswers, answersInFlight = oldAnswer, oldRequest, oldPool })
}

// DATA-05: an event search whose answer is larger than one search may
// read reads fewer, the newest, events instead of failing, for a user and
// for a detection alike, and says its result is not whole.
func TestLargeEventsAreReadFewer(t *testing.T) {
	smallBudgets(t)
	n := 5
	e := &Engine{Store: fakeEvents(t, &n)}
	q, err := query.Parse("* | sort host | head 5")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := e.Execute(context.Background(), q); err != nil || res.Truncated {
		t.Fatalf("a small answer: %v, truncated %v", err, res != nil && res.Truncated)
	}
	n = 40 // 4 MB
	for _, ctx := range []context.Context{context.Background(), Background(context.Background())} {
		res, err := e.Execute(ctx, q)
		if err != nil {
			t.Fatalf("40 large events: %v", err)
		}
		if !res.Truncated || res.Matched != 40 || len(res.Rows) == 0 {
			t.Errorf("truncated %v, matched %d, rows %d", res.Truncated, res.Matched, len(res.Rows))
		}
	}
	if answersInFlight.inUse() != 0 {
		t.Errorf("%d bytes still held of the server's budget", answersInFlight.inUse())
	}
}

// DATA-05: every answer a search reads, its subsearches' included, draws
// from one budget for the request.
func TestSubsearchesShareTheRequestBudget(t *testing.T) {
	smallBudgets(t)
	n := 9 // 900 KB per answer
	e := &Engine{Store: fakeEvents(t, &n)}
	src := "* | sort host" + strings.Repeat(" | append [search * | sort host]", 8) + " | stats count"
	ctx, done := WithRequestBudget(context.Background())
	_, err := e.Run(ctx, src)
	b := requestBudgetFrom(ctx)
	if held := b.held.Load(); held > maxRequestAnswers {
		t.Errorf("the search read %d bytes, past the request's %d", held, maxRequestAnswers)
	}
	if err == nil && b.left.Load() > 0 {
		t.Errorf("nine 900 KB answers fit a 3 MB budget: %d left", b.left.Load())
	}
	if answersInFlight.inUse() != b.held.Load() {
		t.Errorf("server budget holds %d, the request %d", answersInFlight.inUse(), b.held.Load())
	}
	done()
	if answersInFlight.inUse() != 0 {
		t.Errorf("%d bytes still held after the request", answersInFlight.inUse())
	}
}

// The server's budget makes a search wait its turn, then fail busy.
func TestAnswerPoolWaits(t *testing.T) {
	p := &answerPool{size: 10}
	ctx := context.Background()
	if err := p.reserve(ctx, 8, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.reserve(ctx, 5, 50*time.Millisecond); !errors.Is(err, ErrBusy) {
		t.Errorf("over the pool: %v, want ErrBusy", err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		p.release(8)
	}()
	if err := p.reserve(ctx, 5, time.Second); err != nil {
		t.Errorf("after a release: %v", err)
	}
}
