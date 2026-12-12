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
	for range 2000 {
		var b strings.Builder
		for range rng.IntN(12) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		s := b.String()
		check(s)
		check(Row{s: s, "n": float64(-1.2345678901234567e-300), "i": int64(-1 << 62), "l": []any{s, nil, true}, "m": map[string]any{s: json.Number("12345")}})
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

// DATA-05: an answer from OpenSearch past maxStoreAnswer fails the search
// before it is built into rows, for background searches too.
func TestLargeStoreAnswerIsRefused(t *testing.T) {
	old := maxStoreAnswer
	maxStoreAnswer = 1 << 20
	t.Cleanup(func() { maxStoreAnswer = old })
	blob := strings.Repeat("A", 100_000)
	n := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"hits":{"total":{"value":%d,"relation":"eq"},"hits":[`, n)
		for i := range n {
			if i > 0 {
				io.WriteString(w, ",")
			}
			fmt.Fprintf(w, `{"_index":"signalith-other-2026.12.12","_id":"%d","_source":{"@timestamp":"2026-12-12T10:00:00Z","host":"h","message":"%s"}}`, i, blob)
		}
		io.WriteString(w, `]}}`)
	}))
	defer ts.Close()
	e := &Engine{Store: store.New(store.Config{URL: ts.URL})}
	q, err := query.Parse("* | sort host | head 5")
	if err != nil {
		t.Fatal(err)
	}
	n = 5
	if _, err := e.Execute(context.Background(), q); err != nil {
		t.Fatalf("a small answer: %v", err)
	}
	n = 20
	for _, ctx := range []context.Context{context.Background(), Background(context.Background())} {
		_, err := e.Execute(ctx, q)
		var qe *QueryError
		if !errors.As(err, &qe) || !strings.Contains(err.Error(), "MB one search may read") {
			t.Errorf("err = %v, want the answer cap", err)
		}
	}
}
