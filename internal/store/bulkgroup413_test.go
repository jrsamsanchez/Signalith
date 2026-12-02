// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// smallOpenSearch is a fake OpenSearch that refuses, with 413 and no body
// as OpenSearch does, every _bulk request over limit bytes, and stores
// the documents of the others by their "n" field.
type smallOpenSearch struct {
	limit     int
	sayLimit  bool // answer _nodes/http with the limit
	mu        sync.Mutex
	stored    map[int]int // n -> times stored
	tooLarge  atomic.Int32
	largest   atomic.Int64
	nodesAsks atomic.Int32
}

func (o *smallOpenSearch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/_nodes/http") {
		o.nodesAsks.Add(1)
		if !o.sayLimit {
			http.Error(w, `{"error":{"type":"security_exception","reason":"no permissions"}}`, http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"nodes":{"a":{"http":{"max_content_length_in_bytes":%d}},"b":{"http":{"max_content_length_in_bytes":%d}}}}`, o.limit, 10*o.limit)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if len(body) > o.limit {
		o.tooLarge.Add(1)
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if int64(len(body)) > o.largest.Load() {
		o.largest.Store(int64(len(body)))
	}
	var items []string
	dec := json.NewDecoder(bytes.NewReader(body))
	o.mu.Lock()
	for {
		var meta, doc map[string]any
		if dec.Decode(&meta) != nil || dec.Decode(&doc) != nil {
			break
		}
		o.stored[int(doc["n"].(float64))]++
		items = append(items, `{"create":{"_index":"i","status":201}}`)
	}
	o.mu.Unlock()
	fmt.Fprintf(w, `{"errors":false,"items":[%s]}`, strings.Join(items, ","))
}

func paddedDocs(first, n, pad int) []IndexedDoc {
	docs := make([]IndexedDoc, n)
	for i := range docs {
		docs[i] = IndexedDoc{Index: "i", Doc: map[string]any{"n": first + i, "pad": strings.Repeat("x", pad)}}
	}
	return docs
}

// Callers whose merged request, and some of whose own documents, are
// larger than OpenSearch takes still get every document stored, once; a
// document larger than the limit on its own is refused alone, for good.
func TestBulkGroupSplitsWhatOpenSearchFindsTooLarge(t *testing.T) {
	for _, sayLimit := range []bool{false, true} {
		t.Run(fmt.Sprint("limit known ", sayLimit), func(t *testing.T) {
			one, _ := encodeBulk(paddedDocs(0, 1, 1000))
			o := &smallOpenSearch{limit: 25 * len(one), sayLimit: sayLimit, stored: map[int]int{}}
			ts := httptest.NewServer(o)
			defer ts.Close()
			g := NewBulkGroup(New(Config{URL: ts.URL}), 1)
			const callers, each = 8, 40 // each caller alone is over the limit
			huge := 1000000
			var wg sync.WaitGroup
			for k := range callers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					docs := paddedDocs(k*each, each, 1000)
					if k == 3 {
						docs[7] = IndexedDoc{Index: "i", Doc: map[string]any{"n": huge, "pad": strings.Repeat("y", 2*o.limit)}}
					}
					errs, err := g.Bulk(context.Background(), docs)
					if err != nil {
						t.Errorf("caller %d: %v", k, err)
						return
					}
					if k != 3 {
						if len(errs) != 0 {
							t.Errorf("caller %d: errors %+v", k, errs)
						}
						return
					}
					if len(errs) != 1 || errs[0].Pos != 7 || errs[0].Status != http.StatusRequestEntityTooLarge ||
						errs[0].Index != "i" || !strings.Contains(errs[0].Reason, "http.max_content_length") {
						t.Errorf("caller 3: errors %+v", errs)
					}
				}()
			}
			wg.Wait()
			for n := range callers * each {
				want := 1
				if n == 3*each+7 {
					want = 0
				}
				if o.stored[n] != want {
					t.Errorf("document %d stored %d times, want %d", n, o.stored[n], want)
				}
			}
			if o.stored[huge] != 0 {
				t.Error("the huge document was stored")
			}
			if int(o.largest.Load()) > o.limit {
				t.Errorf("largest request %d over the limit %d", o.largest.Load(), o.limit)
			}
			if got := g.capBytes(); got >= DefaultBulkGroupBytes || (sayLimit && got > o.limit) {
				t.Errorf("cap %d not lowered", got)
			}
			if sayLimit && o.tooLarge.Load() > 1 {
				// Only the huge document's own request is refused once
				// the limit is known.
				t.Errorf("%d requests refused as too large though the limit was known", o.tooLarge.Load())
			}
			if o.nodesAsks.Load() != 1 {
				t.Errorf("asked for the limit %d times", o.nodesAsks.Load())
			}
		})
	}
}

// A part that fails after an earlier part of the same caller was stored
// gives its error to each of its documents, so the caller resends only
// those, and keeps OpenSearch's error type.
func TestBulkGroupSplitPartFailsAfterOthersStored(t *testing.T) {
	var calls atomic.Int32
	send := func(ctx context.Context, body []byte) ([]BulkItemError, error) {
		switch calls.Add(1) {
		case 1:
			return nil, &Error{Status: http.StatusRequestEntityTooLarge}
		case 2:
			return nil, nil
		default:
			return nil, &Error{Status: http.StatusForbidden, Body: `{"error":{"type":"cluster_block_exception","reason":"blocked"}}`}
		}
	}
	g := newBulkGroup(send, 1, DefaultBulkGroupBytes)
	errs, err := g.Bulk(context.Background(), docsFrom(0, 4))
	if err != nil || len(errs) != 2 {
		t.Fatalf("errs %+v, err %v", errs, err)
	}
	for i, e := range errs {
		if e.Pos != 2+i || e.Status != http.StatusForbidden || e.Type != "cluster_block_exception" || e.Index != "i" {
			t.Errorf("error %d: %+v", i, e)
		}
	}
	// Nothing stored yet: the error is the whole call's.
	calls.Store(2)
	if _, err := g.Bulk(context.Background(), docsFrom(0, 4)); err == nil {
		t.Fatal("no error when nothing was stored")
	}
}

func TestErrorMessage413(t *testing.T) {
	e := &Error{Status: http.StatusRequestEntityTooLarge}
	if got := e.Error(); got != "opensearch returned 413: request larger than OpenSearch's http.max_content_length" {
		t.Fatal(got)
	}
}
