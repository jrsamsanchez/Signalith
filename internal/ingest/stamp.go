// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// stampSlow stamps with StoredField, in the background, the events of
// docs written without it, once the write that took longer than slowWrite
// stored them: one that became searchable after the runs of the
// detections whose windows it falls in is then found late (detect's
// late.go). It stamps every event of the same index and time range
// without the field, which at worst runs a slot again for nothing.
func (p *Pipeline) stampSlow(docs []store.IndexedDoc) {
	if p.ByQuery == nil {
		return
	}
	p.stampMu.Lock()
	defer p.stampMu.Unlock()
	for _, d := range docs {
		if _, ok := d.Doc[StoredField]; ok {
			continue
		}
		ts, _ := d.Doc["@timestamp"].(string)
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		if p.stamps == nil {
			p.stamps = map[string][2]time.Time{}
		}
		r, ok := p.stamps[d.Index]
		if !ok || t.Before(r[0]) {
			r[0] = t
		}
		if !ok || t.After(r[1]) {
			r[1] = t
		}
		p.stamps[d.Index] = r
	}
	if len(p.stamps) > 0 && !p.stampBusy {
		p.stampBusy = true
		go p.stampLoop()
	}
}

// stampLoop runs the stamps stampSlow keeps, one at a time, until none
// are left.
func (p *Pipeline) stampLoop() {
	for {
		p.stampMu.Lock()
		todo := p.stamps
		p.stamps = nil
		if len(todo) == 0 {
			p.stampBusy = false
			p.stampMu.Unlock()
			return
		}
		p.stampMu.Unlock()
		for index, r := range todo {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			body := map[string]any{
				"query": map[string]any{"bool": map[string]any{
					"filter": []any{map[string]any{"range": map[string]any{"@timestamp": map[string]any{
						"gte": r[0].UTC().Format(time.RFC3339Nano), "lte": r[1].UTC().Format(time.RFC3339Nano)}}}},
					"must_not": []any{map[string]any{"exists": map[string]any{"field": StoredField}}},
				}},
				"script": map[string]any{"lang": "painless", "source": "ctx._source['" + StoredField + "'] = params.at",
					"params": map[string]any{"at": FormatStored(p.now())}},
			}
			err := p.ByQuery.Do(ctx, http.MethodPost, "/"+url.PathEscape(index)+"/_update_by_query?conflicts=proceed", body, nil)
			cancel()
			if err != nil && p.Log != nil {
				p.Log.Warn("could not mark the events a slow write stored as written late; detections whose runs they missed may not find them",
					"index", index, "err", err)
			}
		}
	}
}
