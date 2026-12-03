// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

// Stamping after a slow write.
//
// A write that took longer than slowWrite may have made its events
// searchable after the detection runs whose windows they fall in, and
// the events it wrote close to their own time carry no StoredField, so
// the detections would never look at them again. Once such a write ends,
// stampSlow sets StoredField on them with one _update_by_query per index,
// in the background: those with a document ID by ID, the others by the
// batch's time range and senders, at most twice as many as the batch
// had. Each runs throttled (stampRate documents a second) and is waited
// for, one at a time; after one that fails or does not end in stampWait
// the next waits stampPause, so they never pile up on a struggling
// cluster. What waits is kept, merged by index, never dropped.

const (
	// stampRate is how many documents a second a stamp updates.
	stampRate = 500
	// stampWait is how long a stamp is waited for.
	stampWait = 2 * time.Minute
	// stampPause is how long stamps stop after one was not done in time.
	stampPause = 10 * time.Minute
	// maxStampIDs is the most document IDs one stamp names, and
	// maxStampSenders the most senders.
	maxStampIDs     = 10000
	maxStampSenders = 1000
)

// stampSet is what one index's stamp updates.
type stampSet struct {
	from, to time.Time
	n        int
	ids      []string // when every event has one
	noID     bool
	senders  map[string]bool // origin field=value of each event, when all have one
	noOrigin bool
}

// stampSlow keeps the events of docs written without StoredField to
// stamp, and starts stampLoop.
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
			p.stamps = map[string]*stampSet{}
		}
		set := p.stamps[d.Index]
		if set == nil {
			set = &stampSet{from: t, to: t, senders: map[string]bool{}}
			p.stamps[d.Index] = set
		}
		set.from, set.to = minTime(set.from, t), maxTime(set.to, t)
		set.n++
		if d.ID == "" || len(set.ids) >= maxStampIDs {
			set.noID = true
		} else {
			set.ids = append(set.ids, d.ID)
		}
		switch {
		case len(set.senders) >= maxStampSenders:
			set.noOrigin = true
		case d.Doc[TokenIDField] != nil:
			set.senders[TokenIDField+"="+fmt.Sprint(d.Doc[TokenIDField])] = true
		case d.Doc[SenderField] != nil:
			set.senders[SenderField+"="+fmt.Sprint(d.Doc[SenderField])] = true
		default:
			set.noOrigin = true
		}
	}
	if len(p.stamps) > 0 && !p.stampBusy {
		p.stampBusy = true
		go p.stampLoop()
	}
}

// stampLoop runs the stamps stampSlow keeps, one at a time, until none
// are left, waiting out a pause.
func (p *Pipeline) stampLoop() {
	for {
		p.stampMu.Lock()
		if len(p.stamps) == 0 {
			p.stampBusy = false
			p.stampMu.Unlock()
			return
		}
		if wait := time.Until(p.stampHeld); wait > 0 {
			p.stampMu.Unlock()
			time.Sleep(wait)
			continue
		}
		todo := p.stamps
		p.stamps = nil
		p.stampMu.Unlock()
		for index, set := range todo {
			ctx, cancel := context.WithTimeout(context.Background(), stampWait)
			err := p.ByQuery.Do(ctx, http.MethodPost, fmt.Sprintf("/%s/_update_by_query?conflicts=proceed&requests_per_second=%d&scroll_size=%d",
				url.PathEscape(index), stampRate, stampRate), stampBody(set, p.now()), nil)
			cancel()
			if err == nil {
				delete(todo, index)
				continue
			}
			if p.Log != nil {
				p.Log.Warn("could not mark the events a slow write stored as written late; the mark is tried again after a pause",
					"index", index, "err", err, "pause", stampPause)
			}
			// One that timed out may still run in OpenSearch, and one
			// that failed found it struggling: this and the rest are
			// kept, with what came meanwhile, and tried after a pause.
			p.stampMu.Lock()
			p.stampHeld = time.Now().Add(stampPause)
			for i, set := range todo {
				p.stamps = mergeStamp(p.stamps, i, set)
			}
			p.stampMu.Unlock()
			break
		}
	}
}

// mergeStamp adds set to m's set of index, as one stamp.
func mergeStamp(m map[string]*stampSet, index string, set *stampSet) map[string]*stampSet {
	if m == nil {
		m = map[string]*stampSet{}
	}
	cur := m[index]
	if cur == nil {
		m[index] = set
		return m
	}
	cur.from, cur.to = minTime(cur.from, set.from), maxTime(cur.to, set.to)
	cur.n += set.n
	cur.noID = cur.noID || set.noID || len(cur.ids)+len(set.ids) > maxStampIDs
	if cur.noID {
		cur.ids = nil
	} else {
		cur.ids = append(cur.ids, set.ids...)
	}
	cur.noOrigin = cur.noOrigin || set.noOrigin
	for k := range set.senders {
		if len(cur.senders) >= maxStampSenders {
			cur.noOrigin = true
			break
		}
		cur.senders[k] = true
	}
	return m
}

// stampBody is the _update_by_query that stamps set at at.
func stampBody(set *stampSet, at time.Time) map[string]any {
	filter := []any{}
	if !set.noID {
		filter = append(filter, map[string]any{"ids": map[string]any{"values": set.ids}})
	} else {
		filter = append(filter, map[string]any{"range": map[string]any{"@timestamp": map[string]any{
			"gte": set.from.UTC().Format(time.RFC3339Nano), "lte": set.to.UTC().Format(time.RFC3339Nano)}}})
		if !set.noOrigin && len(set.senders) > 0 {
			by := map[string][]string{}
			for kv := range set.senders {
				f, v, _ := strings.Cut(kv, "=")
				by[f] = append(by[f], v)
			}
			var should []any
			for f, vs := range by {
				slices.Sort(vs)
				should = append(should, map[string]any{"terms": map[string]any{f: vs}})
			}
			slices.SortFunc(should, func(a, b any) int { return compareJSON(a, b) })
			filter = append(filter, map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}})
		}
	}
	return map[string]any{
		"max_docs": 2 * set.n,
		"query": map[string]any{"bool": map[string]any{
			"filter":   filter,
			"must_not": []any{map[string]any{"exists": map[string]any{"field": StoredField}}},
		}},
		"script": map[string]any{"lang": "painless", "source": "ctx._source['" + StoredField + "'] = params.at",
			"params": map[string]any{"at": FormatStored(at)}},
	}
}

func compareJSON(a, b any) int {
	sa, sb := fmt.Sprint(a), fmt.Sprint(b)
	switch {
	case sa < sb:
		return -1
	case sa > sb:
		return 1
	}
	return 0
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
