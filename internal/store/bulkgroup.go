// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"
)

// DefaultBulkInFlight is how many bulk requests a BulkGroup sends at once
// when NewBulkGroup is given 0. Few, so that batches waiting meanwhile make
// large requests: OpenSearch writes one request's shards in parallel, and
// on network volumes the per-request disk syncs, not the CPU, set the rate
// (on the cloud lab, 8 at once from each of 3 servers stored about 1,800
// real Windows events a second, with the volumes doing ~450 syncs a second).
const DefaultBulkInFlight = 2

// DefaultBulkGroupBytes is the most a BulkGroup puts in one request when
// it joins callers' documents. Below it, the cap follows what OpenSearch
// takes (http.max_content_length, less a margin): it is read from the
// nodes before the first request, and lowered after a 413.
const DefaultBulkGroupBytes = 16 << 20

// minBulkGroupBytes is the least a 413 lowers the cap to (a limit read
// from OpenSearch can lower it further).
const minBulkGroupBytes = 256 << 10

// limitRetry is how long a BulkGroup waits before asking OpenSearch for
// its http.max_content_length again after asking failed.
const limitRetry = 5 * time.Minute

// TooLargeReason is the reason given for a document refused because it
// alone is larger than the most OpenSearch takes in one request.
const TooLargeReason = "the document is larger than OpenSearch's http.max_content_length (the largest request it takes)"

// BulkGroup writes documents in bulk as Client.Bulk does, joining the
// documents of callers that write at the same time into one request.
// Many agents each sending a small batch every second would otherwise make
// many small requests, each spread over every index its events belong to,
// and OpenSearch syncs each shard's translog to disk once per request: the
// syncs, not the bytes, then limit how many events a second are stored. At
// most inFlight requests are out at once; callers that arrive while they
// are wait and go together in the next one, so a quiet server sends each
// batch at once and a busy one sends fewer, larger requests. Each caller
// gets only its own documents' errors, with Pos counted in its own docs,
// and an error that fails the whole request fails every caller in it.
//
// When OpenSearch answers 413 (the request is larger than its
// http.max_content_length), the request is split: back into its callers,
// then each caller's documents in halves, down to one document, which is
// then refused alone (Status 413, permanent). Once part of a caller's
// documents is stored, a later part that fails gets its error on each of
// its documents rather than failing the caller.
type BulkGroup struct {
	send  func(context.Context, []byte) ([]BulkItemError, error)
	limit func(context.Context) (int, error)
	slots chan struct{}
	// versions reads documents' versions (Client.MGetVersions); nil for
	// a group made without a client.
	versions func(context.Context, []Ref) (map[Ref]Version, error)

	mu       sync.Mutex
	maxBytes int
	queue    []*bulkCall
	// learned is set once limit answered; asking says one is asking,
	// askedAt is when it last did.
	learned, asking bool
	askedAt         time.Time
}

type bulkCall struct {
	body []byte
	n    int
	done chan struct{}
	errs []BulkItemError
	err  error
}

// NewBulkGroup returns a BulkGroup that writes through c, with at most
// inFlight requests out at once (0 means DefaultBulkInFlight).
func NewBulkGroup(c *Client, inFlight int) *BulkGroup {
	g := newBulkGroup(c.sendBulk, inFlight, DefaultBulkGroupBytes)
	g.limit = c.MaxContentLength
	g.versions = c.MGetVersions
	return g
}

// MGetVersions reads documents' versions through the group's client, as
// Client.MGetVersions does, outside the joined bulk requests.
func (g *BulkGroup) MGetVersions(ctx context.Context, refs []Ref) (map[Ref]Version, error) {
	if g.versions == nil {
		return nil, errors.New("store: this bulk group cannot read documents")
	}
	return g.versions(ctx, refs)
}

func newBulkGroup(send func(context.Context, []byte) ([]BulkItemError, error), inFlight, maxBytes int) *BulkGroup {
	if inFlight <= 0 {
		inFlight = DefaultBulkInFlight
	}
	return &BulkGroup{send: send, maxBytes: maxBytes, slots: make(chan struct{}, inFlight)}
}

// Bulk writes docs, possibly in one request with other callers' documents.
// When ctx ends before the documents are sent, they are not sent; once
// sent, the request finishes even if ctx ends, and Bulk returns ctx's
// error without waiting for it.
func (g *BulkGroup) Bulk(ctx context.Context, docs []IndexedDoc) ([]BulkItemError, error) {
	if len(docs) == 0 {
		return nil, nil
	}
	body, err := encodeBulk(docs)
	if err != nil {
		return nil, err
	}
	call := &bulkCall{body: body, n: len(docs), done: make(chan struct{})}
	g.mu.Lock()
	g.queue = append(g.queue, call)
	g.mu.Unlock()
	for {
		select {
		case <-call.done:
			return call.errs, call.err
		case <-ctx.Done():
			// Not sent if still waiting; if already in a request that
			// is out, its result is not waited for.
			g.withdraw(call)
			return nil, ctx.Err()
		case g.slots <- struct{}{}:
			g.sendNext(ctx)
			<-g.slots
		}
	}
}

// withdraw takes call out of the queue if it has not been sent.
func (g *BulkGroup) withdraw(call *bulkCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, c := range g.queue {
		if c == call {
			g.queue = append(g.queue[:i], g.queue[i+1:]...)
			return
		}
	}
}

// sendNext sends the waiting calls at the head of the queue, up to
// maxBytes (always at least one), in one request.
func (g *BulkGroup) sendNext(ctx context.Context) {
	// The request carries other callers' documents, so the caller that
	// happens to send it must not cancel it.
	ctx = context.WithoutCancel(ctx)
	g.learnLimit(ctx)
	g.mu.Lock()
	n, size := 0, 0
	for n < len(g.queue) && (n == 0 || size+len(g.queue[n].body) <= g.maxBytes) {
		size += len(g.queue[n].body)
		n++
	}
	batch := append([]*bulkCall(nil), g.queue[:n]...)
	g.queue = append(g.queue[:0], g.queue[n:]...)
	g.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	if len(batch) == 1 {
		c := batch[0]
		c.errs, c.err = g.sendSplit(ctx, c.body, c.n)
		close(c.done)
		return
	}
	body := make([]byte, 0, size)
	for _, c := range batch {
		body = append(body, c.body...)
	}
	errs, err := g.send(ctx, body)
	if tooLarge(err) {
		// Too large for OpenSearch: send each caller's documents on
		// their own (split further if need be).
		g.shrink(len(body))
		for _, c := range batch {
			c.errs, c.err = g.sendSplit(ctx, c.body, c.n)
			close(c.done)
		}
		return
	}
	start := 0
	for _, c := range batch {
		c.err = err
		for _, e := range errs {
			if e.Pos >= start && e.Pos < start+c.n {
				e.Pos -= start
				c.errs = append(c.errs, e)
			}
		}
		start += c.n
		close(c.done)
	}
}

// sendSplit sends body, n documents, and returns their errors. A body
// over the cap, or one OpenSearch answers 413, is sent in two halves
// (recursively); one document answered 413 is refused alone. It returns an
// error only when none of body's documents was written; once some were,
// a part that fails has the error on each of its documents.
func (g *BulkGroup) sendSplit(ctx context.Context, body []byte, n int) ([]BulkItemError, error) {
	if n > 1 && len(body) > g.capBytes() {
		return g.sendHalves(ctx, body, n)
	}
	errs, err := g.send(ctx, body)
	if !tooLarge(err) {
		// Only errors on body's own documents.
		own := errs[:0:0]
		for _, e := range errs {
			if e.Pos >= 0 && e.Pos < n {
				own = append(own, e)
			}
		}
		return own, err
	}
	g.shrink(len(body))
	if n <= 1 {
		return []BulkItemError{{Index: bulkIndex(body), Reason: "request_too_large: " + TooLargeReason,
			Pos: 0, Type: "request_too_large", Status: http.StatusRequestEntityTooLarge}}, nil
	}
	return g.sendHalves(ctx, body, n)
}

// sendHalves sends body's first n/2 documents, then the rest.
func (g *BulkGroup) sendHalves(ctx context.Context, body []byte, n int) ([]BulkItemError, error) {
	k := n / 2
	cut := bulkCut(body, k)
	errs, err := g.sendSplit(ctx, body[:cut], k)
	if err != nil {
		// Nothing written yet; the rest is not sent either.
		return nil, err
	}
	rest, err := g.sendSplit(ctx, body[cut:], n-k)
	if err != nil {
		rest = itemErrors(body[cut:], err)
	}
	for _, e := range rest {
		e.Pos += k
		errs = append(errs, e)
	}
	return errs, nil
}

// capBytes returns the current cap on one request.
func (g *BulkGroup) capBytes() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.maxBytes
}

// shrink lowers the cap after OpenSearch refused a request of size bytes
// as too large.
func (g *BulkGroup) shrink(size int) {
	g.mu.Lock()
	g.capTo(max(size/2, minBulkGroupBytes))
	g.mu.Unlock()
}

// capTo lowers the cap to n. g.mu is held.
func (g *BulkGroup) capTo(n int) {
	if n > 0 && n < g.maxBytes {
		g.maxBytes = n
	}
}

// learnLimit asks OpenSearch, once (again after limitRetry when it
// failed), the largest request it takes, and keeps the cap below it.
func (g *BulkGroup) learnLimit(ctx context.Context) {
	g.mu.Lock()
	if g.limit == nil || g.learned || g.asking || (!g.askedAt.IsZero() && time.Since(g.askedAt) < limitRetry) {
		g.mu.Unlock()
		return
	}
	g.asking, g.askedAt = true, time.Now()
	g.mu.Unlock()
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	n, err := g.limit(lctx)
	cancel()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asking = false
	if err != nil {
		return
	}
	g.learned = true
	if n > 0 {
		// A margin for the request line and headers, and for nodes
		// that count a little differently.
		g.capTo(n - n/8)
	}
}

// tooLarge reports whether err is OpenSearch's 413.
func tooLarge(err error) bool {
	var se *Error
	return errors.As(err, &se) && se.Status == http.StatusRequestEntityTooLarge
}

// bulkCut returns the offset in a _bulk body (two lines per document, as
// encodeBulk writes it) where document k starts.
func bulkCut(body []byte, k int) int {
	off := 0
	for range 2 * k {
		i := bytes.IndexByte(body[off:], '\n')
		if i < 0 {
			return len(body)
		}
		off += i + 1
	}
	return off
}

// bulkIndex returns the index named in the first action line of body.
func bulkIndex(body []byte) string {
	line := body
	if i := bytes.IndexByte(body, '\n'); i >= 0 {
		line = body[:i]
	}
	var action map[string]struct {
		Index string `json:"_index"`
	}
	if json.Unmarshal(line, &action) != nil {
		return ""
	}
	for _, a := range action {
		return a.Index
	}
	return ""
}

// itemErrors gives err to each document in body, for a part of a caller's
// documents that failed after others were written. Its status is
// OpenSearch's, or 503 when it did not answer, so a sender retries it
// just as it would the whole request.
func itemErrors(body []byte, err error) []BulkItemError {
	status, typ := http.StatusServiceUnavailable, "request_failed"
	var se *Error
	if errors.As(err, &se) {
		status = se.Status
		// Keep OpenSearch's error type, such as cluster_block_exception,
		// which says whether the refusal may pass.
		var parsed struct {
			Error struct {
				Type string `json:"type"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(se.Body), &parsed) == nil && parsed.Error.Type != "" {
			typ = parsed.Error.Type
		}
	}
	var errs []BulkItemError
	for pos := 0; len(body) > 0; pos++ {
		cut := bulkCut(body, 1)
		errs = append(errs, BulkItemError{Index: bulkIndex(body), Reason: err.Error(),
			Pos: pos, Type: typ, Status: status})
		body = body[cut:]
	}
	return errs
}
