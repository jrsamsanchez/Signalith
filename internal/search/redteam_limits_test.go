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

// The server's budget makes a search wait its turn, then fail busy, and
// keeps a quarter for background searches.
func TestAnswerPoolWaits(t *testing.T) {
	p := &answerPool{size: 100}
	ctx := context.Background()
	if err := p.reserve(ctx, 70, 0, "", false, false); err != nil {
		t.Fatal(err)
	}
	if err := p.reserve(ctx, 10, 50*time.Millisecond, "", false, false); !errors.Is(err, ErrBusy) {
		t.Errorf("a user past three quarters: %v, want ErrBusy", err)
	}
	if err := p.reserve(ctx, 25, 0, "", true, false); err != nil {
		t.Errorf("a background search in the kept quarter: %v", err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		p.release(70, "", false)
	}()
	if err := p.reserve(ctx, 10, time.Second, "", false, false); err != nil {
		t.Errorf("after a release: %v", err)
	}
}

// A search holds room in the server's budget only for what it has read,
// not for what it might read.
func TestPoolHoldsWhatIsRead(t *testing.T) {
	smallBudgets(t)
	n := 3 // 300 KB
	e := &Engine{Store: fakeEvents(t, &n)}
	ctx, done := WithRequestBudget(context.Background())
	if _, err := e.Run(ctx, "* | head 3"); err != nil {
		t.Fatal(err)
	}
	if used := answersInFlight.inUse(); used < 300_000 || used > 400_000 {
		t.Errorf("pool holds %d bytes for a 300 KB answer", used)
	}
	done()
	if used := answersInFlight.inUse(); used != 0 {
		t.Errorf("%d bytes held after the request", used)
	}
}

// Searches waiting for the server's budget are served in the order they
// asked, and a small one does not overtake a large one ahead of it.
func TestAnswerPoolServesInOrder(t *testing.T) {
	p := &answerPool{size: 100}
	ctx := context.Background()
	if err := p.reserve(ctx, 75, 0, "", false, false); err != nil {
		t.Fatal(err)
	}
	order := make(chan int, 2)
	go func() {
		if p.reserve(ctx, 50, time.Second, "", false, false) == nil {
			order <- 1
		}
	}()
	waitFor(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.waiting) == 1 })
	go func() {
		if p.reserve(ctx, 10, time.Second, "", false, false) == nil {
			order <- 2
		}
	}()
	waitFor(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return len(p.waiting) == 2 })
	p.release(30, "", false) // 45 used: 10 would fit, 50 not yet
	time.Sleep(20 * time.Millisecond)
	if len(order) != 0 {
		t.Fatal("a later, smaller search overtook the first in line")
	}
	p.release(25, "", false) // 20 used: 50 fits, then 10 does not
	if first := <-order; first != 1 {
		t.Fatalf("served %d first", first)
	}
	p.release(20, "", false)
	if second := <-order; second != 2 {
		t.Errorf("served %d second", second)
	}
}

// Users' searches slowly reading large answers cannot hold up a detection.
func TestUsersCannotStarveDetections(t *testing.T) {
	p := &answerPool{size: 100}
	ctx := context.Background()
	for range 4 {
		// Four slow user searches, each wanting more than is left.
		go func() { _ = p.reserve(ctx, 30, 2*time.Second, "", false, false) }()
	}
	waitFor(t, func() bool { return p.inUse() >= 60 })
	start := time.Now()
	if err := p.reserve(ctx, 20, time.Second, "", true, false); err != nil {
		t.Fatalf("a detection behind four user searches: %v", err)
	}
	if took := time.Since(start); took > 100*time.Millisecond {
		t.Errorf("the detection waited %v", took)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out")
}

// Searches running at once on one request (a dashboard's panels) take
// from its budget as they read, so together they cannot read past it.
func TestConcurrentSearchesShareTheBudget(t *testing.T) {
	smallBudgets(t)
	n := 9 // 900 KB each, three request budgets' worth in all
	e := &Engine{Store: fakeEvents(t, &n)}
	ctx, done := WithRequestBudget(context.Background())
	defer done()
	errs := make(chan error, 6)
	for range 6 {
		go func() {
			_, err := e.Run(ctx, "* | head 9")
			errs <- err
		}()
	}
	for range 6 {
		<-errs
	}
	b := requestBudgetFrom(ctx)
	if held := b.held.Load(); held > maxRequestAnswers {
		t.Errorf("six searches together read %d bytes, past the request's %d", held, maxRequestAnswers)
	}
	if b.left.Load() < 0 {
		t.Errorf("budget left %d", b.left.Load())
	}
}

// The server's budget shrinks to an eighth of a small server's memory.
func TestPoolSizeFollowsMemory(t *testing.T) {
	for _, c := range []struct{ limit, want int64 }{
		{0, MaxAnswersInFlight},
		{64 << 30, MaxAnswersInFlight},
		{2 << 30, 256 << 20},
		{256 << 20, MinAnswersInFlight},
	} {
		if got := poolSize(c.limit); got != c.want {
			t.Errorf("poolSize(%d) = %d, want %d", c.limit, got, c.want)
		}
	}
}

// Answers too large to read are a data error, which a detection retries,
// and are not taken for a field stored as two types.
func TestAnswersTooLargeIsADataError(t *testing.T) {
	var qe *QueryError
	if !errors.As(errAnswersTooLarge, &qe) || !qe.OnData() {
		t.Error("errAnswersTooLarge is not a data error")
	}
	smallBudgets(t)
	n := 40
	e := &Engine{Store: fakeEvents(t, &n)}
	if _, err := e.searchStore(context.Background(), "signalith-other-*", map[string]any{"size": 40}); !errors.Is(err, errAnswersTooLarge) {
		t.Errorf("got %v", err)
	}
}

// blockingStore answers a search naming "big" with 15 events of 100 KB, a
// search naming "slowmark" only once release is closed, and any other
// with one small event.
func blockingStore(t *testing.T, release chan struct{}) *store.Client {
	blob := strings.Repeat("A", 100_000)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		n := 1
		switch {
		case strings.Contains(body, "slowmark"):
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		case strings.Contains(body, "big"):
			n = 15
		}
		if i := strings.Index(body, `"size":`); i >= 0 {
			var size int
			fmt.Sscanf(body[i+7:], "%d", &size)
			n = min(n, max(size, 1))
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"hits":{"total":{"value":%d,"relation":"eq"},"hits":[`, n)
		for i := range n {
			if i > 0 {
				io.WriteString(w, ",")
			}
			msg := "small"
			if n > 1 {
				msg = blob
			}
			fmt.Fprintf(w, `{"_index":"signalith-other-2026.12.12","_id":"%d","_source":{"@timestamp":"2026-12-12T10:00:00Z","host":"h%d","message":"%s"}}`, i, i, msg)
		}
		io.WriteString(w, `]}}`)
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	return store.New(store.Config{URL: ts.URL})
}

// One user's searches that hold what they read while they wait on a slow
// step cannot keep another user's search from running: one user holds at
// most half the users' share of the server's budget.
func TestOneUserCannotHoldTheBudget(t *testing.T) {
	oldAnswer, oldRequest, oldPool := maxStoreAnswer, maxRequestAnswers, answersInFlight
	maxStoreAnswer, maxRequestAnswers, answersInFlight = 2<<20, 2<<20, &answerPool{size: 8 << 20}
	t.Cleanup(func() { maxStoreAnswer, maxRequestAnswers, answersInFlight = oldAnswer, oldRequest, oldPool })
	release := make(chan struct{})
	e := &Engine{Store: blockingStore(t, release), Opt: Options{QueueWait: 3 * time.Second}}
	run := func(user, src string) error {
		q, err := query.Parse(src)
		if err != nil {
			return err
		}
		_, err = e.Execute(ForUser(context.Background(), user), q)
		return err
	}
	errs := make(chan error, 4)
	for range 4 {
		go func() {
			errs <- run("mallory", `message="big" | sort host | head 1 | append [search message="slowmark"]`)
		}()
	}
	waitFor(t, func() bool { return answersInFlight.inUse() >= 2<<20 })
	time.Sleep(100 * time.Millisecond)
	if held := answersInFlight.inUse(); held > answersInFlight.perUser()+(1<<20) {
		t.Errorf("one user holds %d bytes, past their share of %d", held, answersInFlight.perUser())
	}
	start := time.Now()
	if err := run("alice", "host=small"); err != nil {
		t.Errorf("another user's search: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("another user's search waited %v", took)
	}
	close(release)
	ok := 0
	for range 4 {
		// Those that found their user's share full wait on their own
		// searches, and may fail busy.
		if err := <-errs; err == nil {
			ok++
		} else if !errors.Is(err, ErrBusy) {
			t.Errorf("mallory's search: %v", err)
		}
	}
	if ok < 2 {
		t.Errorf("%d of mallory's searches ran", ok)
	}
	if used := answersInFlight.inUse(); used != 0 {
		t.Errorf("%d bytes held after", used)
	}
}

// Searches that each want more than is left while holding what they have
// read do not all wait on each other and fail: the last to wait gives up
// its answer and reads fewer events.
func TestSearchesWaitingOnEachOtherFinish(t *testing.T) {
	oldAnswer, oldRequest, oldPool := maxStoreAnswer, maxRequestAnswers, answersInFlight
	maxStoreAnswer, maxRequestAnswers, answersInFlight = 2<<20, 2<<20, &answerPool{size: 8 << 20}
	t.Cleanup(func() { maxStoreAnswer, maxRequestAnswers, answersInFlight = oldAnswer, oldRequest, oldPool })
	e := &Engine{Store: blockingStore(t, make(chan struct{})), Opt: Options{QueueWait: 15 * time.Second}}
	q, err := query.Parse(`message="big" | sort host | head 15`)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	errs := make(chan error, 4)
	for range 4 {
		go func() {
			_, err := e.Execute(ForUser(context.Background(), "bob"), q)
			errs <- err
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Errorf("search: %v", err)
		}
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
}

// On a server whose budget of answers is smaller than a request's, a lone
// search reads fewer events rather than wait on its own bytes and fail.
func TestSmallPoolReadsFewer(t *testing.T) {
	oldAnswer, oldRequest, oldPool := maxStoreAnswer, maxRequestAnswers, answersInFlight
	maxStoreAnswer, maxRequestAnswers, answersInFlight = 128<<20, 128<<20, &answerPool{size: 4 << 20}
	t.Cleanup(func() { maxStoreAnswer, maxRequestAnswers, answersInFlight = oldAnswer, oldRequest, oldPool })
	n := 40 // 4 MB
	e := &Engine{Store: fakeEvents(t, &n), Opt: Options{QueueWait: 2 * time.Second}}
	q, err := query.Parse("* | sort host | head 40")
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{ForUser(context.Background(), "alice"), Background(context.Background())} {
		start := time.Now()
		res, err := e.Execute(ctx, q)
		if err != nil {
			t.Fatalf("a lone search on a small server: %v", err)
		}
		if !res.Truncated || res.ReadFewer == 0 {
			t.Errorf("truncated %v, read fewer %d", res.Truncated, res.ReadFewer)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("took %v", took)
		}
	}
	if used := answersInFlight.inUse(); used != 0 {
		t.Errorf("%d bytes held after", used)
	}
}
