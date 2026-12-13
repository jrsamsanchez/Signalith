// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/jrsamsanchez/signalith/internal/learnfinal"
)

// frig is a learn service with the final, driven over its HTTP routes.
type frig struct {
	*rig
	final *Final
	srv   *Server
	h     http.Handler
	t     *testing.T
}

func newFinalRig(t *testing.T) *frig {
	t.Helper()
	r := newRig(t)
	clock := func() time.Time { return r.now }
	f := &Final{Store: r.st, Keys: r.keys, Gate: r.gate, Badge: &BadgeKey{Path: filepath.Join(r.dir, "badge.key")}, Now: clock}
	o := &Owner{Store: r.st, Keys: r.keys, RPID: "learn.example", Origin: pocOrigin, Now: clock}
	srv := &Server{Gate: r.gate, Final: f, Owner: o, Setup: &Setup{Store: r.st, Keys: r.keys, Owner: o, CodeFile: filepath.Join(r.dir, "code")},
		Jobs: &Jobs{Store: r.st, Keys: r.keys}, Origin: pocOrigin, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := r.st.SetState(context.Background(), "setup_done", []byte("1")); err != nil {
		t.Fatal(err)
	}
	setOwner(t, r)
	// Grading here does not depend on the generator: an answer "right"
	// is right, anything else is wrong.
	old := gradePlan
	gradePlan = func(_ *learnfinal.Plan, a map[string]string) int {
		n := 0
		for _, v := range a {
			if v == "right" {
				n++
			}
		}
		return n
	}
	t.Cleanup(func() { gradePlan = old })
	return &frig{rig: r, final: f, srv: srv, h: srv.Handler(), t: t}
}

// on turns the final and the badge on, as the owner page does.
func (f *frig) on(which ...string) {
	f.t.Helper()
	for _, w := range which {
		if err := f.final.SetSwitch(context.Background(), w, true, false); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *frig) do(method, path string, body any, ip string) (*httptest.ResponseRecorder, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-For", ip)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", pocOrigin)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func (f *frig) must(path string, body any) map[string]any {
	f.t.Helper()
	w, out := f.do(http.MethodPost, path, body, "192.0.2.10")
	if w.Code != http.StatusOK {
		f.t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	return out
}

// verified signs an address up and confirms it, then lets an hour pass
// so its per-address mail limit is free again.
func (f *frig) verified(addr string) {
	f.t.Helper()
	f.verifyAddr(f.t, addr, "home")
	f.now = f.now.Add(61 * time.Minute)
}

// request asks for a final link over HTTP and returns how many final
// links were mailed.
func (f *frig) request(addr string) int {
	f.t.Helper()
	ch := f.gate.Challenge()
	w, out := f.do(http.MethodPost, "/v1/final/request", map[string]any{"address": addr, "challenge": ch, "solution": solve(f.t, ch)}, "198.51.100.20")
	if w.Code != http.StatusOK || out["ok"] != true || len(out) != 1 {
		f.t.Fatalf("final request for %s: %d %s; want the constant reply", addr, w.Code, w.Body)
	}
	before := len(f.sender.sent)
	f.drain(f.t)
	n := 0
	for _, m := range f.sender.sent[before:] {
		if strings.Contains(m.Body, "/final/#t=") {
			n++
		}
	}
	return n
}

// session gets a final link for addr and opens it.
func (f *frig) session(addr string) string {
	f.t.Helper()
	if n := f.request(addr); n != 1 {
		f.t.Fatalf("%d final links mailed to %s; want 1", n, addr)
	}
	m := f.sender.last(f.t)
	if m.To != addr {
		f.t.Fatalf("final link went to %q", m.To)
	}
	tok := tokenIn(f.t, m.Body, "/final/#t=")
	out := f.must("/v1/final/session", map[string]any{"token": tok})
	s, _ := out["session"].(string)
	if s == "" {
		f.t.Fatalf("no session: %v", out)
	}
	return s
}

func (f *frig) start(sess string) map[string]any {
	f.t.Helper()
	return f.must("/v1/final/start", map[string]any{"session": sess})
}

func answersFor(a map[string]any, v string) map[string]any {
	out := map[string]any{}
	for _, q := range a["questions"].([]any) {
		out[q.(map[string]any)["id"].(string)] = v
	}
	return out
}

func (f *frig) file(sess, att string) *httptest.ResponseRecorder {
	w, _ := f.do(http.MethodPost, "/v1/final/file", map[string]any{"session": sess, "attempt": att}, "192.0.2.10")
	return w
}

// passed walks one attempt to a pass and returns the session and attempt.
func (f *frig) passed(addr string) (string, string) {
	f.t.Helper()
	sess := f.session(addr)
	a := f.start(sess)
	att := a["attempt"].(string)
	if w := f.file(sess, att); w.Code != 200 {
		f.t.Fatalf("file: %d %s", w.Code, w.Body)
	}
	f.must("/v1/final/loaded", map[string]any{"session": sess, "attempt": att})
	if out := f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": att, "answers": answersFor(a, "right")}); out["result"] != "pass" {
		f.t.Fatalf("submit: %v", out)
	}
	return sess, att
}

func decodeJWS(t *testing.T, jws string) (head, payload, sig []byte) {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", jws)
	}
	var err error
	dec := func(s string) []byte {
		b, e := base64.RawURLEncoding.DecodeString(s)
		if e != nil {
			err = e
		}
		return b
	}
	head, payload, sig = dec(parts[0]), dec(parts[1]), dec(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return
}

// The whole learner path over the routes: link, session, start, file,
// loaded, submit, badge; the mailed badge verifies with the published key
// and its hash is on the issued list.
func TestFinalEndToEnd(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final", "badge")
	f.drain(t)
	if n := mailsWith(f.sender.sent, "turned on from the owner page"); n != 2 {
		t.Fatalf("%d switch alerts mailed to the owner; want 2", n)
	}
	if n := mailsWith(f.sender.sent, "A badge signing key is in use"); n != 1 {
		t.Fatalf("%d badge key mails; want 1", n)
	}
	f.verified("Ada@example.org")
	sess := f.session("Ada@example.org")

	a := f.start(sess)
	raw, _ := json.Marshal(a)
	for _, bad := range []string{"seed", "answer", "score", "plan"} {
		if strings.Contains(strings.ToLower(string(raw)), `"`+bad) {
			t.Fatalf("start reply has %q: %s", bad, raw)
		}
	}
	if a["status"] != "issued" || len(a["questions"].([]any)) != learnfinal.NumQuestions || a["restart_available"] != true || a["downloads_left"].(float64) != 5 {
		t.Fatalf("start: %s", raw)
	}
	att := a["attempt"].(string)
	if b, err := base64.RawURLEncoding.DecodeString(att); err != nil || len(b) != 16 {
		t.Fatalf("attempt id %q is not 128 random bits", att)
	}
	var stored []byte
	f.st.db.QueryRow(`SELECT id FROM attempts`).Scan(&stored)
	if !bytes.Equal(stored, f.keys.TokenHash("attempt", att)) {
		t.Fatal("the attempt id is not stored as its HMAC")
	}

	// The file: an attachment, gzip, the plan's events for its seed and
	// the end time truncated to the minute.
	w := f.file(sess, att)
	if w.Code != 200 {
		t.Fatalf("file: %d %s", w.Code, w.Body)
	}
	cd := w.Header().Get("Content-Disposition")
	if !regexp.MustCompile(`^attachment; filename="final-[0-9a-f]{8}\.jsonl\.gz"$`).MatchString(cd) || !strings.Contains(cd, a["file"].(string)) {
		t.Fatalf("Content-Disposition %q (file %v)", cd, a["file"])
	}
	zr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	events, _ := io.ReadAll(zr)
	var ref []byte
	var issued int64
	f.st.db.QueryRow(`SELECT ref, issued_at FROM attempts`).Scan(&ref, &issued)
	seed := f.final.attemptSeed(ref)
	if len(ref) != 16 || seed == 0 {
		t.Fatalf("ref %x, seed %d", ref, seed)
	}
	plan, _ := learnfinal.NewPlan(seed, time.Unix(issued, 0).UTC().Truncate(time.Minute))
	if !bytes.Equal(events, plan.Events()) {
		t.Fatal("the file is not the plan's events")
	}
	var planBlob []byte
	f.st.db.QueryRow(`SELECT plan FROM attempts`).Scan(&planBlob)
	if bytes.Contains(planBlob, []byte(`"seed"`)) || json.Unmarshal(planBlob, &map[string]any{}) == nil {
		t.Fatal("the plan is stored in clear")
	}

	out := f.must("/v1/final/loaded", map[string]any{"session": sess, "attempt": att})
	if out["status"] != "loaded" || int64(out["deadline"].(float64)) != f.now.Add(4*time.Hour).Unix() {
		t.Fatalf("loaded: %v", out)
	}
	out = f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": att, "answers": answersFor(a, "right")})
	if len(out) != 1 || out["result"] != "pass" {
		t.Fatalf("submit answered %v; want only the result", out)
	}
	// Once only.
	if w, _ := f.do("POST", "/v1/final/submit", map[string]any{"session": sess, "attempt": att, "answers": answersFor(a, "right")}, "192.0.2.10"); w.Code == 200 {
		t.Fatal("an attempt was submitted twice")
	}

	// The badge.
	out = f.must("/v1/badge/issue", map[string]any{"session": sess, "attempt": att, "name": "Ada Lovelace"})
	if len(out) != 1 || out["result"] != "mailed" {
		t.Fatalf("badge: %v", out)
	}
	if w, _ := f.do("POST", "/v1/badge/issue", map[string]any{"session": sess, "attempt": att, "name": "Augusta Ada King"}, "192.0.2.10"); w.Code == 200 {
		t.Fatal("one pass got two badges")
	}
	if n := f.drain(t); n != 1 {
		t.Fatalf("%d mails after the badge; want 1", n)
	}
	m := f.sender.last(t)
	if m.To != "Ada@example.org" || m.AttachName != "badge.jws" || m.AttachType != "application/jose" || strings.Contains(m.Subject, "Ada") {
		t.Fatalf("badge mail: to %q, attachment %q %q, subject %q", m.To, m.AttachName, m.AttachType, m.Subject)
	}
	jws := string(m.Attach)
	if !strings.Contains(m.Body, BadgeLinkBase+jws+"\n") {
		t.Fatal("the mail's link is not the attached badge")
	}
	built := buildMessage("learn@signalith.io", "", m, f.now)
	if head := built[:bytes.Index(built, []byte("\r\n\r\n"))]; bytes.Contains(head, []byte("Lovelace")) {
		t.Fatalf("the name is in a mail header:\n%s", head)
	}
	head, payload, sig := decodeJWS(t, jws)
	_, key := f.do("GET", "/v1/badge-key", nil, "192.0.2.10")
	x, _ := base64.RawURLEncoding.DecodeString(key["x"].(string))
	kidSum := sha256.Sum256(x)
	if len(key) != 3 || key["kid"] != hex.EncodeToString(kidSum[:8]) || int64(key["not_before"].(float64)) <= 0 {
		t.Fatalf("badge key: %v", key)
	}
	if string(head) != `{"alg":"EdDSA","kid":"`+key["kid"].(string)+`","typ":"JWT"}` {
		t.Fatalf("header %s", head)
	}
	if !ed25519.Verify(ed25519.PublicKey(x), []byte(strings.Join(strings.Split(jws, ".")[:2], ".")), sig) {
		t.Fatal("the badge does not verify with the published key")
	}
	if !regexp.MustCompile(`^\{"badge_id":"[A-Za-z0-9_-]{22}","course":"signalith-fundamentals","course_version":"1","iat":\d+,"name":"Ada Lovelace","statement":"The holder states their name is Ada Lovelace\. An attempt of the Signalith Fundamentals final, tied to a verified email address, passed on 2026-12-0\d\. This is a completion badge, not a certification of identity\."\}$`).Match(payload) {
		t.Fatalf("payload %s", payload)
	}
	sum := sha256.Sum256(payload)
	h := hex.EncodeToString(sum[:])
	var issuedFlag int
	f.st.db.QueryRow(`SELECT badge_issued FROM attempts`).Scan(&issuedFlag)
	if issuedFlag != 1 {
		t.Fatal("the attempt does not note its badge")
	}
	w, st := f.do("GET", "/v1/lists/check?h="+h, nil, "192.0.2.10")
	if w.Code != 200 || st["state"] != "issued" {
		t.Fatalf("lists/check: %d %v", w.Code, st)
	}
	// The name is not stored anywhere: not in the database, nor its log.
	f.st.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	for _, p := range []string{"learn.db", "learn.db-wal"} {
		if b, err := os.ReadFile(filepath.Join(f.dir, p)); err == nil && bytes.Contains(b, []byte("Lovelace")) {
			t.Fatalf("the name is stored in %s", p)
		}
	}
	// A passed and badged address cannot start again: its page offers to
	// mail the badge again instead.
	if out := f.must("/v1/final/start", map[string]any{"session": sess}); out["status"] != "passed" || out["badge_issued"] != true || out["reissue"] != true || out["questions"] != nil {
		t.Fatalf("start after a badge: %v", out)
	}
	var attempts int
	f.st.db.QueryRow(`SELECT count(*) FROM attempts`).Scan(&attempts)
	if attempts != 1 {
		t.Fatalf("%d attempts after a passed address started again", attempts)
	}
	// Revoked from the owner side.
	if err := f.final.Revoke(ctx, h); err != nil {
		t.Fatal(err)
	}
	if _, st := f.do("GET", "/v1/lists/check?h="+h, nil, "192.0.2.10"); st["state"] != "revoked" {
		t.Fatalf("after revoke: %v", st)
	}
	if err := f.final.Revoke(ctx, h); err == nil {
		t.Fatal("revoked twice")
	}
	if _, st := f.do("GET", "/v1/lists/check?h="+strings.Repeat("0", 64), nil, "192.0.2.10"); st["state"] != "unknown" {
		t.Fatalf("unknown hash: %v", st)
	}
	if bad, err := f.st.VerifyEvents(ctx); err != nil || bad != 0 {
		t.Fatalf("event chain: %d %v", bad, err)
	}
	c, _ := f.st.FinalCounts(ctx, f.now, f.now.Add(-24*time.Hour))
	if c.Started != 1 || c.Passed != 1 || c.Badges != 1 || c.PassedTotal != 1 || c.BadgesTotal != 1 || c.RevokedTotal != 1 {
		t.Fatalf("counts %+v", c)
	}
}

// Everything is off until the owner turns it on (D6).
func TestFinalIsOffByDefault(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.verified("off@example.org")
	ch := f.gate.Challenge()
	w, out := f.do("POST", "/v1/final/request", map[string]any{"address": "off@example.org", "challenge": ch, "solution": solve(t, ch)}, "198.51.100.1")
	if w.Code != 400 || !strings.Contains(out["error"].(string), "not open") {
		t.Fatalf("request while off: %d %v", w.Code, out)
	}
	if n := f.drain(t); n != 0 {
		t.Fatal("a final link went out while the final is off")
	}
	for _, p := range []string{"/v1/final/session", "/v1/final/start", "/v1/final/restart"} {
		if w, _ := f.do("POST", p, map[string]any{"token": "x", "session": "x", "attempt": "x"}, "198.51.100.1"); w.Code == 200 {
			t.Fatalf("%s answered 200 while off", p)
		}
	}
	if err := f.final.IssueBadge(ctx, "x", "x", "Ada Lovelace", []byte("n")); !errors.Is(err, ErrBadgeOff) {
		t.Fatalf("badge while off: %v", err)
	}
	if w, _ := f.do("GET", "/v1/badge-key", nil, "198.51.100.1"); w.Code != 404 {
		t.Fatalf("badge key before it exists: %d", w.Code)
	}
	if _, err := os.Lstat(f.final.Badge.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a badge key was made before badges were turned on")
	}
	// Turning the final on does not turn badges on, and off again works.
	f.on("final")
	if switchOn(ctx, f.st, badgeSwitch) {
		t.Fatal("badges came on with the final")
	}
	if err := f.final.SetSwitch(ctx, "final", false, false); err != nil || switchOn(ctx, f.st, finalSwitch) {
		t.Fatalf("final off: %v", err)
	}
	f.drain(t)
	if n := mailsWith(f.sender.sent, "The final exam was turned off"); n != 1 {
		t.Fatalf("%d off alerts", n)
	}
}

// A final link goes only to a verified address that is not suppressed or
// deleted; every other case hears the same reply and gets nothing.
func TestFinalLinkIsSilentForOtherAddresses(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final")
	if err := f.enrol(t, "pending@example.org", "home"); err != nil { // stored, not confirmed
		t.Fatal(err)
	}
	f.verified("gone@example.org")
	f.verified("never@example.org")
	f.drain(t)
	var never, del string
	for _, m := range f.sender.sent {
		if m.To == "never@example.org" {
			never = tokenIn(t, m.Body, "/leave/#never=")
		}
		if m.To == "gone@example.org" {
			del = tokenIn(t, m.Body, "/leave/#delete=")
		}
	}
	if err := f.gate.Leave(ctx, "never", never); err != nil {
		t.Fatal(err)
	}
	if err := f.gate.Leave(ctx, "delete", del); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Hour)
	for _, a := range []string{"stranger@example.org", "pending@example.org", "never@example.org", "gone@example.org"} {
		if n := f.request(a); n != 0 {
			t.Fatalf("%s got a final link", a)
		}
	}
	// The per-address limit is silent too: a second link within the hour.
	f.verified("member@example.org")
	if n := f.request("member@example.org"); n != 1 {
		t.Fatal("no link for a verified address")
	}
	if n := f.request("member@example.org"); n != 0 {
		t.Fatal("two final links within an hour")
	}
}

// A sign-up mail does not hold back the final link asked for right after
// it: the hour's limit counts each kind of mail by itself, the day's limit
// counts them together.
func TestFinalLinkRightAfterSignUpMail(t *testing.T) {
	f := newFinalRig(t)
	f.on("final")
	f.verified("member@example.org")
	// The same learner signs up again in a new browser, then asks for the
	// final a few minutes later.
	if err := f.enrol(t, "member@example.org", "home"); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(10 * time.Minute)
	if n := f.request("member@example.org"); n != 1 {
		t.Fatalf("%d final links right after a sign-up mail; want 1", n)
	}
	// Still one of a kind an hour, and three mails a day in all.
	if n := f.request("member@example.org"); n != 0 {
		t.Fatal("two final links within an hour")
	}
	f.now = f.now.Add(61 * time.Minute)
	if n := f.request("member@example.org"); n != 0 {
		t.Fatal("a fourth mail to one address within a day")
	}
}

func TestFinalCooldowns(t *testing.T) {
	f := newFinalRig(t)
	f.on("final")
	f.verified("try@example.org")
	fail := func() {
		t.Helper()
		sess := f.session("try@example.org")
		a := f.start(sess)
		out := f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": a["attempt"], "answers": answersFor(a, "wrong")})
		if out["result"] != "fail" {
			t.Fatalf("submit: %v", out)
		}
	}
	refused := func(after time.Duration) {
		t.Helper()
		f.now = f.now.Add(after - 2*time.Hour)
		sess := f.session("try@example.org")
		if w, out := f.do("POST", "/v1/final/start", map[string]any{"session": sess}, "192.0.2.10"); w.Code != 400 || !strings.Contains(out["error"].(string), "after") {
			t.Fatalf("start %v after a fail: %d %v", after-2*time.Hour, w.Code, out)
		}
		f.now = f.now.Add(2*time.Hour + time.Minute)
	}
	fail()
	refused(24 * time.Hour)
	fail()
	refused(72 * time.Hour)
	fail()
	refused(7 * 24 * time.Hour)
	// An attempt left to run out counts as a fail too.
	sess := f.session("try@example.org")
	f.start(sess)
	f.now = f.now.Add(25 * time.Hour)
	refused(7 * 24 * time.Hour)
	sess = f.session("try@example.org")
	if a := f.start(sess); a["status"] != "issued" {
		t.Fatalf("start after the cool-downs: %v", a)
	}
}

func TestFinalStartsAreLimitedPerNetwork(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final")
	var last error
	addr := func(i int) string { return "n" + string(rune('a'+i)) + "@example.org" }
	for i := 0; i < finalStartsHour+1; i++ {
		f.verified(addr(i))
	}
	for i := 0; i < finalStartsHour+1; i++ {
		sess := f.session(addr(i))
		_, last = f.final.Start(ctx, sess, []byte("203.0.113.0/24"))
		if i < finalStartsHour && last != nil {
			t.Fatalf("start %d: %v", i+1, last)
		}
	}
	if !errors.Is(last, ErrBusy) {
		t.Fatalf("start %d from one network: %v; want ErrBusy", finalStartsHour+1, last)
	}
}

func TestFinalDownloadCapAndClock(t *testing.T) {
	f := newFinalRig(t)
	f.on("final")
	f.verified("dl@example.org")
	sess := f.session("dl@example.org")
	a := f.start(sess)
	att := a["attempt"].(string)
	if w, out := f.do("POST", "/v1/final/loaded", map[string]any{"session": sess, "attempt": att}, "192.0.2.10"); w.Code != 400 || !strings.Contains(out["error"].(string), "Download") {
		t.Fatalf("loaded before a download: %d %v", w.Code, out)
	}
	for i := 0; i < finalDownloads; i++ {
		if w := f.file(sess, att); w.Code != 200 {
			t.Fatalf("download %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	if w := f.file(sess, att); w.Code == 200 {
		t.Fatal("a sixth download")
	}
	// Restarting gives a new scenario with its own downloads; once only.
	b := f.must("/v1/final/restart", map[string]any{"session": sess, "attempt": att})
	if b["attempt"] == att || b["downloads_left"].(float64) != 5 || b["restart_available"] != false || b["file"] == a["file"] {
		t.Fatalf("restart: %v", b)
	}
	if w := f.file(sess, att); w.Code == 200 {
		t.Fatal("the restarted attempt's id still works")
	}
	nb := b["attempt"].(string)
	if w, _ := f.do("POST", "/v1/final/restart", map[string]any{"session": sess, "attempt": nb}, "192.0.2.10"); w.Code == 200 {
		t.Fatal("restarted twice")
	}
	var statuses string
	f.st.db.QueryRow(`SELECT group_concat(status || ':' || restart_used, ',') FROM (SELECT status, restart_used FROM attempts ORDER BY issued_at, status)`).Scan(&statuses)
	if statuses != "issued:1,restarted:0" && statuses != "restarted:0,issued:1" {
		t.Fatalf("attempts after a restart: %s", statuses)
	}
	f.file(sess, nb)
	f.must("/v1/final/loaded", map[string]any{"session": sess, "attempt": nb})
	// Past the 4 hours the answer is "expired", and only once.
	f.now = f.now.Add(4*time.Hour + time.Second)
	sess = f.session("dl@example.org")
	out := f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": nb, "answers": answersFor(b, "right")})
	if out["result"] != "expired" {
		t.Fatalf("late submit: %v", out)
	}
	if w, _ := f.do("POST", "/v1/final/submit", map[string]any{"session": sess, "attempt": nb, "answers": answersFor(b, "right")}, "192.0.2.10"); w.Code == 200 {
		t.Fatal("submitted after expiry")
	}
}

func TestFinalBackstopWithoutLoaded(t *testing.T) {
	f := newFinalRig(t)
	f.on("final")
	f.verified("slow@example.org")
	sess := f.session("slow@example.org")
	a := f.start(sess)
	att := a["attempt"].(string)
	if int64(a["deadline"].(float64)) != f.now.Add(24*time.Hour).Unix() {
		t.Fatalf("backstop deadline %v", a["deadline"])
	}
	f.now = f.now.Add(7 * time.Hour)
	// The open attempt carries on under a new link, with a new id.
	sess2 := f.session("slow@example.org")
	b := f.start(sess2)
	if b["attempt"] == att || b["file"] != a["file"] || b["status"] != "issued" {
		t.Fatalf("continue: %v", b)
	}
	if w := f.file(sess2, att); w.Code == 200 {
		t.Fatal("the old id works after the attempt moved to a new page")
	}
	f.now = f.now.Add(17*time.Hour + time.Second)
	if w := f.file(sess2, b["attempt"].(string)); w.Code == 200 {
		t.Fatal("download after the backstop")
	}
	if err := f.st.Sweep(context.Background(), f.now); err != nil {
		t.Fatal(err)
	}
	var status string
	f.st.db.QueryRow(`SELECT status FROM attempts`).Scan(&status)
	if status != "expired" {
		t.Fatalf("the sweep left an overdue attempt %q", status)
	}
}

// Links work once; sessions are tied to their address and end; an
// attempt answers only to its own address's session.
func TestFinalTokensAndSessions(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final")
	f.verified("a@example.org")
	f.verified("b@example.org")
	f.request("a@example.org")
	tok := tokenIn(t, f.sender.last(t).Body, "/final/#t=")
	sa := f.must("/v1/final/session", map[string]any{"token": tok})["session"].(string)
	if w, _ := f.do("POST", "/v1/final/session", map[string]any{"token": tok}, "192.0.2.10"); w.Code == 200 {
		t.Fatal("a final link worked twice")
	}
	var n int
	f.st.db.QueryRow(`SELECT count(*) FROM tokens WHERE hash = ?`, f.keys.TokenHash("fsession", sa)).Scan(&n)
	if n != 1 {
		t.Fatal("the session is not stored as its HMAC")
	}
	sb := f.session("b@example.org")
	ab := f.start(sb)["attempt"].(string)
	if w := f.file(sa, ab); w.Code == 200 {
		t.Fatal("one address's session opened another's attempt")
	}
	if _, err := f.final.Submit(ctx, sa, ab, map[string]string{}); !errors.Is(err, ErrAttempt) {
		t.Fatalf("submit across addresses: %v", err)
	}
	if err := f.final.IssueBadge(ctx, sa, ab, "Ada Lovelace", []byte("n")); err == nil {
		t.Fatal("badge across addresses")
	}
	// A link mailed to an address that is then deleted is dead, and so is
	// its session.
	if w := f.file(sb, ab); w.Code != 200 {
		t.Fatal("own attempt refused")
	}
	var bid int64
	var lookup []byte
	f.st.db.QueryRow(`SELECT id, lookup FROM addresses WHERE lookup = ?`, f.keys.LookupOf("b@example.org")).Scan(&bid, &lookup)
	f.st.Tx(ctx, func(tx *sql.Tx) error { return deleteAddress(tx, bid, lookup, false, f.now.Unix()) })
	if w := f.file(sb, ab); w.Code == 200 {
		t.Fatal("a deleted address's session still works")
	}
	f.st.db.QueryRow(`SELECT count(*) FROM attempts WHERE address_id = ?`, bid).Scan(&n)
	if n != 0 {
		t.Fatal("a deleted address's attempts were kept")
	}
	// Sessions end after 8 hours, and a link after 30 minutes.
	f.now = f.now.Add(8*time.Hour + time.Second)
	if _, err := f.final.Start(ctx, sa, []byte("n")); !errors.Is(err, ErrSession) {
		t.Fatalf("an 8-hour-old session: %v", err)
	}
	f.request("a@example.org")
	tok = tokenIn(t, f.sender.last(t).Body, "/final/#t=")
	f.now = f.now.Add(31 * time.Minute)
	if _, err := f.final.OpenSession(ctx, tok); !errors.Is(err, ErrLink) {
		t.Fatalf("a 31-minute-old link: %v", err)
	}
}

func TestFinalSubmitCaps(t *testing.T) {
	f := newFinalRig(t)
	f.on("final")
	f.verified("cap@example.org")
	sess := f.session("cap@example.org")
	a := f.start(sess)
	att := a["attempt"].(string)
	long := answersFor(a, strings.Repeat("x", finalAnswerMax+1))
	if w, _ := f.do("POST", "/v1/final/submit", map[string]any{"session": sess, "attempt": att, "answers": long}, "192.0.2.10"); w.Code != 400 {
		t.Fatalf("an over-long answer: %d", w.Code)
	}
	big := map[string]any{"session": sess, "attempt": att, "answers": answersFor(a, "x"), "pad": strings.Repeat("p", submitBodyMax)}
	if w, _ := f.do("POST", "/v1/final/submit", big, "192.0.2.10"); w.Code != 400 {
		t.Fatalf("a body over 8 kB: %d", w.Code)
	}
	if w, _ := f.do("POST", "/v1/final/submit", map[string]any{"session": sess, "attempt": att, "answers": "nope"}, "192.0.2.10"); w.Code != 400 {
		t.Fatalf("answers not an object: %d", w.Code)
	}
	// None of those used the one submit.
	if out := f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": att, "answers": answersFor(a, "right")}); out["result"] != "pass" {
		t.Fatalf("submit: %v", out)
	}
}

// The real grading path (no stand-in): nonsense answers fail.
func TestFinalRealGradeFailsNonsense(t *testing.T) {
	f := newFinalRig(t)
	gradePlan = func(p *learnfinal.Plan, a map[string]string) int { return p.Grade(a) }
	f.on("final")
	f.verified("real@example.org")
	sess := f.session("real@example.org")
	a := f.start(sess)
	if out := f.must("/v1/final/submit", map[string]any{"session": sess, "attempt": a["attempt"], "answers": answersFor(a, "zzz-not-an-answer")}); out["result"] != "fail" {
		t.Fatalf("nonsense answers: %v", out)
	}
}

func TestBadgeNeedsAPassAndTheSwitch(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final")
	f.verified("p@example.org")
	sess, att := f.passed("p@example.org")
	if err := f.final.IssueBadge(ctx, sess, att, "Ada Lovelace", []byte("n")); !errors.Is(err, ErrBadgeOff) {
		t.Fatalf("badge while off: %v", err)
	}
	// The pass waits: a new link and start bring it back for the badge.
	f.now = f.now.Add(2 * time.Hour)
	sess = f.session("p@example.org")
	a := f.start(sess)
	if a["status"] != "passed" || a["questions"] != nil || a["badge_open"] != false {
		t.Fatalf("start after a pass: %v", a)
	}
	f.on("badge")
	if err := f.final.IssueBadge(ctx, sess, att, "Ada Lovelace", []byte("n")); !errors.Is(err, ErrAttempt) {
		t.Fatalf("the old attempt id after start: %v", err)
	}
	if err := (&Owner{Store: f.st, Keys: f.keys}).Pause(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if err := f.final.IssueBadge(ctx, sess, a["attempt"].(string), "Ada Lovelace", []byte("n")); !errors.Is(err, ErrPaused) {
		t.Fatalf("badge while paused: %v", err)
	}
	f.st.db.Exec(`DELETE FROM state WHERE key = 'paused'`)
	if err := f.final.IssueBadge(ctx, sess, a["attempt"].(string), "Signalith Admin", []byte("n")); err == nil {
		t.Fatal("a deny-listed name was signed")
	}
	if err := f.final.IssueBadge(ctx, sess, a["attempt"].(string), "Ada Lovelace", []byte("n")); err != nil {
		t.Fatal(err)
	}
	// A failed attempt gets no badge.
	f.verified("q@example.org")
	s2 := f.session("q@example.org")
	b := f.start(s2)
	f.must("/v1/final/submit", map[string]any{"session": s2, "attempt": b["attempt"], "answers": answersFor(b, "wrong")})
	if err := f.final.IssueBadge(ctx, s2, b["attempt"].(string), "Grace Hopper", []byte("n")); !errors.Is(err, ErrAttempt) {
		t.Fatalf("badge for a fail: %v", err)
	}
}

func TestBadgeNameRules(t *testing.T) {
	ok := map[string]string{
		"Ada Lovelace":              "Ada Lovelace",
		"  Ada   Lovelace ":         "Ada Lovelace",
		"J.R.R. Tolkien":            "J.R.R. Tolkien",
		"Seán O'Brien":              "Seán O'Brien",
		"Seán O’Brien":              "Seán O'Brien",
		"Anne-Marie Dupont":         "Anne-Marie Dupont",
		"José Martínez":             "José Martínez",
		"Jose\u0301 Marti\u0301nez": "José Martínez", // NFKC composes
		"Ｊｏｈｎ Ｓｍｉｔｈ":                "John Smith",    // fullwidth folds
		"Иван Петров":               "Иван Петров",
		"Ivan Иванов":               "Ivan Иванов",
		"山田 さくら":                    "山田 さくら",
		"김민준":                       "김민준",
		"Ἀλέξανδρος":                "Ἀλέξανδρος",
		"محمد علي":                  "محمد علي",
		"देवनागरी नाम":              "देवनागरी नाम",
		"Li":                        "Li",
		"Stafford Smith":            "Stafford Smith",   // contains "staff", not the word
		"Adminah Jones":             "Adminah Jones",    // contains "admin", not the word
		"Verity Supporter":          "Verity Supporter", // not a deny word
	}
	for in, want := range ok {
		got, err := CleanBadgeName(in)
		if err != nil || got != want {
			t.Errorf("CleanBadgeName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "A", " ", "..", "-- --", strings.Repeat("a", 65),
		"Agent 007", "R2D2", "Ada ٣", "Ada ½",
		"https://evil.example", "www Example", "ada@example.org", "example.com", "Ada Lovelace.io",
		"Signalith", "signalith fan", "SIGNALITH", "Anthropic Staff", "admin", "Ada Admin", "The Administrator",
		"Official", "Support Team", "Moderator Bob", "Verified Learner", "Mr-Admin", "Ada.Staff",
		"Sіgnalith",               // Cyrillic і inside a Latin word
		"Аdmin",                   // Cyrillic А
		"Αdmin",                   // Greek Alpha
		"adrnin",                  // rn for m
		"ADMlN",                   // l for I
		"S i g n a l i t h",       // spaced out
		"Ádmín",                   // marks dropped
		"Ad\u200Bmin",             // zero-width space
		"Ada\u200DLovelace",       // zero-width joiner
		"Ada\u202ELovelace",       // right-to-left override
		"Ada\u2066Lovelace\u2069", // isolates
		"Ada\u00ADLovelace",       // soft hyphen
		"Ada\uFEFFLovelace",       // BOM
		"Ada\u034FLovelace",       // combining grapheme joiner
		"Ada\uFE0F Lovelace",      // variation selector
		"Ada\u3164Lovelace",       // Hangul filler
		"Ada\tLovelace", "Ada\nLovelace", "Ada\x00",
		"\u0301Ada",                            // starts with a mark
		"Ada\u0346\u034A\u034B\u034C Lovelace", // four marks on one letter (FB-09)
		"Ada <b>", "Ada & Co", "Ada \"Lady\"", "Ada_Lovelace", "Ada!", "Ada (Lady)",
		"Иван Ἀλέξανδρος", // two other scripts
		"Ivan Иванов Ἀλέξανδρος",
		"Ada\U000E0041",  // tag character
		"Ada \U0001F600", // emoji
		"Ada\uE000",      // private use
		"\xffAda",        // invalid UTF-8
	}
	for _, in := range bad {
		if got, err := CleanBadgeName(in); err == nil {
			t.Errorf("CleanBadgeName(%q) accepted as %q", in, got)
		} else if _, ok := err.(showable); !ok {
			t.Errorf("CleanBadgeName(%q): error %v is not showable", in, err)
		}
	}
}

// The badge key: made once with O_EXCL, 0600, announced to the owner once,
// refused when anyone else can read it, and never in a backup (D4).
func TestBadgeKeyFileAndBackup(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	info, err := f.final.EnsureBadgeKey(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := f.final.EnsureBadgeKey(ctx, false); err != nil || again != info {
		t.Fatalf("the key changed: %v", err)
	}
	f.drain(t)
	if n := mailsWith(f.sender.sent, info.Kid); n != 1 || mailsWith(f.sender.sent, info.Fingerprint) != 1 {
		t.Fatalf("%d mails name the new key; want 1 with kid and fingerprint", n)
	}
	fi, err := os.Lstat(f.final.Badge.Path)
	if err != nil || (keyModeMask != 0 && fi.Mode().Perm() != 0o600) {
		t.Fatalf("badge.key mode %v, %v", fi.Mode(), err)
	}
	seed, _ := os.ReadFile(f.final.Badge.Path)
	// A key file others can read is refused (Unix modes only; the service
	// runs on Linux).
	if keyModeMask != 0 {
		os.Chmod(f.final.Badge.Path, 0o644)
		if _, err := (&BadgeKey{Path: f.final.Badge.Path}).Info(); err == nil {
			t.Fatal("a key file readable by others was used")
		}
		os.Chmod(f.final.Badge.Path, 0o600)
	}
	// A symlink is refused by O_NOFOLLOW, which exists on Unix only.
	if keyOpenFlags != 0 {
		link := filepath.Join(f.dir, "link.key")
		os.Symlink(f.final.Badge.Path, link)
		if _, err := (&BadgeKey{Path: link}).Info(); err == nil {
			t.Fatal("a symlinked key file was used")
		}
	}
	// A second process never overwrites it.
	if _, made, err := (&BadgeKey{Path: f.final.Badge.Path}).Ensure(f.now); err != nil || made {
		t.Fatalf("Ensure on an existing key: made %v, %v", made, err)
	}
	// Backups hold the database and data keys, never the badge key.
	id, _ := age.GenerateX25519Identity()
	if err := SetBackupKey(ctx, f.st, f.keys, f.now, id.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	b, err := MakeBackup(ctx, f.st, filepath.Join(f.dir, "keys"), f.dir, f.now)
	if err != nil {
		t.Fatal(err)
	}
	bun, err := openBackup(b, id)
	if err != nil {
		t.Fatal(err)
	}
	hexSeed := strings.Fields(string(seed))[0]
	raw, _ := hex.DecodeString(hexSeed)
	if bytes.Contains(bun.raw, []byte(hexSeed)) || bytes.Contains(bun.raw, raw) {
		t.Fatal("the backup holds the badge key")
	}
	for name := range bun.files {
		if strings.Contains(name, "badge") {
			t.Fatalf("backup has %s", name)
		}
	}
}

// Only /v1/lists/check answers another origin, and only signalith.io.
func TestListsCheckCORSOnlyThere(t *testing.T) {
	f := newFinalRig(t)
	f.on("final", "badge")
	w, out := f.do("GET", "/v1/lists/check?h="+strings.Repeat("ab", 32), nil, "192.0.2.10")
	if w.Code != 200 || out["state"] != "unknown" || w.Header().Get("Access-Control-Allow-Origin") != "https://signalith.io" {
		t.Fatalf("lists/check: %d %v %v", w.Code, out, w.Header())
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "" || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("lists/check headers")
	}
	for _, q := range []string{"", "?h=" + strings.Repeat("AB", 32), "?h=" + strings.Repeat("a", 63), "?h=" + strings.Repeat("a", 65), "?h=" + strings.Repeat("g", 64), "?h=" + strings.Repeat("a", 64) + "&h=" + strings.Repeat("b", 64), "?h=" + strings.Repeat("a", 64) + "&x=1"} {
		if w, _ := f.do("GET", "/v1/lists/check"+q, nil, "192.0.2.10"); w.Code != 400 {
			t.Errorf("lists/check%s: %d", q, w.Code)
		}
	}
	for _, p := range []struct{ method, path string }{{"GET", "/v1/challenge"}, {"GET", "/v1/badge-key"}, {"GET", "/final/"}, {"POST", "/v1/final/start"}, {"POST", "/v1/final/request"}, {"POST", "/v1/badge/issue"}, {"POST", "/v1/final/file"}} {
		w, _ := f.do(p.method, p.path, map[string]any{}, "192.0.2.10")
		if v := w.Header().Get("Access-Control-Allow-Origin"); v != "" {
			t.Errorf("%s %s has CORS %q", p.method, p.path, v)
		}
	}
	// A cross-site POST is still refused, the final's routes included.
	req := httptest.NewRequest("POST", "/v1/final/start", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://signalith.io")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST to the final: %d", rec.Code)
	}
	for i := 0; i < 70; i++ {
		w, _ = f.do("GET", "/v1/lists/check?h="+strings.Repeat("ab", 32), nil, "198.18.0.1")
	}
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatalf("lists/check is not limited per network: %d", w.Code)
	}
}

func TestFinalPageIsServedUnderTheCSP(t *testing.T) {
	f := newFinalRig(t)
	w, _ := f.do("GET", "/final/", nil, "192.0.2.10")
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("/final/: %d", w.Code)
	}
	if strings.Contains(body, "<script>") || regexp.MustCompile(`<script(?: [^>]*)?>[^<]`).MatchString(body) || strings.Contains(body, " on") && regexp.MustCompile(`\son[a-z]+=`).MatchString(body) || strings.Contains(body, "style=") {
		t.Fatal("the final page has inline script or style")
	}
	for _, s := range []string{"completion badge, not a certification", "does not show who sat at the keyboard", "solve them with a script"} {
		if !strings.Contains(body, s) {
			t.Errorf("the final page does not say %q", s)
		}
	}
}

func TestDigestCountsTheFinalAndWarnsOnExcessBadges(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	j := f.jobs(t)
	f.on("final", "badge")
	f.verified("d@example.org")
	f.passed("d@example.org")
	if err := j.Digest(ctx); err != nil {
		t.Fatal(err)
	}
	f.drain(t)
	m := f.sender.last(t)
	if !strings.Contains(m.Body, "Final exam: on; badges: on") || !strings.Contains(m.Body, "1 started, 1 passed, 0 failed") || strings.Contains(m.Body, "more badges") {
		t.Fatalf("digest:\n%s", m.Body)
	}
	// A badge on the list with no pass behind it: only a forger could.
	f.st.db.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, bytes.Repeat([]byte{1}, 32), f.now.Unix())
	f.st.db.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, bytes.Repeat([]byte{2}, 32), f.now.Unix())
	before := len(f.sender.sent)
	if err := j.Digest(ctx); err != nil {
		t.Fatal(err)
	}
	f.drain(t)
	if n := mailsWith(f.sender.sent[before:], "More badges were issued (2) than attempts passed (1)"); n != 1 {
		t.Fatalf("%d excess alerts", n)
	}
	if n := mailsWith(f.sender.sent[before:], "WARNING: more badges stand"); n != 1 {
		t.Fatal("the digest does not warn")
	}
}

func TestLongMailLinesAreQuotedPrintable(t *testing.T) {
	long := BadgeLinkBase + strings.Repeat("A", 1500)
	m := buildMessage("learn@signalith.io", "", Message{To: "a@b.c", Subject: "s", Body: "x\n" + long + "\n", Attach: []byte("jws"), AttachName: "badge.jws", AttachType: "application/jose"}, time.Unix(0, 0))
	for _, l := range strings.Split(string(m), "\r\n") {
		if len(l) > 998 {
			t.Fatalf("a mail line of %d bytes", len(l))
		}
	}
	if !bytes.Contains(m, []byte("Content-Transfer-Encoding: quoted-printable")) || !bytes.Contains(m, []byte("Content-Type: application/jose\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"badge.jws\"")) {
		t.Fatalf("mail:\n%s", m)
	}
	short := buildMessage("learn@signalith.io", "", Message{To: "a@b.c", Subject: "s", Body: "short"}, time.Unix(0, 0))
	if !bytes.Contains(short, []byte("Content-Transfer-Encoding: 8bit")) {
		t.Fatal("short mail no longer 8bit")
	}
}

// The owner page's switches and revoke go through passkey actions, and
// each mails the owner.
func TestOwnerTurnsTheFinalOnAndRevokes(t *testing.T) {
	p := newPocRig(t)
	p.srv.Final.Badge.Path = filepath.Join(p.dir, "badge.key")
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)
	for _, path := range []string{"/v1/owner/action"} {
		if c, _, _ := p.postFrom("198.51.100.9", path, map[string]any{"action": "final-on"}, false); c != 401 {
			t.Fatalf("%s without a session: %d", path, c)
		}
	}
	p.signIn(phone)
	for _, a := range []string{"final-on", "badge-on"} {
		if c, o := p.action(hw, a, nil); c != 200 {
			t.Fatalf("%s: %d %v", a, c, o)
		}
	}
	st := p.must("/v1/owner/status", map[string]any{})
	fin := st["final"].(map[string]any)
	bk, _ := st["badge_key"].(map[string]any)
	if fin["final_on"] != true || fin["badge_on"] != true || bk == nil || bk["kid"] == "" {
		t.Fatalf("status: %v", st)
	}
	p.drain(t)
	for _, s := range []string{"The final exam was turned on", "Badge issuing was turned on", bk["kid"].(string)} {
		if mailsWith(p.sender.sent, s) != 1 {
			t.Fatalf("no owner mail with %q", s)
		}
	}
	h := strings.Repeat("cd", 32)
	b, _ := hex.DecodeString(h)
	p.st.db.Exec(`INSERT INTO badges(hash, issued_at) VALUES(?, ?)`, b, time.Now().Unix())
	if c, o := p.action(hw, "revoke-badge", map[string]any{"hash": h}); c != 200 {
		t.Fatalf("revoke: %d %v", c, o)
	}
	if c, _ := p.action(hw, "revoke-badge", map[string]any{"hash": "nope"}); c != 400 {
		t.Fatal("revoke of a malformed hash")
	}
	if c, o := p.action(phone, "final-off", nil); c != 200 {
		t.Fatalf("final-off: %d %v", c, o)
	}
	var kinds string
	p.st.db.QueryRow(`SELECT group_concat(kind, ',') FROM events WHERE kind LIKE 'final.%' OR kind LIKE 'badge.%'`).Scan(&kinds)
	if kinds != "badge.key,final.on,badge.on,badge.revoked,final.off" && kinds != "final.on,badge.key,badge.on,badge.revoked,final.off" {
		t.Fatalf("events: %s", kinds)
	}
}

// A lost badge is mailed again: the same badge, rebuilt from the kept badge
// id and issue time and the name typed exactly as before. Another name
// gets nothing, wrong names are limited, nothing new is listed, and a
// revoked badge is not sent again (design section 6).
func TestLostBadgeIsMailedAgain(t *testing.T) {
	f := newFinalRig(t)
	ctx := context.Background()
	f.on("final", "badge")
	for _, a := range []string{"Grace@example.org", "Ada@example.org", "Mary@example.org"} {
		f.verified(a)
	}
	sess, att := f.passed("Grace@example.org")
	f.must("/v1/badge/issue", map[string]any{"session": sess, "attempt": att, "name": "Grace Hopper"})
	f.drain(t)
	first := string(f.sender.last(t).Attach)

	// The page comes back to the pass, under a new attempt id.
	out := f.must("/v1/final/start", map[string]any{"session": sess})
	if out["badge_issued"] != true || out["reissue"] != true {
		t.Fatalf("start: %v", out)
	}
	att = out["attempt"].(string)

	// Another name, or the same one typed differently, gets nothing.
	for _, name := range []string{"Grace Brewster Hopper", "grace hopper", "Ada Lovelace"} {
		w, body := f.do("POST", "/v1/badge/reissue", map[string]any{"session": sess, "attempt": att, "name": name}, "192.0.2.10")
		if w.Code == 200 || !strings.Contains(body["error"].(string), "does not match") {
			t.Fatalf("reissue as %q: %d %v", name, w.Code, body)
		}
	}
	if n := f.drain(t); n != 0 {
		t.Fatalf("%d mails after wrong names", n)
	}
	// The same name gets the same badge, by its own mail.
	f.must("/v1/badge/reissue", map[string]any{"session": sess, "attempt": att, "name": "  Grace   Hopper "})
	if n := f.drain(t); n != 1 {
		t.Fatalf("%d mails after a reissue; want 1", n)
	}
	m := f.sender.last(t)
	if string(m.Attach) != first || !strings.Contains(m.Subject, "again") || m.AttachName != "badge.jws" {
		t.Fatalf("reissue mail: subject %q, same badge %v", m.Subject, string(m.Attach) == first)
	}
	// Nothing new on the lists, and the name is still not stored.
	lists, err := f.final.Lists(ctx)
	if err != nil || len(lists.Issued) != 1 || len(lists.Revoked) != 0 {
		t.Fatalf("lists after a reissue: %+v %v", lists, err)
	}
	f.st.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	for _, p := range []string{"learn.db", "learn.db-wal"} {
		if b, err := os.ReadFile(filepath.Join(f.dir, p)); err == nil && bytes.Contains(b, []byte("Hopper")) {
			t.Fatalf("the name is stored in %s", p)
		}
	}
	// A day's reissue asks per pass, wrong names included, are limited:
	// three wrong and one right so far, one more is allowed. The limit is
	// checked before the name, so a sixth ask is refused as too often
	// whether its name is right or wrong.
	f.must("/v1/badge/reissue", map[string]any{"session": sess, "attempt": att, "name": "Grace Hopper"})
	for _, name := range []string{"Ada Lovelace", "Grace Hopper"} {
		if w, body := f.do("POST", "/v1/badge/reissue", map[string]any{"session": sess, "attempt": att, "name": name}, "192.0.2.10"); w.Code == 200 || !strings.Contains(body["error"].(string), "too often") {
			t.Fatalf("reissue ask past the limit as %q: %d %v", name, w.Code, body)
		}
	}
	f.drain(t)
	// A revoked badge is not mailed again.
	sess, att = f.passed("Ada@example.org")
	f.must("/v1/badge/issue", map[string]any{"session": sess, "attempt": att, "name": "Ada Lovelace"})
	f.drain(t)
	_, payload, _ := decodeJWS(t, string(f.sender.last(t).Attach))
	if err := f.final.Revoke(ctx, BadgeHash(payload)); err != nil {
		t.Fatal(err)
	}
	att = f.must("/v1/final/start", map[string]any{"session": sess})["attempt"].(string)
	if w, body := f.do("POST", "/v1/badge/reissue", map[string]any{"session": sess, "attempt": att, "name": "Ada Lovelace"}, "192.0.2.10"); w.Code == 200 || !strings.Contains(body["error"].(string), "cannot be mailed again") {
		t.Fatalf("reissue of a revoked badge: %d %v", w.Code, body)
	}
	// A pass without a badge cannot ask for one this way.
	sess2, att2 := f.passed("Mary@example.org")
	if w, _ := f.do("POST", "/v1/badge/reissue", map[string]any{"session": sess2, "attempt": att2, "name": "Mary Somerville"}, "192.0.2.11"); w.Code == 200 {
		t.Fatal("a pass without a badge got one through reissue")
	}
}

// A database made before the badge reference existed gets the column when
// it is opened, and its attempts read as passes that cannot be reissued.
func TestOldDatabaseGetsTheBadgeRefColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`ALTER TABLE attempts DROP COLUMN badge_ref`); err != nil {
		t.Fatal(err)
	}
	st.db.Exec(`INSERT INTO attempts(id, address_id, ref, plan, issued_at, deadline, status, badge_issued) VALUES(x'01', 1, x'', x'', 1, 2, 'passed', 1)`)
	st.Close()
	st, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a, err := scanAttempt(st.db.QueryRow(`SELECT ` + attemptCols + ` FROM attempts`))
	if err != nil || a.badgeDone != 1 || len(a.badgeRef) != 0 {
		t.Fatalf("old attempt: %+v %v", a, err)
	}
}
