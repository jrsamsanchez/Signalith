// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

type fakeSender struct {
	mu   sync.Mutex
	sent []Message
}

func (f *fakeSender) Send(_ context.Context, m Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	return nil
}

func (f *fakeSender) last(t *testing.T) Message {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		t.Fatal("no mail sent")
	}
	return f.sent[len(f.sent)-1]
}

type rig struct {
	dir    string
	st     *Store
	keys   *Keys
	gate   *Gate
	mailer *Mailer
	sender *fakeSender
	now    time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKeys(keysDir); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKeys(keysDir); err == nil {
		t.Fatal("GenerateKeys replaced existing keys")
	}
	k, err := LoadKeys(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(filepath.Join(dir, "learn.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	r := &rig{dir: dir, st: st, keys: k, sender: &fakeSender{}, now: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return r.now }
	r.gate = &Gate{Store: st, Keys: k, Now: clock}
	r.mailer = &Mailer{Store: st, Keys: k, Sender: r.sender, BaseURL: "https://learn.example", Owner: st.OwnerAddress, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: clock}
	return r
}

// solve finds a proof-of-work solution, as the page does.
func solve(t *testing.T, ch string) string {
	t.Helper()
	bits := ChallengeBits
	if parts := strings.Split(ch, "."); len(parts) == 4 {
		bits, _ = strconv.Atoi(parts[2])
	}
	for i := 0; i < 1<<26; i++ {
		s := strconv.Itoa(i)
		if leadingZeroBits(sha256.Sum256([]byte(ch+":"+s))) >= bits {
			return s
		}
	}
	t.Fatal("no solution")
	return ""
}

func (r *rig) enrol(t *testing.T, addr string, net string) error {
	t.Helper()
	ch := r.gate.Challenge()
	return r.gate.Enrol(context.Background(), addr, false, ch, solve(t, ch), []byte(net))
}

func (r *rig) drain(t *testing.T) int {
	t.Helper()
	n, err := r.mailer.Drain(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func tokenIn(t *testing.T, body, marker string) string {
	t.Helper()
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("no %q in mail:\n%s", marker, body)
	}
	rest := body[i+len(marker):]
	if j := strings.IndexAny(rest, "\r\n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

func TestEnrolVerifyLeave(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.enrol(t, "Ada.Lovelace@Example.ORG", "192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	if r.drain(t) != 1 {
		t.Fatal("verification mail not sent")
	}
	m := r.sender.last(t)
	if m.To != "Ada.Lovelace@example.org" {
		t.Fatalf("mail went to %q; the address is mailed as typed, domain lowercased", m.To)
	}
	tok := tokenIn(t, m.Body, "/verify/#t=")
	addr, err := r.gate.PeekVerify(ctx, tok)
	if err != nil || addr != "Ada.Lovelace@example.org" {
		t.Fatalf("peek = %q, %v", addr, err)
	}
	pass, err := r.gate.Verify(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.gate.Verify(ctx, tok); err != ErrLink {
		t.Fatalf("a verification link worked twice: %v", err)
	}
	checkPass(t, r.keys, pass, r.now)
	c, _ := r.st.Counts(ctx)
	if c.Verified != 1 || c.Unverified != 0 {
		t.Fatalf("counts after verify: %+v", c)
	}
	// The stored address is encrypted: the raw database holds no address.
	var enc []byte
	r.st.db.QueryRow(`SELECT enc FROM addresses`).Scan(&enc)
	if bytes.Contains(enc, []byte("Lovelace")) {
		t.Fatal("address stored in clear")
	}
	del := tokenIn(t, m.Body, "/leave/#delete=")
	if err := r.gate.Leave(ctx, "delete", del); err != nil {
		t.Fatal(err)
	}
	c, _ = r.st.Counts(ctx)
	if c.Verified != 0 || c.Deleted != 1 {
		t.Fatalf("counts after delete: %+v", c)
	}
	if err := r.gate.Leave(ctx, "delete", del); err != ErrLink {
		t.Fatalf("a delete link worked twice: %v", err)
	}
}

func checkPass(t *testing.T, k *Keys, pass string, now time.Time) {
	t.Helper()
	parts := strings.Split(pass, ".")
	if len(parts) != 3 {
		t.Fatalf("pass %q is not a compact JWS", pass)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if !ed25519.Verify(k.Pass.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("pass signature does not verify")
	}
	body, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var p map[string]any
	json.Unmarshal(body, &p)
	if len(p) != 2 || p["exp"] == nil || p["iat"] == nil {
		t.Fatalf("pass carries more than its times: %s", body)
	}
	head, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if !strings.Contains(string(head), k.PassKeyID()) {
		t.Fatalf("pass header %s has no kid", head)
	}
}

func TestEnrolLimitsAreSilentPerAddressAndHonestPerNetwork(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 5; i++ {
		if err := r.enrol(t, "victim+"+strconv.Itoa(i)+"@example.org", "198.51.100.0/24"); err != nil {
			t.Fatalf("enrol %d: %v (per-address limits must be silent)", i, err)
		}
	}
	if n := r.drain(t); n != 1 {
		t.Fatalf("%d mails went to one mailbox through plus tags in an hour; want 1", n)
	}
	r2 := newRig(t)
	var err error
	for i := 0; i < perNetworkHour+1; i++ {
		err = r2.enrol(t, "person"+strconv.Itoa(i)+"@example.org", "203.0.113.0/24")
	}
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("network limit answered %v; want the honest ErrBusy", err)
	}
}

// A silent refusal must still spend the challenge and count the network,
// or one solved challenge could be replayed against a limit for free.
func TestSilentRefusalStillSpendsTheChallenge(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.enrol(t, "one@example.org", "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	ch := r.gate.Challenge()
	sol := solve(t, ch)
	if err := r.gate.Enrol(ctx, "one@example.org", false, ch, sol, []byte("198.51.100.0/24")); err != nil {
		t.Fatalf("per-address limit must be silent: %v", err)
	}
	var spent, netRows int
	r.st.db.QueryRow(`SELECT count(*) FROM spent`).Scan(&spent)
	r.st.db.QueryRow(`SELECT count(*) FROM limit_log WHERE kind = 'net'`).Scan(&netRows)
	if spent != 2 || netRows != 2 {
		t.Fatalf("after a silent refusal: %d spent challenges, %d network rows; want 2 and 2", spent, netRows)
	}
}

func TestChallengeCannotBeReusedOrForged(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	ch := r.gate.Challenge()
	sol := solve(t, ch)
	if err := r.gate.Enrol(ctx, "a@example.org", false, ch, sol, []byte("n1")); err != nil {
		t.Fatal(err)
	}
	r.gate.Enrol(ctx, "b@example.org", false, ch, sol, []byte("n1"))
	forged := strings.Replace(ch, ch[:4], "AAAA", 1)
	r.gate.Enrol(ctx, "c@example.org", false, forged, solve(t, forged), []byte("n1"))
	r.gate.Enrol(ctx, "d@example.org", false, r.gate.Challenge(), "0", []byte("n1"))
	if n := r.drain(t); n != 1 {
		t.Fatalf("%d mails sent; a spent, forged or unsolved challenge must send nothing", n)
	}
}

func TestSuppressedAddressGetsNothing(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.enrol(t, "x@example.org", "n")
	r.drain(t)
	never := tokenIn(t, r.sender.last(t).Body, "/leave/#never=")
	if err := r.gate.Leave(ctx, "never", never); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(48 * time.Hour)
	if err := r.enrol(t, "x@example.org", "n2"); err != nil {
		t.Fatal(err)
	}
	if n := r.drain(t); n != 0 {
		t.Fatal("a never-mail address was mailed again")
	}
}

func TestCleanAddress(t *testing.T) {
	for _, bad := range []string{"", "a", "a@", "@b.c", "a@b", "Ada <a@b.c>", "a@b.c\r\nBcc: x@y.z", "a b@c.d", `"a"@b.c`, strings.Repeat("a", 250) + "@b.cd", "a@b.c,d@e.f"} {
		if _, err := CleanAddress(bad); err == nil {
			t.Errorf("CleanAddress(%q) accepted", bad)
		}
	}
	if got, err := CleanAddress(" Ada@EXAMPLE.org "); err != nil || got != "Ada@example.org" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestMessageHeadersHoldNoLearnerText(t *testing.T) {
	m := buildMessage("learn@signalith.io", "", Message{To: "a@b.c", Subject: "Hi\r\nBcc: evil@x.y", Body: "line\nline"}, time.Unix(0, 0))
	head := string(m[:bytes.Index(m, []byte("\r\n\r\n"))])
	if strings.Contains(head, "\r\nBcc:") {
		t.Fatalf("header injection:\n%s", head)
	}
	if !strings.Contains(string(m), "line\r\nline") {
		t.Fatal("body lines not CRLF")
	}
}

func TestEventChain(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		r.st.Tx(ctx, func(tx *sql.Tx) error { return event(tx, r.now, "k", strconv.Itoa(i)) })
	}
	if bad, err := r.st.VerifyEvents(ctx); err != nil || bad != 0 {
		t.Fatalf("chain broken at %d: %v", bad, err)
	}
	r.st.db.Exec(`UPDATE events SET detail = 'changed' WHERE seq = 2`)
	if bad, _ := r.st.VerifyEvents(ctx); bad != 2 {
		t.Fatalf("a changed entry was not found (got %d)", bad)
	}
}

func TestBackupRoundTrip(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.enrol(t, "keep@example.org", "n")
	id, _ := age.GenerateX25519Identity()
	if err := SetBackupKey(ctx, r.st, r.keys, r.now, id.Recipient().String()); err != nil {
		t.Fatal(err)
	}
	b, err := MakeBackup(ctx, r.st, filepath.Join(r.dir, "keys"), r.dir, r.now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("keep@")) || bytes.Contains(b, []byte("SQLite")) {
		t.Fatal("backup not encrypted")
	}
	other, _ := age.GenerateX25519Identity()
	if _, err := openBackup(b, other); err == nil {
		t.Fatal("a wrong recovery code opened the backup")
	}
	bun, err := openBackup(b, id)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(r.dir, "restored")
	os.MkdirAll(out, 0o700)
	if err := Unpack(bun.raw, filepath.Join(out, "learn.db"), out); err != nil {
		t.Fatal(err)
	}
	st2, err := OpenStore(filepath.Join(out, "learn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	k2, err := LoadKeys(out)
	if err != nil {
		t.Fatal(err)
	}
	var enc, lookup []byte
	if err := st2.db.QueryRow(`SELECT enc, lookup FROM addresses`).Scan(&enc, &lookup); err != nil {
		t.Fatal(err)
	}
	if a, err := k2.OpenEmail(enc, lookup); err != nil || a != "keep@example.org" {
		t.Fatalf("restored address = %q, %v", a, err)
	}
}

func TestServerRefusesCrossSiteAndHidesEverythingBeforeSetup(t *testing.T) {
	r := newRig(t)
	o := &Owner{Store: r.st, Keys: r.keys, RPID: "learn.example", Origin: "https://learn.example"}
	srv := &Server{Gate: r.gate, Owner: o, Setup: &Setup{Store: r.st, Keys: r.keys, Owner: o, CodeFile: filepath.Join(r.dir, "code")},
		Jobs: &Jobs{Store: r.st, Keys: r.keys}, Origin: "https://learn.example", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	h := srv.Handler()
	do := func(method, path, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := do("GET", "/start/", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("start page before setup: %d", w.Code)
	}
	if w := do("GET", "/setup/", ""); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("setup page: %d, CSP %q", w.Code, w.Header().Get("Content-Security-Policy"))
	}
	if w := do("POST", "/v1/setup/begin", "https://evil.example"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST: %d", w.Code)
	}
	WriteCode(srv.Setup.CodeFile, "ABCD-EFGH", time.Now())
	if w := do("POST", "/v1/setup/begin", "https://learn.example"); w.Code != http.StatusBadRequest {
		t.Fatalf("wrong setup code: %d", w.Code)
	}
	sess, err := srv.Setup.Begin(context.Background(), "abcd efgh")
	if err != nil || !srv.Setup.Check(context.Background(), sess) {
		t.Fatalf("setup code: %v", err)
	}
	if err := srv.Setup.Finish(context.Background()); err == nil {
		t.Fatal("setup finished without passkeys")
	}
}

// TestSignUpEndToEndOverHTTP walks a learner through the real routes over
// a real socket, as the pages do: challenge, proof-of-work, enrol, the
// mail, peek, confirm, the pass, then delete from the mailed link.
func TestSignUpEndToEndOverHTTP(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	o := &Owner{Store: r.st, Keys: r.keys, RPID: "127.0.0.1", Origin: "https://learn.example"}
	srv := &Server{Gate: r.gate, Owner: o, Setup: &Setup{Store: r.st, Keys: r.keys, Owner: o, CodeFile: filepath.Join(r.dir, "code")},
		Jobs: &Jobs{Store: r.st, Keys: r.keys}, Origin: "https://learn.example", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := r.st.SetState(ctx, "setup_done", []byte("1")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	call := func(method, path string, in any) (int, map[string]any) {
		t.Helper()
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, ts.URL+path, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://learn.example")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if cc := resp.Header.Get("Cache-Control"); strings.HasPrefix(path, "/v1/") && !strings.Contains(cc, "no-store") {
			t.Errorf("%s %s: Cache-Control %q", method, path, cc)
		}
		out := map[string]any{}
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if code, _ := call("GET", "/start/", nil); code != http.StatusOK {
		t.Fatalf("start page: %d", code)
	}
	code, ch := call("GET", "/v1/challenge", nil)
	if code != http.StatusOK {
		t.Fatalf("challenge: %d", code)
	}
	chal := ch["challenge"].(string)
	in := map[string]any{"email": "Learner@Example.org", "updates": true, "challenge": chal, "solution": solve(t, chal)}
	if code, out := call("POST", "/v1/enrol", in); code != http.StatusOK {
		t.Fatalf("enrol: %d %v", code, out)
	}
	// A replayed challenge gets the same constant answer, but no mail.
	call("POST", "/v1/enrol", in)
	if n := r.drain(t); n != 1 {
		t.Fatalf("%d mails sent; want 1", n)
	}
	m := r.sender.last(t)
	if m.To != "Learner@example.org" {
		t.Fatalf("mail went to %q", m.To)
	}
	tok := tokenIn(t, m.Body, "/verify/#t=")
	del := tokenIn(t, m.Body, "/leave/#delete=")

	if code, out := call("POST", "/v1/verify/peek", map[string]any{"t": tok}); code != http.StatusOK || out["email"] != "Learner@example.org" {
		t.Fatalf("peek: %d %v", code, out)
	}
	code, out := call("POST", "/v1/verify", map[string]any{"t": tok})
	if code != http.StatusOK || out["pass"] == "" {
		t.Fatalf("verify: %d %v", code, out)
	}
	if code, _ := call("POST", "/v1/verify", map[string]any{"t": tok}); code == http.StatusOK {
		t.Fatal("a confirmation link worked twice")
	}
	c, _ := r.st.Counts(ctx)
	if c.Verified != 1 || c.Updates != 1 {
		t.Fatalf("counts after confirm: %+v", c)
	}
	if code, out := call("GET", "/v1/pass-key", nil); code != http.StatusOK || out["kid"] != r.keys.PassKeyID() {
		t.Fatalf("pass key: %d %v", code, out)
	}
	if code, _ := call("GET", "/v1/health", nil); code != http.StatusOK {
		t.Fatalf("health from the server itself: %d", code)
	}

	if code, out := call("POST", "/v1/leave", map[string]any{"kind": "delete", "t": del}); code != http.StatusOK {
		t.Fatalf("delete: %d %v", code, out)
	}
	c, _ = r.st.Counts(ctx)
	if c.Verified != 0 || c.Deleted != 1 {
		t.Fatalf("counts after delete: %+v", c)
	}
	var left int
	r.st.db.QueryRow(`SELECT count(*) FROM addresses`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d address rows left after delete", left)
	}
}

// An address is mailed as typed, but found whatever case is typed later.
func TestAddressCaseFindsTheSameRow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.enrol(t, "Mixed.Case@Example.org", "192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	r.drain(t)
	if to := r.sender.last(t).To; to != "Mixed.Case@example.org" {
		t.Fatalf("mailed %q; want the address as typed", to)
	}
	r.now = r.now.Add(2 * time.Hour)
	if err := r.enrol(t, "mixed.case@example.org", "192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	if c, _ := r.st.Counts(ctx); c.Unverified != 1 {
		t.Fatalf("counts %+v: another case made a second row", c)
	}
	r.drain(t)
	r.now = r.now.Add(2 * time.Hour)
	ch := r.gate.Challenge()
	if err := r.gate.RequestLeave(ctx, "MIXED.CASE@EXAMPLE.ORG", ch, solve(t, ch), []byte("192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	if n := r.drain(t); n != 1 || !strings.Contains(r.sender.last(t).Body, "/leave/#delete=") {
		t.Fatalf("leave request in another case sent %d mails", n)
	}
}

// Only the pinned hardware key counts as one, whatever another
// credential's flags claim.
func TestHardwareIsOnePinnedCredential(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	o := &Owner{Store: r.st, Keys: r.keys}
	if err := r.st.SetState(ctx, "hardware_cred", []byte("key-1")); err != nil {
		t.Fatal(err)
	}
	if !o.isHardware(ctx, []byte("key-1")) || o.isHardware(ctx, []byte("key-2")) || o.isHardware(ctx, nil) {
		t.Fatal("hardware check is not pinned to one credential")
	}
}

// The honest "busy" answer for the daily budget depends only on totals,
// never on whether the address is known or confirmed (L3).
func TestBudgetAnswerSaysNothingAboutTheAddress(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.enrol(t, "known@example.org", "192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	r.drain(t)
	tok := tokenIn(t, r.sender.last(t).Body, "/verify/#t=")
	if _, err := r.gate.Verify(ctx, tok); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(2 * time.Hour)
	// Fill only the new-address budget: both kinds of caller hear the same.
	for i := 0; i < budgetNew; i++ {
		r.st.db.Exec(`INSERT INTO mail_log(address_id, at, verified) VALUES(0, ?, 0)`, r.now.Unix()-60)
	}
	known := r.enrol(t, "known@example.org", "198.51.100.0/24")
	unknown := r.enrol(t, "stranger@example.net", "203.0.113.0/24")
	if known != nil || unknown != nil {
		t.Fatalf("part-full budget: known %v, unknown %v; both must get the constant reply", known, unknown)
	}
	for i := 0; i < budgetVerified; i++ {
		r.st.db.Exec(`INSERT INTO mail_log(address_id, at, verified) VALUES(0, ?, 1)`, r.now.Unix()-60)
	}
	known = r.enrol(t, "known@example.org", "198.51.100.0/24")
	unknown = r.enrol(t, "other@example.net", "203.0.113.0/24")
	// Full budget: still the same constant reply for both (R3-01).
	if known != nil || unknown != nil {
		t.Fatalf("full budget: known %v, unknown %v; both must get the constant reply", known, unknown)
	}
}

// The limiter drops its least recently used keys, never all of them (L9).
func TestLimiterEvictsOldestNotEverything(t *testing.T) {
	l := newLimiter()
	if !l.allow("x", []byte("victim"), 1, time.Hour) || l.allow("x", []byte("victim"), 1, time.Hour) {
		t.Fatal("limit of one not kept")
	}
	for i := 0; i < limiterMax-10; i++ {
		l.allow("x", []byte(strconv.Itoa(i)), 1, time.Hour)
	}
	l.allow("x", []byte("victim"), 1, time.Hour) // touched: now recent
	for i := 0; i < 100; i++ {
		l.allow("y", []byte(strconv.Itoa(i)), 1, time.Hour)
	}
	if l.allow("x", []byte("victim"), 1, time.Hour) {
		t.Fatal("a flood of new keys reset a recently used limit")
	}
	if l.order.Len() > limiterMax {
		t.Fatalf("limiter holds %d keys", l.order.Len())
	}
}
