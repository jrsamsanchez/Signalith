// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Regression tests for the owner-side code review (O-01 to O-07), built
// from its proof-of-concept tests: the whole setup flow, sign-in and the
// owner actions over the HTTP routes with software authenticators.
package learnsvc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/fxamacker/cbor/v2"
)

const pocOrigin = "https://learn.example"

// pocKey is a software authenticator: it claims whatever flags it likes.
type pocKey struct {
	priv  *ecdsa.PrivateKey
	id    []byte
	be    bool // claims "backup eligible" (a synced passkey)
	count uint32
}

func newPocKey(be bool) *pocKey {
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 32)
	rand.Read(id)
	return &pocKey{priv: p, id: id, be: be}
}

func (k *pocKey) flags(at bool) byte {
	f := byte(0x01 | 0x04) // UP, UV
	if k.be {
		f |= 0x08 | 0x10
	}
	if at {
		f |= 0x40
	}
	return f
}

func (k *pocKey) create(challenge string) map[string]any {
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": pocOrigin})
	rp := sha256.Sum256([]byte("learn.example"))
	var ad bytes.Buffer
	ad.Write(rp[:])
	ad.WriteByte(k.flags(true))
	binary.Write(&ad, binary.BigEndian, uint32(0))
	ad.Write(make([]byte, 16))
	binary.Write(&ad, binary.BigEndian, uint16(len(k.id)))
	ad.Write(k.id)
	x, y := k.priv.X.FillBytes(make([]byte, 32)), k.priv.Y.FillBytes(make([]byte, 32))
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	ad.Write(cose)
	ao, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad.Bytes()})
	return map[string]any{"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "attestationObject": b64(ao)}}
}

func (k *pocKey) get(challenge string, badSig bool) map[string]any {
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": pocOrigin})
	rp := sha256.Sum256([]byte("learn.example"))
	k.count++
	var ad bytes.Buffer
	ad.Write(rp[:])
	ad.WriteByte(k.flags(false))
	binary.Write(&ad, binary.BigEndian, k.count)
	h := sha256.Sum256(cd)
	sum := sha256.Sum256(append(ad.Bytes(), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, sum[:])
	if badSig {
		sig = []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}
	}
	return map[string]any{"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad.Bytes()), "signature": b64(sig)}}
}

type pocRig struct {
	*rig
	srv    *Server
	h      http.Handler
	cookie *http.Cookie
	setup  string
	t      *testing.T
}

func newPocRig(t *testing.T) *pocRig {
	r := newRig(t)
	r.now = time.Now()
	o := &Owner{Store: r.st, Keys: r.keys, RPID: "learn.example", Origin: pocOrigin}
	srv := &Server{Gate: r.gate, Owner: o,
		Setup:  &Setup{Store: r.st, Keys: r.keys, Owner: o, CodeFile: filepath.Join(r.dir, "code"), Requests: filepath.Join(r.dir, "requests")},
		Jobs:   &Jobs{Store: r.st, Keys: r.keys, KeysDir: filepath.Join(r.dir, "keys"), BackupDir: filepath.Join(r.dir, "backups"), TmpDir: r.dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))},
		Origin: pocOrigin, Requests: filepath.Join(r.dir, "requests"), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return &pocRig{rig: r, srv: srv, h: srv.Handler(), t: t}
}

// post sends a same-origin JSON POST from the given client address.
func (p *pocRig) postFrom(ip, path string, body any, withCookie bool) (int, map[string]any, *httptest.ResponseRecorder) {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", path, bytes.NewReader(b))
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", pocOrigin)
	if p.setup != "" {
		req.Header.Set("X-Setup-Session", p.setup)
	}
	if withCookie && p.cookie != nil {
		req.AddCookie(p.cookie)
	}
	w := httptest.NewRecorder()
	p.h.ServeHTTP(w, req)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w
}

var pocN int

func (p *pocRig) post(path string, body any) (int, map[string]any) {
	pocN++
	c, o, _ := p.postFrom(fmt.Sprintf("198.51.%d.7", pocN%200), path, body, true)
	return c, o
}

func (p *pocRig) must(path string, body any) map[string]any {
	p.t.Helper()
	c, o := p.post(path, body)
	if c != 200 {
		p.t.Fatalf("%s: %d %v", path, c, o)
	}
	return o
}

func challengeOf(o map[string]any) string {
	return o["publicKey"].(map[string]any)["challenge"].(string)
}

// doSetup walks the whole first-run page with a "phone" and a "hardware" key.
func (p *pocRig) doSetup(phone, hw *pocKey) *age.X25519Identity {
	t := p.t
	t.Helper()
	WriteCode(p.srv.Setup.CodeFile, "ABCDE-FGHJK", time.Now())
	p.setup = p.must("/v1/setup/begin", map[string]any{"code": "abcde fghjk"})["session"].(string)
	p.must("/v1/setup/owner", map[string]any{"email": "owner@example.org"})
	for name, k := range map[string]*pocKey{"Phone": phone, "Key": hw} {
		b := p.must("/v1/setup/passkey/begin", map[string]any{})
		p.must("/v1/setup/passkey/finish", map[string]any{"token": b["token"], "name": name, "credential": k.create(challengeOf(b))})
	}
	p.must("/v1/setup/mail", map[string]any{"password": "abcdabcdabcdabcd"})
	id, _ := age.GenerateX25519Identity()
	p.must("/v1/setup/backup-key", map[string]any{"recipient": id.Recipient().String()})
	p.must("/v1/setup/finish", map[string]any{})
	p.setup = ""
	return id
}

func (p *pocRig) signIn(k *pocKey) {
	p.t.Helper()
	b := p.must("/v1/owner/assert", map[string]any{"purpose": "signin"})
	c, o, w := p.postFrom("198.51.100.7", "/v1/owner/signin", map[string]any{"token": b["token"], "credential": k.get(challengeOf(b), false)}, false)
	if c != 200 {
		p.t.Fatalf("signin: %d %v", c, o)
	}
	p.cookie = w.Result().Cookies()[0]
}

func (p *pocRig) action(k *pocKey, action string, extra map[string]any) (int, map[string]any) {
	b := p.must("/v1/owner/assert", map[string]any{"purpose": actionPurpose(action, extra)})
	body := map[string]any{"action": action, "token": b["token"], "credential": k.get(challengeOf(b), false)}
	for kk, v := range extra {
		body[kk] = v
	}
	return p.post("/v1/owner/action", body)
}

// The ceremonies were never run in a browser; this walks them with software
// authenticators and checks the rules the design asks for.
func TestRegress_OwnerFlowAndHardwareRule(t *testing.T) {
	p := newPocRig(t)
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)

	// After setup every setup route is dead, also with the old code.
	if c, _ := p.post("/v1/setup/begin", map[string]any{"code": "abcde fghjk"}); c != 400 {
		t.Fatalf("setup begin after finish: %d", c)
	}
	// Owner routes without a session.
	for _, path := range []string{"/v1/owner/status", "/v1/owner/action", "/v1/owner/passkey/finish"} {
		if c, _ := p.post(path, map[string]any{}); c != 401 {
			t.Fatalf("%s without a session: %d", path, c)
		}
	}
	if c, _ := p.post("/v1/owner/assert", map[string]any{"purpose": "action:pause"}); c != 401 {
		t.Fatalf("action assert without a session: %d", c)
	}

	p.signIn(phone)
	t.Logf("cookie: %s", p.cookie.String())
	if p.cookie.Name != "__Host-learn-owner" || p.cookie.Path != "/" || !p.cookie.Secure || !p.cookie.HttpOnly || p.cookie.SameSite != http.SameSiteStrictMode || p.cookie.Domain != "" {
		t.Fatalf("cookie attributes: %+v", p.cookie)
	}
	st := p.must("/v1/owner/status", map[string]any{})
	sj, _ := json.Marshal(st)
	t.Logf("status: %s", sj)

	// Synced passkey: may pause, may not resume or do the hardware actions.
	if c, o := p.action(phone, "pause", nil); c != 200 {
		t.Fatalf("pause with phone: %d %v", c, o)
	}
	id2, _ := age.GenerateX25519Identity()
	for _, a := range []string{"resume", "backup-key", "add-passkey", "remove-passkey", "install", "mail-password"} {
		c, o := p.action(phone, a, map[string]any{"recipient": id2.Recipient().String(), "name": "Key", "password": "xxxxxxxxxxxxxxxx"})
		if c != 400 || !strings.Contains(fmt.Sprint(o["error"]), "hardware key") {
			t.Fatalf("%s with the synced passkey: %d %v", a, c, o)
		}
	}
	// A sign-in assertion cannot be used for an action, and an assertion
	// cannot be replayed.
	b := p.must("/v1/owner/assert", map[string]any{"purpose": "signin"})
	cred := hw.get(challengeOf(b), false)
	if c, _ := p.post("/v1/owner/action", map[string]any{"action": "backup-key", "token": b["token"], "credential": cred, "recipient": id2.Recipient().String()}); c == 200 {
		t.Fatal("sign-in assertion accepted for an action")
	}
	b = p.must("/v1/owner/assert", map[string]any{"purpose": "action:pause"})
	cred = hw.get(challengeOf(b), false)
	body := map[string]any{"action": "pause", "token": b["token"], "credential": cred}
	if c, o := p.post("/v1/owner/action", body); c != 200 {
		t.Fatalf("pause: %d %v", c, o)
	}
	if c, _ := p.post("/v1/owner/action", body); c == 200 {
		t.Fatal("assertion replayed")
	}
	// An action token for one action is not good for another.
	b = p.must("/v1/owner/assert", map[string]any{"purpose": "action:pause"})
	if c, _ := p.post("/v1/owner/action", map[string]any{"action": "backup-key", "token": b["token"], "credential": hw.get(challengeOf(b), false), "recipient": id2.Recipient().String()}); c == 200 {
		t.Fatal("pause assertion accepted for backup-key")
	}
	// Hardware key: backup-key works.
	if c, o := p.action(hw, "backup-key", map[string]any{"recipient": id2.Recipient().String()}); c != 200 {
		t.Fatalf("backup-key with hardware key: %d %v", c, o)
	}
	// Sign out kills the session.
	p.must("/v1/owner/signout", map[string]any{})
	if c, _ := p.post("/v1/owner/status", map[string]any{}); c != 401 {
		t.Fatalf("status after sign-out: %d", c)
	}
}

// O-01: forged answers naming a registered credential never count towards
// the owner lockout, so a stranger cannot keep the owner out.
func TestRegress_O01_ForgedAnswersDoNotLockTheOwnerOut(t *testing.T) {
	p := newPocRig(t)
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)

	_, b, _ := p.postFrom("203.0.113.9", "/v1/owner/assert", map[string]any{"purpose": "signin"}, false)
	allow := b["publicKey"].(map[string]any)["allowCredentials"].([]any)
	stolenID, _ := unb64(allow[0].(map[string]any)["id"].(string))
	fake := &pocKey{priv: newPocKey(false).priv, id: stolenID, be: true}
	for i := 0; i < 25; i++ {
		c, o, _ := p.postFrom("203.0.113.9", "/v1/owner/signin", map[string]any{"token": b["token"], "credential": fake.get(challengeOf(b), true)}, false)
		if c != 400 && c != http.StatusTooManyRequests {
			t.Fatalf("forged answer %d: %d %v", i, c, o)
		}
	}
	var fails int
	p.st.db.QueryRow(`SELECT count(*) FROM owner_fails`).Scan(&fails)
	if fails != 0 {
		t.Fatalf("forged answers counted towards the lockout: %d rows", fails)
	}
	if c, o, _ := p.postFrom("198.51.100.7", "/v1/owner/assert", map[string]any{"purpose": "signin"}, false); c != 200 {
		t.Fatalf("owner's own sign-in after a stranger's forgeries: %d %v", c, o["error"])
	}
}

// O-02 (review O-01): wrong setup codes from strangers never close the
// setup page for the owner.
func TestRegress_O02_StrangersCannotCloseSetup(t *testing.T) {
	p := newPocRig(t)
	WriteCode(p.srv.Setup.CodeFile, "ABCDE-FGHJK", time.Now())
	for i := 0; i < 30; i++ {
		ip := fmt.Sprintf("203.0.%d.9", i) // a few addresses, to pass the per-network limit
		p.postFrom(ip, "/v1/setup/begin", map[string]any{"code": "wrong"}, false)
	}
	c, o, _ := p.postFrom("198.51.100.7", "/v1/setup/begin", map[string]any{"code": "ABCDE-FGHJK"}, false)
	if c != 200 {
		t.Fatalf("owner with the right code after 30 wrong tries by strangers: %d %v", c, o["error"])
	}
}

// O-03 (review O-02): passkeys are removed by credential ID, and the
// pinned hardware key cannot be removed from the owner page.
func TestRegress_O03_RemoveByIDKeepsTheHardwareKey(t *testing.T) {
	p := newPocRig(t)
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)
	p.signIn(hw)
	hw2 := newPocKey(false)
	c, b := p.action(hw, "add-passkey", nil)
	if c != 200 {
		t.Fatalf("add-passkey: %d %v", c, b)
	}
	p.must("/v1/owner/passkey/finish", map[string]any{"token": b["token"], "name": "Key", "credential": hw2.create(challengeOf(b))})
	if c, o := p.action(hw, "remove-passkey", map[string]any{"id": b64(hw.id)}); c == 200 {
		t.Fatalf("removed the pinned hardware key: %v", o)
	}
	if c, o := p.action(hw, "remove-passkey", map[string]any{"id": b64(hw2.id)}); c != 200 {
		t.Fatalf("remove second key: %d %v", c, o)
	}
	if c, o := p.action(hw, "remove-passkey", map[string]any{"id": b64(phone.id)}); c == 200 {
		t.Fatalf("went below two passkeys: %v", o)
	}
	if c, o := p.action(hw, "add-passkey", nil); c != 200 {
		t.Fatalf("hardware actions after removals: %d %v", c, o)
	}
}

// O-04 (review O-03): when the backup under the new key cannot be made,
// the key is not changed and the owner is told nothing to throw away.
func TestRegress_O04_BackupKeyChangesOnlyAfterItsBackup(t *testing.T) {
	p := newPocRig(t)
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)
	p.signIn(hw)
	os.WriteFile(p.srv.Jobs.BackupDir, []byte("x"), 0o600) // backups cannot be written
	id2, _ := age.GenerateX25519Identity()
	c, o := p.action(hw, "backup-key", map[string]any{"recipient": id2.Recipient().String()})
	rcp, _, _ := p.st.GetState(context.Background(), "backup_recipient")
	if c == 200 || string(rcp) == id2.Recipient().String() {
		t.Fatalf("backup failed but the key changed: %d %v", c, o)
	}
	p.mailer.Now = time.Now
	p.drain(t)
	for _, m := range p.sender.sent {
		if strings.Contains(m.Subject, "backup key changed") || strings.Contains(m.Body, "destroy the old code") {
			t.Fatalf("owner told to destroy the old code: %s", m.Subject)
		}
	}
}

// O-06: a mailed pause link pressed again and again queues one mail.
func TestRegress_O06_PauseLinkCannotFloodTheOwner(t *testing.T) {
	p := newPocRig(t)
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)
	p.mailer.Now = time.Now
	p.drain(t)
	tok := tokenIn(t, p.sender.last(t).Body, "/owner/pause/#t=")
	var before, after int
	p.st.db.QueryRow(`SELECT count(*) FROM mail_queue`).Scan(&before)
	for i := 0; i < 200; i++ {
		ip := fmt.Sprintf("203.0.%d.9", i)
		if c, o, _ := p.postFrom(ip, "/v1/owner/pause-link", map[string]any{"t": tok}, false); c != 200 {
			t.Fatalf("press %d: %d %v", i, c, o)
		}
	}
	p.st.db.QueryRow(`SELECT count(*) FROM mail_queue`).Scan(&after)
	if after-before > 1 {
		t.Fatalf("owner mails queued by 200 presses of one link: %d", after-before)
	}
}

// Before setup, path tricks do not reach other routes.
func TestRegress_GateBeforeSetupPathTricks(t *testing.T) {
	p := newPocRig(t)
	for _, path := range []string{"/v1/setup/../owner/status", "/v1/setup/%2e%2e/owner/status", "/setup/../start/", "/assets/../v1/pass-key"} {
		req := httptest.NewRequest("POST", "http://learn.example"+path, strings.NewReader(`{}`))
		req.Header.Set("Origin", pocOrigin)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		p.h.ServeHTTP(w, req)
		t.Logf("%s -> %d %s", path, w.Code, w.Header().Get("Location"))
		if w.Code == 200 {
			t.Fatalf("%s answered 200 before setup", path)
		}
	}
}
