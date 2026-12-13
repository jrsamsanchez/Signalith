// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"container/list"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

const (
	bodyMax   = 4 << 10
	cookieKey = "__Host-learn-owner"
)

// Server is the HTTP side: the gate pages, the setup page, the owner page
// and the JSON API, all on learn.signalith.io behind Caddy.
type Server struct {
	Gate     *Gate
	Final    *Final // the final exam and the badge; made from Gate when nil
	Owner    *Owner
	Setup    *Setup
	Jobs     *Jobs
	Origin   string // https://learn.signalith.io
	Requests string // the root helper's request folder
	Version  string
	Log      *slog.Logger
	// Hold, when set, names a file the root helper leaves while it checks
	// a new version: changes are refused until it is gone, so a rollback
	// cannot lose a sign-up or bring back a deletion (S-07).
	Hold string

	limits  *limiter
	initOne sync.Once
}

// Handler returns the service's routes.
func (s *Server) Handler() http.Handler {
	s.initOne.Do(func() {
		s.limits = newLimiter()
		if s.Final == nil {
			s.Final = &Final{Store: s.Gate.Store, Keys: s.Gate.Keys, Gate: s.Gate, Badge: &BadgeKey{}, Now: s.Gate.Now}
		}
	})
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServerFS(static)
	for _, p := range []string{"/start/", "/verify/", "/leave/", "/final/", "/setup/", "/owner/", "/owner/pause/", "/owner/here/", "/assets/"} {
		mux.Handle("GET "+p, files)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/start/", http.StatusFound) })

	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/pass-key", s.passKey)
	mux.HandleFunc("GET /v1/up", s.up)
	mux.HandleFunc("GET /v1/challenge", s.api(func(r *http.Request, _ map[string]any) (any, error) {
		ch, bits := s.Gate.ChallengeFor(r.Context(), network(r))
		return map[string]any{"challenge": ch, "bits": bits}, nil
	}))
	mux.HandleFunc("POST /v1/enrol", s.api(func(r *http.Request, in map[string]any) (any, error) {
		upd, _ := in["updates"].(bool)
		err := s.Gate.Enrol(r.Context(), str(in, "email"), upd, str(in, "challenge"), str(in, "solution"), network(r))
		return map[string]any{"ok": true}, err
	}))
	mux.HandleFunc("POST /v1/leave/request", s.api(func(r *http.Request, in map[string]any) (any, error) {
		err := s.Gate.RequestLeave(r.Context(), str(in, "email"), str(in, "challenge"), str(in, "solution"), network(r))
		return map[string]any{"ok": true}, err
	}))
	mux.HandleFunc("POST /v1/verify/peek", s.api(func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("peek", network(r), 20, time.Minute) {
			return nil, ErrBusy
		}
		addr, err := s.Gate.PeekVerify(r.Context(), str(in, "t"))
		return map[string]any{"email": addr}, err
	}))
	mux.HandleFunc("POST /v1/verify", s.api(func(r *http.Request, in map[string]any) (any, error) {
		pass, err := s.Gate.Verify(r.Context(), str(in, "t"))
		return map[string]any{"pass": pass, "next": "https://signalith.io/learn/get-running/#pass=" + pass}, err
	}))
	mux.HandleFunc("POST /v1/leave", s.api(func(r *http.Request, in map[string]any) (any, error) {
		return map[string]any{"ok": true}, s.Gate.Leave(r.Context(), str(in, "kind"), str(in, "t"))
	}))
	s.finalRoutes(mux)
	mux.HandleFunc("POST /v1/owner/pause-link", s.api(func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("pause", network(r), 10, time.Hour) {
			return nil, ErrBusy
		}
		return map[string]any{"ok": true}, s.Owner.PauseByLink(r.Context(), str(in, "t"))
	}))
	mux.HandleFunc("POST /v1/owner/here", s.api(func(r *http.Request, in map[string]any) (any, error) {
		return map[string]any{"ok": true}, s.Owner.HereByLink(r.Context(), str(in, "t"))
	}))

	// First-run page: these do nothing once setup is done.
	mux.HandleFunc("GET /v1/setup/info", s.api(func(r *http.Request, _ map[string]any) (any, error) {
		return map[string]any{"done": s.Setup.Done(r.Context()), "cloud_init_sha256": s.Setup.CloudInitHash}, nil
	}))
	mux.HandleFunc("POST /v1/setup/begin", s.api(func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("setup", network(r), 5, time.Minute) {
			return nil, ownerError("Too many tries. Wait a minute and type the code again.")
		}
		sess, err := s.Setup.Begin(r.Context(), str(in, "code"))
		return map[string]any{"session": sess}, err
	}))
	mux.HandleFunc("POST /v1/setup/status", s.setupAPI(func(r *http.Request, _ map[string]any) (any, error) {
		return s.Setup.Status(r.Context()), nil
	}))
	mux.HandleFunc("POST /v1/setup/owner", s.setupAPI(func(r *http.Request, in map[string]any) (any, error) {
		return map[string]any{"ok": true}, s.Setup.SetOwnerAddress(r.Context(), str(in, "email"))
	}))
	mux.HandleFunc("POST /v1/setup/passkey/begin", s.setupAPI(func(r *http.Request, _ map[string]any) (any, error) {
		opts, tok, err := s.Owner.BeginRegister(r.Context(), "setup")
		return map[string]any{"publicKey": opts, "token": tok}, err
	}))
	mux.HandleFunc("POST /v1/setup/passkey/finish", s.setupAPI(func(r *http.Request, in map[string]any) (any, error) {
		return map[string]any{"ok": true}, s.Owner.FinishRegister(r.Context(), "setup", str(in, "token"), str(in, "name"), raw(in, "credential"))
	}))
	mux.HandleFunc("POST /v1/setup/mail", s.setupAPI(func(r *http.Request, in map[string]any) (any, error) {
		return map[string]any{"ok": true}, s.Setup.SetMailPassword(r.Context(), str(in, "password"))
	}))
	mux.HandleFunc("POST /v1/setup/backup-key", s.setupAPI(func(r *http.Request, in map[string]any) (any, error) {
		return map[string]any{"ok": true}, SetBackupKey(r.Context(), s.Setup.Store, s.Setup.Keys, time.Now(), str(in, "recipient"))
	}))
	mux.HandleFunc("POST /v1/setup/finish", s.setupAPI(func(r *http.Request, _ map[string]any) (any, error) {
		if err := s.Setup.Finish(r.Context()); err != nil {
			return nil, err
		}
		return s.passKeyInfo(), nil
	}))
	mux.HandleFunc("POST /v1/setup/restore", s.restore)

	// Owner page.
	mux.HandleFunc("POST /v1/owner/assert", s.api(func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("assert", network(r), 10, time.Minute) {
			return nil, ErrBusy
		}
		purpose := str(in, "purpose")
		if purpose != "signin" && !s.signedIn(r) {
			return nil, errSignedOut
		}
		opts, tok, err := s.Owner.BeginAssert(r.Context(), purpose)
		return map[string]any{"publicKey": opts, "token": tok}, err
	}))
	mux.HandleFunc("POST /v1/owner/signin", func(w http.ResponseWriter, r *http.Request) {
		s.api(func(r *http.Request, in map[string]any) (any, error) {
			if !s.limits.allow("signin", network(r), 10, time.Minute) {
				return nil, ErrBusy
			}
			sess, err := s.Owner.SignIn(r.Context(), str(in, "token"), raw(in, "credential"))
			if err != nil {
				return nil, err
			}
			http.SetCookie(w, &http.Cookie{Name: cookieKey, Value: sess, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL / time.Second)})
			return map[string]any{"ok": true}, nil
		})(w, r)
	})
	mux.HandleFunc("POST /v1/owner/status", s.ownerAPI(s.ownerStatus))
	mux.HandleFunc("POST /v1/owner/action", s.ownerAPI(s.ownerAction))
	// The second step of adding a passkey: its registration token was only
	// handed out after a hardware-key check (the add-passkey action).
	mux.HandleFunc("POST /v1/owner/passkey/finish", s.ownerAPI(func(r *http.Request, in map[string]any) (any, error) {
		return map[string]any{"ok": true}, s.Owner.FinishRegister(r.Context(), "owner", str(in, "token"), str(in, "name"), raw(in, "credential"))
	}))
	mux.HandleFunc("POST /v1/owner/signout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(cookieKey); err == nil {
			s.Owner.SignOut(r.Context(), c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: cookieKey, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	return s.headers(s.holdDuringUpdate(s.gateBeforeSetup(mux)))
}

// holdDuringUpdate refuses every change while the helper checks an update.
func (s *Server) holdDuringUpdate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Hold != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if _, err := os.Lstat(s.Hold); err == nil {
				w.Header().Set("Retry-After", "120")
				http.Error(w, "The server is updating. Try again in two minutes.", http.StatusServiceUnavailable)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// gateBeforeSetup serves only the setup page and its API until setup is
// done (design section 6.1), plus health and the pass key.
func (s *Server) gateBeforeSetup(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Setup.Done(r.Context()) {
			p := r.URL.Path
			if !(strings.HasPrefix(p, "/setup/") || strings.HasPrefix(p, "/v1/setup/") || strings.HasPrefix(p, "/assets/") || p == "/v1/health" || p == "/v1/up") {
				if p == "/" {
					http.Redirect(w, r, "/setup/", http.StatusFound)
					return
				}
				http.Error(w, "Not open yet.", http.StatusServiceUnavailable)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if strings.HasPrefix(r.URL.Path, "/v1/") || strings.HasPrefix(r.URL.Path, "/owner/") || strings.HasPrefix(r.URL.Path, "/setup/") {
			h.Set("Cache-Control", "no-store")
		}
		// No route takes a cross-site request that changes anything (G-02).
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != s.Origin {
			http.Error(w, "Cross-site request refused.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

var errSignedOut = errors.New("signed out: sign in with a passkey")

type apiFunc func(r *http.Request, in map[string]any) (any, error)

// api reads a small JSON body, runs fn, and answers JSON. Errors that a
// page may show are sent as they are; anything else is logged and
// answered without detail.
func (s *Server) api(fn apiFunc) http.HandlerFunc { return s.apiMax(bodyMax, fn) }

// readJSON reads a POST's JSON body of at most max bytes; on failure it
// has answered already.
func readJSON(w http.ResponseWriter, r *http.Request, max int64) (map[string]any, bool) {
	in := map[string]any{}
	if r.Method == http.MethodPost {
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "send JSON"})
			return nil, false
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
		if err != nil || (len(b) > 0 && json.Unmarshal(b, &in) != nil) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "that request could not be read"})
			return nil, false
		}
	}
	return in, true
}

// apiMax is api with its own body cap.
func (s *Server) apiMax(max int64, fn apiFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := readJSON(w, r, max)
		if !ok {
			return
		}
		out, err := fn(r, in)
		if err != nil {
			s.answerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) answerError(w http.ResponseWriter, err error) {
	for _, known := range []error{ErrBadAddress, ErrPaused, ErrLink, ErrBusy, ErrPasskey, ErrResting, ErrSetupCode, errSignedOut, errNeedHardware} {
		if errors.Is(err, known) {
			code := http.StatusBadRequest
			if known == errSignedOut {
				code = http.StatusUnauthorized
			}
			if known == ErrBusy || known == ErrResting {
				code = http.StatusTooManyRequests
			}
			writeJSON(w, code, map[string]any{"error": known.Error()})
			return
		}
	}
	var shown showable
	if errors.As(err, &shown) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.Log.Error("request failed", "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "something went wrong on the server"})
}

// showable is an error whose text is safe and useful to show the owner.
type showable interface{ Showable() }

type ownerError string

func (e ownerError) Error() string { return string(e) }
func (ownerError) Showable()       {}

func (s *Server) setupAPI(fn apiFunc) http.HandlerFunc {
	return s.api(func(r *http.Request, in map[string]any) (any, error) {
		if !s.Setup.Check(r.Context(), r.Header.Get("X-Setup-Session")) {
			return nil, ErrSetupCode
		}
		out, err := fn(r, in)
		if err != nil && !errors.Is(err, ErrPasskey) && !errors.Is(err, ErrBadAddress) {
			var sh showable
			if !errors.As(err, &sh) && !strings.HasPrefix(err.Error(), "learnsvc:") {
				err = ownerError(err.Error())
			}
		}
		return out, err
	})
}

func (s *Server) signedIn(r *http.Request) bool {
	c, err := r.Cookie(cookieKey)
	return err == nil && s.Owner.Session(r.Context(), c.Value)
}

func (s *Server) ownerAPI(fn apiFunc) http.HandlerFunc {
	return s.api(func(r *http.Request, in map[string]any) (any, error) {
		if !s.signedIn(r) {
			return nil, errSignedOut
		}
		out, err := fn(r, in)
		if err != nil && !errors.Is(err, ErrPasskey) {
			var sh showable
			if !errors.As(err, &sh) && !strings.HasPrefix(err.Error(), "learnsvc:") && !errors.Is(err, errNeedHardware) {
				err = ownerError(err.Error())
			}
		}
		return out, err
	})
}

var errNeedHardware = errors.New("this change needs your hardware key, not the phone's passkey")

// checksPerDay caps "Check for updates now" on the owner page.
const checksPerDay = 6

// hardwareActions are the changes that need the hardware key itself, so a
// synced passkey taken with a Google account cannot make them (G-09).
// Opening the final, starting badges and revoking a badge are among them
// (FB-01): a revoke cannot be undone. Closing the final and stopping
// badges, like pausing, take any passkey.
var hardwareActions = map[string]bool{"resume": true, "backup-key": true, "add-passkey": true, "remove-passkey": true, "install": true, "mail-password": true,
	"final-on": true, "badge-on": true, "revoke-badge": true}

func (s *Server) ownerAction(r *http.Request, in map[string]any) (any, error) {
	ctx := r.Context()
	action := str(in, "action")
	if !s.limits.allow("action", network(r), 20, time.Minute) {
		return nil, ErrBusy
	}
	hw, err := s.Owner.FinishAssert(ctx, actionPurpose(action, in), str(in, "token"), raw(in, "credential"))
	if err != nil {
		return nil, err
	}
	if hardwareActions[action] && !hw {
		return nil, errNeedHardware
	}
	ok := map[string]any{"ok": true}
	switch action {
	case "pause":
		return ok, s.Owner.Pause(ctx, "owner page")
	case "resume":
		return ok, s.Owner.Resume(ctx)
	case "backup-now":
		if err := s.ownerAlert(ctx, "backup.now", "A backup was asked for from the owner page; it is on its way by mail."); err != nil {
			return nil, err
		}
		return ok, s.Jobs.Backup(ctx, true)
	case "code-checked":
		if err := s.Owner.Store.SetState(ctx, "code_checked_at", []byte(fmt.Sprint(time.Now().Unix()))); err != nil {
			return nil, err
		}
		return ok, s.ownerAlert(ctx, "code.checked", "The recovery code was checked against the newest backup on the owner page.")
	case "backup-key":
		// G-13, O-03: the backup under the new key is made first.
		if err := s.Jobs.RotateBackupKey(ctx, str(in, "recipient")); err != nil {
			return nil, ownerError(err.Error())
		}
		return ok, nil
	case "add-passkey":
		opts, tok, err := s.Owner.BeginRegister(ctx, "owner")
		return map[string]any{"publicKey": opts, "token": tok}, err
	case "remove-passkey":
		id, err := unb64(str(in, "id"))
		if err != nil {
			return nil, ownerError("no such passkey")
		}
		if err := s.Owner.RemovePasskey(ctx, id); err != nil {
			return nil, ownerError(err.Error())
		}
		return ok, nil
	case "mail-password":
		return ok, s.Setup.SetMailPassword(ctx, str(in, "password"))
	case "final-on", "final-off", "badge-on", "badge-off":
		which, on := strings.CutSuffix(action, "-on")
		if !on {
			which = strings.TrimSuffix(action, "-off")
		}
		earlier, _ := in["earlier_badges"].(bool)
		return ok, s.Final.SetSwitch(ctx, which, on, on && which == "badge" && earlier)
	case "revoke-badge":
		return ok, s.Final.Revoke(ctx, str(in, "hash"))
	case "check-updates":
		// Any passkey: it only looks, as the daily timer does, and installs
		// nothing. At most checksPerDay a day, so the page cannot spend the
		// server's unsigned GitHub allowance.
		err := s.Owner.Store.Tx(ctx, func(tx *sql.Tx) error {
			n := time.Now().Unix()
			over, err := overLimit(tx, limitCheck{"update-check", []byte("owner"), n - 86400, checksPerDay})
			if err != nil {
				return err
			}
			if over {
				return ownerError(fmt.Sprintf("The server was asked to look for updates %d times today. The daily check runs at 06:17 UTC.", checksPerDay))
			}
			if err := logLimit(tx, n, []string{"update-check"}, []byte("owner")); err != nil {
				return err
			}
			return event(tx, time.Unix(n, 0), "update.check", "owner page")
		})
		if err != nil {
			return nil, err
		}
		return ok, RequestUpdateCheck(s.Requests)
	case "install":
		if err := RequestUpdate(s.Requests); err != nil {
			return nil, err
		}
		return ok, s.Owner.Store.Tx(ctx, func(tx *sql.Tx) error {
			return alert(tx, s.Owner.Keys, time.Now(), "update.requested", "An update was requested from the owner page; the server backs up, installs, checks itself and rolls back if the check fails.")
		})
	}
	return nil, ownerError("unknown action")
}

// actionParams are the fields of an owner action that say what it acts
// on, in the order actionPurpose hashes them.
var actionParams = []string{"earlier_badges", "hash", "id", "password", "recipient"}

// actionPurpose is the purpose an owner action's passkey check is bound
// to: the action, and a hash of what it acts on (which badge, which
// recipient), so the touch approves that change and no other (WEB-05).
// The owner page computes the same (gate.js actionPurpose).
func actionPurpose(action string, in map[string]any) string {
	var b strings.Builder
	for _, k := range actionParams {
		if v, ok := in[k]; ok && v != nil {
			fmt.Fprintf(&b, "%s=%v\n", k, v)
		}
	}
	if b.Len() == 0 {
		return "action:" + action
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "action:" + action + ":" + hex.EncodeToString(sum[:16])
}

func (s *Server) ownerAlert(ctx context.Context, kind, text string) error {
	return s.Owner.Store.Tx(ctx, func(tx *sql.Tx) error { return alert(tx, s.Owner.Keys, time.Now(), kind, text) })
}

func (s *Server) ownerStatus(r *http.Request, in map[string]any) (any, error) {
	ctx := r.Context()
	c, err := s.Owner.Store.Counts(ctx)
	if err != nil {
		return nil, err
	}
	creds, names, err := s.Owner.Passkeys(ctx)
	if err != nil {
		return nil, err
	}
	type pk struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Hardware bool   `json:"hardware"`
	}
	var keys []pk
	for i, c := range creds {
		keys = append(keys, pk{b64(c.ID), names[i], s.Owner.isHardware(ctx, c.ID)})
	}
	paused, _, _ := s.Owner.Store.GetState(ctx, "paused")
	rcp, _, _ := s.Owner.Store.GetState(ctx, "backup_recipient")
	keyAt, _, _ := s.Owner.Store.GetState(ctx, "backup_key_at")
	head, entries, _ := s.Owner.Store.EventHead(ctx)
	now := time.Now()
	final, err := s.Owner.Store.FinalCounts(ctx, now, now.Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	var badgeKey any
	if info, err := s.Final.Badge.Info(); err == nil {
		badgeKey = info
	}
	return map[string]any{
		"counts": c, "passkeys": keys, "paused": string(paused), "backup_recipient": string(rcp),
		"backup_key_at": string(keyAt), "version": s.Version, "offered": s.Jobs.offered(), "awaiting": s.Jobs.Awaiting(),
		"event_head": head, "events": entries, "pass_key": s.passKeyInfo(),
		"owner_mail_waiting": OwnerMailWaiting(ctx, s.Owner.Store),
		"final":              final,
		"badge_key":          badgeKey,
	}, nil
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	// Only the server itself asks: Caddy always adds X-Forwarded-For, so a
	// request from outside never looks local (G-27).
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() || r.Header.Get("X-Forwarded-For") != "" {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	var oldest int64
	s.Owner.Store.db.QueryRowContext(ctx, `SELECT coalesce(min(created), 0) FROM mail_queue`).Scan(&oldest)
	okAt, _, _ := s.Owner.Store.GetState(ctx, "mail_ok_at")
	paused, _ := s.Gate.Paused(ctx)
	age := int64(0)
	if oldest > 0 {
		age = time.Now().Unix() - oldest
	}
	last, _ := strconv.ParseInt(string(okAt), 10, 64)
	selfTest := s.Owner.Store.SelfTest(ctx, s.Owner.Keys, time.Now())
	if selfTest != nil && s.Log != nil {
		s.Log.Error("health self-test", "err", selfTest)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": selfTest == nil, "setup_done": s.Setup.Done(ctx), "paused": paused,
		"mail_queue_oldest_seconds": age, "last_mail_sent": last, "version": s.Version,
	})
}

// up is the outside watch's route (S-08, G-14): only whether the service
// answers and mail is moving, nothing else.
func (s *Server) up(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var oldest int64
	s.Owner.Store.db.QueryRowContext(ctx, `SELECT coalesce(min(created), 0) FROM mail_queue`).Scan(&oldest)
	mailOK := oldest == 0 || time.Now().Unix()-oldest < 3600
	out := map[string]any{"up": true, "mail_ok": mailOK}
	// Until setup is finished, also whether a setup code is waiting on the
	// console, so a new server can be checked without logging in to it.
	if !s.Setup.Done(ctx) {
		out["setup_code"] = s.Setup.CodeReady(ctx)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) passKeyInfo() map[string]any {
	pub := s.Gate.Keys.Pass.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return map[string]any{"kid": s.Gate.Keys.PassKeyID(), "alg": "EdDSA", "crv": "Ed25519", "x": b64(pub), "sha256": hex.EncodeToString(sum[:])}
}

func (s *Server) passKey(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.passKeyInfo())
}

func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	if !s.Setup.Check(r.Context(), r.Header.Get("X-Setup-Session")) {
		s.answerError(w, ErrSetupCode)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBackup+64<<10)
	// Whole upload in memory: even the encrypted file never touches disk.
	if err := r.ParseMultipartForm(MaxBackup + 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the upload could not be read (largest backup: 20 MB)"})
		return
	}
	defer r.MultipartForm.RemoveAll()
	f, _, err := r.FormFile("backup")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "choose the backup file"})
		return
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxBackup+1))
	f.Close()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the upload could not be read"})
		return
	}
	code := r.FormValue("code")
	err = s.Setup.Restore(r.Context(), b, code, r.FormValue("allow_older") == "yes")
	r.MultipartForm = nil
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "next": "The server is installing the backup and restarts in a minute. Then read a new setup code on the console and register your passkeys again."})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func str(in map[string]any, k string) string {
	v, _ := in[k].(string)
	if len(v) > 2048 {
		return ""
	}
	return v
}

func raw(in map[string]any, k string) []byte {
	v, ok := in[k]
	if !ok {
		return nil
	}
	b, _ := json.Marshal(v)
	return b
}

// network is the client's /24 (IPv4) or /56 (IPv6). Caddy, on the same
// host, puts the client address in X-Forwarded-For; it is trusted only
// from a loopback peer.
func network(r *http.Request) []byte {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip, err := netip.ParseAddr(host)
	if err == nil && ip.IsLoopback() {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			parts := strings.Split(f, ",")
			if fwd, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				ip = fwd
			}
		}
	}
	if !ip.IsValid() {
		return []byte("unknown")
	}
	ip = ip.Unmap()
	bitsN := 24
	if ip.Is6() {
		bitsN = 56
	}
	p, _ := ip.Prefix(bitsN)
	return []byte(p.String())
}

// limiter is a small in-memory rate limiter for routes that cost a lookup
// but store nothing.
type limiter struct {
	mu    sync.Mutex
	hits  map[string]*list.Element
	order *list.List // least recently used at the front
}

type limiterEntry struct {
	key  string
	hits []time.Time
}

// limiterMax bounds the memory; past it the least recently used key is
// dropped, never the whole table, so nobody can reset the limits by
// spraying new keys (L9).
const limiterMax = 100000

func newLimiter() *limiter { return &limiter{hits: map[string]*list.Element{}, order: list.New()} }

func (l *limiter) allow(kind string, key []byte, max int, per time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	k := kind + "|" + string(key)
	el, ok := l.hits[k]
	if !ok {
		el = l.order.PushBack(&limiterEntry{key: k})
		l.hits[k] = el
		for l.order.Len() > limiterMax {
			old := l.order.Front()
			l.order.Remove(old)
			delete(l.hits, old.Value.(*limiterEntry).key)
		}
	} else {
		l.order.MoveToBack(el)
	}
	e := el.Value.(*limiterEntry)
	keep := e.hits[:0]
	for _, t := range e.hits {
		if now.Sub(t) < per {
			keep = append(keep, t)
		}
	}
	if len(keep) >= max {
		e.hits = keep
		return false
	}
	e.hits = append(keep, now)
	return true
}
