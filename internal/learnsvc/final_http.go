// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"errors"
	"net/http"
	"strconv"
	"time"
)

// Body caps of the final's routes (design section 11).
const (
	finalBodyMax  = 1 << 10
	badgeBodyMax  = 2 << 10 // a 64-character name, JSON-escaped, fits
	submitBodyMax = 8 << 10
	// listsOrigin is the one origin that may read /v1/lists/check: the
	// badge verify page on the static site (D5).
	listsOrigin = "https://signalith.io"
)

func (s *Server) finalRoutes(mux *http.ServeMux) {
	f := s.Final
	mux.HandleFunc("POST /v1/final/request", s.apiMax(finalBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		err := f.Request(r.Context(), str(in, "address"), str(in, "challenge"), str(in, "solution"), network(r))
		return map[string]any{"ok": true}, err
	}))
	mux.HandleFunc("POST /v1/final/session", s.apiMax(finalBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("fsession", network(r), 20, time.Minute) {
			return nil, ErrBusy
		}
		sess, err := f.OpenSession(r.Context(), str(in, "token"))
		return map[string]any{"session": sess}, err
	}))
	mux.HandleFunc("POST /v1/final/start", s.apiMax(finalBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("final", network(r), 30, time.Minute) {
			return nil, ErrBusy
		}
		return f.Start(r.Context(), str(in, "session"), network(r))
	}))
	mux.HandleFunc("POST /v1/final/loaded", s.apiMax(finalBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("final", network(r), 30, time.Minute) {
			return nil, ErrBusy
		}
		return f.Loaded(r.Context(), str(in, "session"), str(in, "attempt"))
	}))
	mux.HandleFunc("POST /v1/final/restart", s.apiMax(finalBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("final", network(r), 30, time.Minute) {
			return nil, ErrBusy
		}
		return f.Restart(r.Context(), str(in, "session"), str(in, "attempt"), network(r))
	}))
	mux.HandleFunc("POST /v1/final/submit", s.apiMax(submitBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("final", network(r), 30, time.Minute) {
			return nil, ErrBusy
		}
		answers, err := cleanAnswers(in["answers"])
		if err != nil {
			return nil, err
		}
		res, err := f.Submit(r.Context(), str(in, "session"), str(in, "attempt"), answers)
		return map[string]any{"result": res}, err
	}))
	// The file is a POST that answers a download, so the session and the
	// attempt never go in a URL.
	mux.HandleFunc("POST /v1/final/file", func(w http.ResponseWriter, r *http.Request) {
		in, ok := readJSON(w, r, finalBodyMax)
		if !ok {
			return
		}
		if !s.limits.allow("final", network(r), 30, time.Minute) {
			s.answerError(w, ErrBusy)
			return
		}
		name, gz, err := f.File(r.Context(), str(in, "session"), str(in, "attempt"))
		if err != nil {
			s.answerError(w, err)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "application/gzip")
		h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
		h.Set("Content-Length", strconv.Itoa(len(gz)))
		w.WriteHeader(http.StatusOK)
		w.Write(gz)
	})
	mux.HandleFunc("POST /v1/badge/issue", s.apiMax(badgeBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("final", network(r), 30, time.Minute) {
			return nil, ErrBusy
		}
		name, _ := in["name"].(string)
		err := f.IssueBadge(r.Context(), str(in, "session"), str(in, "attempt"), name, network(r))
		return map[string]any{"result": "mailed"}, err
	}))
	mux.HandleFunc("POST /v1/badge/reissue", s.apiMax(badgeBodyMax, func(r *http.Request, in map[string]any) (any, error) {
		if !s.limits.allow("final", network(r), 30, time.Minute) {
			return nil, ErrBusy
		}
		name, _ := in["name"].(string)
		err := f.ReissueBadge(r.Context(), str(in, "session"), str(in, "attempt"), name, network(r))
		return map[string]any{"result": "mailed"}, err
	}))
	// The verify page on signalith.io asks this one route from its own
	// origin, so only it carries CORS, and only for that origin (D5).
	mux.HandleFunc("GET /v1/lists/check", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", listsOrigin)
		h.Set("Vary", "Origin")
		h.Set("Cross-Origin-Resource-Policy", "cross-origin")
		if !s.limits.allow("lists", network(r), 60, time.Minute) {
			s.answerError(w, ErrBusy)
			return
		}
		q := r.URL.Query()
		if len(q) != 1 || len(q["h"]) != 1 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ask with ?h=<64 lowercase hex>"})
			return
		}
		state, err := f.CheckBadge(r.Context(), q.Get("h"))
		if err != nil {
			s.answerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"state": state})
	})
	// Both lists in full, for the website workflow to publish as static
	// files (.github/scripts/learn-lists.py, D5). Pulled, so the server
	// holds no GitHub credential; read-only and public, so it is served
	// while paused too. No CORS: only the workflow reads it.
	mux.HandleFunc("GET /v1/lists", func(w http.ResponseWriter, r *http.Request) {
		if !s.limits.allow("lists-all", network(r), 30, time.Hour) {
			s.answerError(w, ErrBusy)
			return
		}
		if len(r.URL.Query()) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "this route takes no query"})
			return
		}
		lists, err := f.Lists(r.Context())
		if errors.Is(err, errListsTooLong) {
			if s.Log != nil {
				s.Log.Error("the badge lists are over their cap", "max", listsMax)
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "the lists are larger than this route may answer"})
			return
		}
		if err != nil {
			s.answerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, lists)
	})
	// The badge key's public half, for the owner to copy into the site's
	// keys file. It is made by the owner turning badges on, not by this
	// route.
	mux.HandleFunc("GET /v1/badge-key", func(w http.ResponseWriter, r *http.Request) {
		if !s.limits.allow("badgekey", network(r), 30, time.Minute) {
			s.answerError(w, ErrBusy)
			return
		}
		info, err := f.Badge.Info()
		if errors.Is(err, errNoBadgeKey) || (err != nil && f.Badge.Path == "") {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "no badge key yet: it is made when the owner turns badges on"})
			return
		}
		if err != nil {
			s.answerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"kid": info.Kid, "x": info.X, "not_before": info.NotBefore})
	})
}
