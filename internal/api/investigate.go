// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jrsamsanchez/signalith/internal/assistant"
	"github.com/jrsamsanchez/signalith/internal/config"
	"github.com/jrsamsanchez/signalith/internal/findings"
	"github.com/jrsamsanchez/signalith/internal/investigate"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/respond"
	"github.com/jrsamsanchez/signalith/internal/search"
)

// maxInvestigations is how many Investigate with AI runs one server
// takes at once; each holds a few searches and a model conversation.
const maxInvestigations = 3

// shortDuration writes a time limit the way it is entered: 3m, 1h30m.
func shortDuration(d time.Duration) string {
	t := d.String()
	if strings.HasSuffix(t, "m0s") {
		t = strings.TrimSuffix(t, "0s")
	}
	if strings.HasSuffix(t, "h0m") {
		t = strings.TrimSuffix(t, "0m")
	}
	return t
}

// investigations counts the runs in progress on this server.
var investigations atomic.Int32

func (s *Server) routeInvestigate(api *router) {
	// Investigate with AI sends event data to a paid or outside model,
	// so it is for analysts, and only once an admin turns it on.
	api.analyst("GET /api/investigate", s.handleInvestigateInfo)
	api.analyst("POST /api/findings/{id}/investigate/preview", s.handleInvestigatePreview)
	api.analyst("POST /api/findings/{id}/investigate", s.handleInvestigate)
}

// investigateState says whether Investigate with AI can run, and if not,
// why, in words for the page.
func (s *Server) investigateState() (ok bool, code, why string) {
	switch {
	case s.model() == nil:
		return false, "no_model", "No AI model is set up. An admin sets one up in Settings, under AI assistant."
	case !s.conf().Assistant.Investigate:
		return false, "off", "Investigate with AI is off. An admin turns it on in Settings, under AI assistant."
	case s.Engine == nil:
		return false, "no_search", "Search is not available on this server."
	}
	return true, "", ""
}

func (s *Server) handleInvestigateInfo(w http.ResponseWriter, r *http.Request) {
	ok, code, why := s.investigateState()
	c := s.conf()
	resp := map[string]any{"enabled": ok, "code": code, "reason": why,
		"masked": investigate.NewMasker(c.AssistantMaskFields()).Fields(),
		"limits": map[string]int{"rounds": investigate.MaxRounds, "searches": investigate.MaxSearches, "rows": investigate.RowsSent}}
	if m := s.model(); m != nil {
		resp["model"] = m.Name()
		resp["sent_to"] = config.Origin(m.URL)
		resp["local"] = isLocalModel(m.URL)
	}
	writeJSON(w, http.StatusOK, resp)
}

// isLocalModel reports whether the model runs on a private or loopback
// address, so event data stays on the network.
func isLocalModel(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "host.docker.internal" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && (a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast())
}

// investigator builds an Investigator for a request, or answers the
// request with why it cannot run.
func (s *Server) investigator(w http.ResponseWriter, r *http.Request) (*investigate.Investigator, *findings.Finding, bool) {
	if !s.detectionsReady(w) {
		return nil, nil, false
	}
	if ok, code, why := s.investigateState(); !ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": why, "code": code})
		return nil, nil, false
	}
	f, err := s.Findings.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, findings.ErrNotFound) {
		writeError(w, http.StatusNotFound, err)
		return nil, nil, false
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return nil, nil, false
	}
	m := s.model()
	if m == nil { // turned off a moment ago
		writeJSON(w, http.StatusConflict, map[string]any{"error": "No AI model is set up.", "code": "no_model"})
		return nil, nil, false
	}
	inv := &investigate.Investigator{Model: m, Search: aiSearches{s: s, r: r, finding: f.ID}, Findings: s.Findings, Intel: s.Intel,
		Mask: s.conf().AssistantMaskFields()}
	if s.Respond != nil {
		var list []respond.Info
		if list, err = s.Respond.Infos(); err == nil {
			inv.Actions = list
		}
	}
	return inv, f, true
}

// handleInvestigatePreview gathers the evidence and returns the first
// message exactly as it would be sent, without sending anything.
func (s *Server) handleInvestigatePreview(w http.ResponseWriter, r *http.Request) {
	inv, f, ok := s.investigator(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	p, err := inv.Preview(ctx, f)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preview": p})
}

// handleInvestigate runs an investigation, streaming its progress as
// one JSON object per line: status and step events while it works, then
// a result or an error.
func (s *Server) handleInvestigate(w http.ResponseWriter, r *http.Request) {
	inv, f, ok := s.investigator(w, r)
	if !ok {
		return
	}
	if investigations.Add(1) > maxInvestigations {
		investigations.Add(-1)
		writeError(w, http.StatusTooManyRequests, errors.New("too many investigations are running on this server; try again in a minute"))
		return
	}
	defer investigations.Add(-1)

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // let progress through nginx as it happens
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	enc := json.NewEncoder(w)
	send := func(e investigate.Event) {
		_ = enc.Encode(e)
		_ = rc.Flush()
	}

	// assistant.investigate_timeout bounds one investigation, model turns
	// included. It may be longer than the server's write timeout, so this
	// response gets its own deadline.
	limit := s.conf().AssistantInvestigateTimeout()
	_ = rc.SetWriteDeadline(time.Now().Add(limit + time.Minute))
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	var sentTo string
	if c, ok := inv.Model.(*assistant.Client); ok {
		sentTo = config.Origin(c.URL)
	}
	res, err := inv.Run(ctx, f, send)
	var stopped *investigate.StoppedError
	if errors.As(err, &stopped) {
		for _, st := range stopped.Steps {
			if st.By == "ai" && strings.HasPrefix(st.Error, investigate.RefusedPrefix) {
				s.audit(r, "AI investigation search refused", "finding", f.ID, "model", inv.Model.Name(),
					"query", st.Query, "reason", strings.TrimPrefix(st.Error, investigate.RefusedPrefix))
			}
		}
		searches, queries, _ := summarizeAISearches(stopped.Steps)
		s.audit(r, "Investigate with AI stopped: the model searched for a masked value", "finding", f.ID,
			"model", inv.Model.Name(), "sent_to", sentTo, "ai_searches", searches, "ai_queries", queries)
		// Planted text may stop investigations on purpose, to keep AI away
		// from the findings an attacker cares about: that is a signal on
		// the finding, so it is noted there for whoever looks next.
		if s.Findings != nil {
			if _, err := s.updateFinding(context.WithoutCancel(r.Context()), f.ID, findings.Update{Comment: investigate.StoppedNote}, "Investigate with AI"); err != nil {
				s.Log.Warn("could not note the stopped AI investigation on the finding", "finding", f.ID, "err", err)
			}
		}
		send(investigate.Event{Type: "error", Text: err.Error()})
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "Client.Timeout exceeded") {
			err = fmt.Errorf("the AI model did not answer within its answer time limit (%s); an admin can raise Answer time limit in Settings, under AI assistant, or use a faster model", shortDuration(s.conf().AssistantRequestTimeout()))
		} else if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("the investigation took longer than its time limit (%s) and was stopped; an admin can raise Investigation time limit in Settings, under AI assistant, or use a faster model", shortDuration(limit))
		}
		s.audit(r, "Investigate with AI failed", "finding", f.ID, "model", inv.Model.Name(), "sent_to", sentTo, "err", err)
		send(investigate.Event{Type: "error", Text: err.Error()})
		return
	}
	searches, queries, refused := summarizeAISearches(res.Steps)
	for _, st := range refused {
		// A search that could reveal masked values: planted text may
		// have asked for it, so it is worth a look.
		s.audit(r, "AI investigation search refused", "finding", f.ID, "model", res.Model,
			"query", st.Query, "reason", strings.TrimPrefix(st.Error, investigate.RefusedPrefix))
	}
	s.audit(r, "finding investigated with AI", "finding", f.ID, "model", res.Model, "sent_to", sentTo,
		"chars_sent", res.Sent, "ai_searches", searches, "ai_searches_refused", len(refused), "ai_queries", queries, "verdict", res.Verdict)
	send(investigate.Event{Type: "result", Result: res})
}

// aiSearches runs the searches an AI investigation chooses, each written
// to the audit log as the analyst's search with via=investigate-ai, as a
// search they ran themselves would be (WF3-07).
type aiSearches struct {
	s       *Server
	r       *http.Request
	finding string
}

func (a aiSearches) Execute(ctx context.Context, q *query.Query) (*search.Result, error) {
	start := time.Now()
	res, err := a.s.Engine.Execute(ctx, q)
	a.s.auditSearch(a.r, "search.investigate_ai: ran a search Investigate with AI chose",
		append([]any{"finding", a.finding, "via", "investigate-ai"}, a.s.searchAuditAttrs(q.String(), q, res, err, time.Since(start))...)...)
	return res, err
}
