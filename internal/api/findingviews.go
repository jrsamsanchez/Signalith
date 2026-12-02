// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jrsamsanchez/signalith/internal/findingviews"
)

// routeFindingViews adds each user's saved views of the findings queue.
// They are the user's own, like their setup guide answers, so every role
// that sees the queue keeps its own.
func (s *Server) routeFindingViews(api *router) {
	api.viewer("GET /api/me/finding-views", s.handleGetFindingViews)
	api.viewer("PUT /api/me/finding-views", s.handlePutFindingViews)
	// The Search page's saved searches are kept the same way.
	api.viewer("GET /api/me/search-views", s.handleGetSearchViews)
	api.viewer("PUT /api/me/search-views", s.handlePutSearchViews)
}

func (s *Server) searchViews() findingviews.Store {
	if s.SearchViews != nil {
		return s.SearchViews
	}
	return &s.searchViewsMem
}

func (s *Server) handleGetSearchViews(w http.ResponseWriter, r *http.Request) {
	getViews(w, r, s.searchViews(), "saved searches")
}

func (s *Server) handlePutSearchViews(w http.ResponseWriter, r *http.Request) {
	putViews(w, r, s.searchViews(), findingviews.Searches, "searches")
}

func (s *Server) findingViews() findingviews.Store {
	if s.FindingViews != nil {
		return s.FindingViews
	}
	return &s.findingViewsMem
}

func (s *Server) handleGetFindingViews(w http.ResponseWriter, r *http.Request) {
	getViews(w, r, s.findingViews(), "saved views")
}

// handlePutFindingViews replaces the user's views with the list sent:
// adding, renaming, reordering and deleting are all one PUT.
func (s *Server) handlePutFindingViews(w http.ResponseWriter, r *http.Request) {
	putViews(w, r, s.findingViews(), findingviews.Findings, "views")
}

func getViews(w http.ResponseWriter, r *http.Request, st findingviews.Store, what string) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	vs, err := st.Get(ctx, principalOf(r).Username)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("could not read your "+what+": "+err.Error()))
		return
	}
	if vs == nil {
		vs = []findingviews.View{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"views": vs})
}

func putViews(w http.ResponseWriter, r *http.Request, st findingviews.Store, k *findingviews.Kind, what string) {
	var body struct {
		Views []findingviews.View `json:"views"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	vs, err := k.Validate(body.Views)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := st.Put(ctx, principalOf(r).Username, vs); err != nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("could not save your "+what+": "+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"views": vs})
}
