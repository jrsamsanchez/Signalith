// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jrsamsanchez/signalith/internal/assets"
	"github.com/jrsamsanchez/signalith/internal/datamodel"
	"github.com/jrsamsanchez/signalith/internal/detect"
	"github.com/jrsamsanchez/signalith/internal/query"
	"github.com/jrsamsanchez/signalith/internal/search"
)

func (s *Server) routeRisk(api *router) {
	api.viewer("GET /api/lookups/context", s.handleLookupContext)
	api.viewer("GET /api/lookups/{kind}", s.handleGetLookup)
	// Replacing the asset or identity list is admin work.
	api.admin("PUT /api/lookups/{kind}", s.handlePutLookup)
	api.viewer("GET /api/risk", s.handleRiskObjects)
	api.viewer("GET /api/risk/object", s.handleRiskObject)
}

var errLookupsOff = errors.New("asset and identity lists are not configured on this server")

// lookupKind maps the URL to a list; "assets.csv" asks for a download.
func lookupKind(v string) (kind string, csv bool, ok bool) {
	kind, csv = strings.CutSuffix(v, ".csv")
	return kind, csv, kind == "assets" || kind == "identities"
}

func (s *Server) handleGetLookup(w http.ResponseWriter, r *http.Request) {
	if s.Assets == nil {
		writeError(w, http.StatusServiceUnavailable, errLookupsOff)
		return
	}
	kind, csv, ok := lookupKind(r.PathValue("kind"))
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("unknown list; use assets or identities"))
		return
	}
	if csv {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+kind+`.csv"`)
		_, _ = w.Write(s.Assets.CSV(kind))
		return
	}
	// The list is the user's own, followed by the rows the sample data
	// adds for its made-up hosts and users while it is loaded ("sample"
	// counts them). Those are not part of the user's list: they never
	// override it, are not in its CSV and go when the sample is removed.
	resp := map[string]any{}
	oa, oi := s.Assets.Overlay()
	if kind == "assets" {
		// Then the osquery hosts on the Endpoints page that the list does
		// not have ("found" counts them), which also come and go on their
		// own.
		found := s.Assets.Found()
		list := append(append(s.Assets.Assets(), oa...), found...)
		resp["count"], resp["columns"] = len(list), assets.AssetColumns
		resp["items"] = list[:min(len(list), 1000)]
		resp["sample"] = len(oa)
		resp["found"] = len(found)
	} else {
		list := append(s.Assets.Identities(), oi...)
		resp["count"], resp["columns"] = len(list), assets.IdentityColumns
		resp["items"] = list[:min(len(list), 1000)]
		resp["sample"] = len(oi)
	}
	// Shared by the servers of a cluster: the version to send back in
	// If-Match with an upload.
	if s.Assets.Shared() {
		resp["shared"], resp["etag"] = true, s.Assets.ETag(kind)
	}
	writeJSON(w, http.StatusOK, resp)
}

// handlePutLookup replaces a list with uploaded CSV. Every bad line is
// reported and nothing is saved unless the whole file is valid.
func (s *Server) handlePutLookup(w http.ResponseWriter, r *http.Request) {
	if s.Assets == nil {
		writeError(w, http.StatusServiceUnavailable, errLookupsOff)
		return
	}
	kind, _, ok := lookupKind(r.PathValue("kind"))
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("unknown list; use assets or identities"))
		return
	}
	data, err := io.ReadAll(uploadBody(w, r))
	if err != nil {
		uploadFailed(w, err)
		return
	}
	n, err := s.Assets.SetIf(r.Context(), userOf(r), kind, data, ifMatch(r))
	var pe *assets.ParseError
	if errors.As(err, &pe) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the file has problems; nothing was saved", "lines": pe.Lines})
		return
	}
	if err != nil {
		if !sharedError(w, err) {
			writeError(w, http.StatusBadRequest, err)
		}
		return
	}
	// The asset and identity lists set asset priority and risk, so
	// replacing one is an audit line (WF3-04).
	s.audit(r, "lookups.replace: replaced the "+kind+" list", "target", kind, "entries", n)
	resp := map[string]any{"count": n}
	if s.Assets.Shared() {
		resp["etag"] = s.Assets.ETag(kind)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLookupContext(w http.ResponseWriter, r *http.Request) {
	if s.Assets == nil {
		writeError(w, http.StatusServiceUnavailable, errLookupsOff)
		return
	}
	c, ok := s.Assets.Lookup(r.URL.Query().Get("field"), r.URL.Query().Get("value"))
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("not in the asset or identity lists"))
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func sinceParam(r *http.Request, def string) (string, error) {
	v := strings.TrimPrefix(r.URL.Query().Get("since"), "-")
	if v == "" {
		v = def
	}
	if _, err := detect.ParseDuration(v); err != nil {
		return "", errors.New("since: " + err.Error())
	}
	return "-" + v, nil
}

// handleRiskObjects lists the users and systems with the most risk, like
// the ES Risk Analysis dashboard.
func (s *Server) handleRiskObjects(w http.ResponseWriter, r *http.Request) {
	since, err := sinceParam(r, "24h")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	q := &query.Query{Datamodel: datamodel.RiskModel, Earliest: since, Commands: []query.Command{
		&query.Stats{
			Aggs: []query.Agg{
				{Func: "sum", Field: "risk_score", Alias: "risk_score"},
				{Func: "count", Alias: "events"},
				{Func: "dc", Field: "detection_id", Alias: "detections"},
				{Func: "dc", Field: "mitre_tactic", Alias: "tactics"},
				{Func: "max", Field: "_time", Alias: "last_seen"},
			},
			By: []string{"risk_object", "risk_object_type"},
		},
		&query.Sort{Keys: []query.SortKey{{Field: "risk_score", Desc: true}}},
		&query.Head{N: 1000},
	}}
	if t := r.URL.Query().Get("type"); t != "" {
		if !slices.Contains(detect.RiskObjectTypes, t) {
			writeError(w, http.StatusBadRequest, errors.New("type must be user, system or other"))
			return
		}
		q.Search = &query.Compare{Field: "risk_object_type", Op: "=", Value: t}
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	res, err := s.Engine.Execute(ctx, q)
	if err != nil {
		writeSearchError(w, err)
		return
	}
	lastSeenAsTime(res.Rows)
	res.Rows = s.mergeRiskAliases(res.Rows)
	if len(res.Rows) > 200 {
		res.Rows = res.Rows[:200]
	}
	for _, row := range res.Rows {
		if s.Assets == nil {
			break
		}
		obj, _ := row["risk_object"].(string)
		typ, _ := row["risk_object_type"].(string)
		field := "dest"
		if typ == "user" {
			field = "user"
		}
		if c, ok := s.Assets.Lookup(field, obj); ok {
			row["context"] = c
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"objects": res.Rows, "query": q.String()})
}

// mergeRiskAliases folds rows for names the asset and identity lists tie
// to one person or host (dan.sato and CORP\dan.sato, a host and its
// address) into one row under the name risk is now filed under, with the
// names it was seen as in aliases (UI-AN-09). Risk written before the
// lists named them is stored under each name. Scores and event counts add
// up; distinct detections and tactics take the largest, as the rows do
// not say which overlap. Rows stay sorted by score.
func (s *Server) mergeRiskAliases(rows []search.Row) []search.Row {
	if s.Assets == nil {
		return rows
	}
	type key struct{ typ, name string }
	byKey := map[key]search.Row{}
	var out []search.Row
	for _, row := range rows {
		obj, _ := row["risk_object"].(string)
		typ, _ := row["risk_object_type"].(string)
		name, _, ok := s.Assets.RiskKey(typ, obj)
		if !ok {
			out = append(out, row)
			continue
		}
		k := key{typ, strings.ToLower(name)}
		m, seen := byKey[k]
		if !seen {
			m = search.Row{}
			for f, v := range row {
				m[f] = v
			}
			m["risk_object"] = name
			m["aliases"] = []string{}
			byKey[k] = m
			out = append(out, m)
		} else {
			for _, f := range []string{"risk_score", "events"} {
				a, _ := toFloat(m[f])
				b, _ := toFloat(row[f])
				m[f] = a + b
			}
			for _, f := range []string{"detections", "tactics"} {
				a, _ := toFloat(m[f])
				if b, ok := toFloat(row[f]); ok && b > a {
					m[f] = row[f]
				}
			}
			if ls, _ := row["last_seen"].(string); ls > fmt.Sprint(m["last_seen"]) {
				m["last_seen"] = ls
			}
		}
		if !strings.EqualFold(obj, name) {
			m["aliases"] = append(m["aliases"].([]string), obj)
		}
	}
	slices.SortStableFunc(out, func(a, b search.Row) int {
		x, _ := toFloat(a["risk_score"])
		y, _ := toFloat(b["risk_score"])
		return cmp.Compare(y, x)
	})
	return out
}

// lastSeenAsTime turns each row's last_seen, max(_time) in epoch seconds,
// into RFC 3339 text, which the Risk page reads as a date.
func lastSeenAsTime(rows []search.Row) {
	for _, row := range rows {
		if sec, ok := row["last_seen"].(float64); ok {
			row["last_seen"] = time.Unix(0, int64(sec*1e9)).UTC().Format(time.RFC3339Nano)
		} else if sec, ok := row["last_seen"].(int64); ok {
			row["last_seen"] = time.Unix(sec, 0).UTC().Format(time.RFC3339Nano)
		}
	}
}

// handleRiskObject returns the risk events for one object, newest first.
func (s *Server) handleRiskObject(w http.ResponseWriter, r *http.Request) {
	since, err := sinceParam(r, "7d")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	obj, typ := r.URL.Query().Get("object"), r.URL.Query().Get("type")
	if obj == "" || !slices.Contains(detect.RiskObjectTypes, typ) {
		writeError(w, http.StatusBadRequest, errors.New("object and type (user, system or other) are required"))
		return
	}
	// Every name the lists give the object counts as the object, since
	// risk written before the lists named it is stored under each name.
	var objMatch query.Expr = &query.Compare{Field: "risk_object", Op: "=", Value: obj}
	var aliases []string
	if s.Assets != nil {
		if name, names, ok := s.Assets.RiskKey(typ, obj); ok {
			or := &query.Or{}
			for _, n := range names {
				or.Children = append(or.Children, &query.Compare{Field: "risk_object", Op: "=", Value: n, Exact: true})
			}
			if !slices.ContainsFunc(names, func(n string) bool { return n == obj }) {
				or.Children = append(or.Children, &query.Compare{Field: "risk_object", Op: "=", Value: obj, Exact: true})
			}
			objMatch, obj = or, name
			aliases = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return strings.EqualFold(n, name) })
		}
	}
	q := &query.Query{Datamodel: datamodel.RiskModel, Earliest: since, Search: &query.And{Children: []query.Expr{
		objMatch,
		&query.Compare{Field: "risk_object_type", Op: "=", Value: typ},
	}}, Commands: []query.Command{&query.Head{N: 500}}}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	res, err := s.Engine.Execute(ctx, q)
	if err != nil {
		writeSearchError(w, err)
		return
	}
	total := 0.0
	for _, row := range res.Rows {
		if v, ok := toFloat(row["risk_score"]); ok {
			total += v
		}
	}
	resp := map[string]any{"events": res.Rows, "total": total, "query": q.String(), "object": obj}
	if len(aliases) > 0 {
		resp["aliases"] = aliases
	}
	if s.Assets != nil {
		field := "dest"
		if typ == "user" {
			field = "user"
		}
		if c, ok := s.Assets.Lookup(field, obj); ok {
			resp["context"] = c
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	}
	return 0, false
}
