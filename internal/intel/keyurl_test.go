// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// abuse.ch exports take the key in the URL path. The key is filled in only
// for the request, escaped as one path segment, and not also sent as a
// header; the feed's settings keep the placeholder.
func TestKeyInURLPath(t *testing.T) {
	var gotPath, gotHeader string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotHeader = r.URL.EscapedPath(), r.Header.Get("Auth-Key")
		if !strings.HasPrefix(r.URL.Path, "/v2/files/exports/s3cret/key+1/") {
			http.Error(w, "unknown key", http.StatusUnauthorized)
			return
		}
		w.Write([]byte("# id,dateadded,url\n\"1\",\"2026-12-15\",\"http://bad.example/x\"\n"))
	}))
	defer srv.Close()
	f := newTestFeeds(t)
	f.HTTP = srv.Client()
	fd := Feed{Name: "urlhaus", Kind: KindURL, URL: srv.URL + "/v2/files/exports/{Auth-Key}/recent.csv",
		Format: FormatCSV, Type: TypeURL, Column: "url", Headers: map[string]string{"Auth-Key": "s3cret/key+1"}, Source: SourceUI}
	got, err := f.fetch(context.Background(), fd, time.Now(), fetchLimits{MaxBytes: 1 << 20})
	if err != nil || len(got.Result.Indicators) != 1 {
		t.Fatalf("fetch = %+v %v", got, err)
	}
	if gotPath != "/v2/files/exports/s3cret%2Fkey+1/recent.csv" || gotHeader != "" {
		t.Errorf("path %q, header %q", gotPath, gotHeader)
	}
	if !strings.Contains(fd.URL, "{Auth-Key}") {
		t.Error("feed URL lost its placeholder")
	}

	// A wrong key: the message never shows it, raw or escaped.
	fd.Headers["Auth-Key"] = "wrong/key"
	_, err = f.fetch(context.Background(), fd, time.Now(), fetchLimits{MaxBytes: 1 << 20})
	msg := describe(err, fd, time.Minute)
	if err == nil || strings.Contains(msg, "wrong") || !strings.Contains(msg, "API key") {
		t.Errorf("wrong key = %q", msg)
	}
}

// The scrubbed message hides a path-escaped key that a server echoes.
func TestScrubEscapedKey(t *testing.T) {
	fd := Feed{Headers: map[string]string{"Auth-Key": "ab/cd+ef"}, Source: SourceUI}
	if got := scrub("not found: /v2/files/exports/ab%2Fcd+ef/recent.csv", fd); strings.Contains(got, "ab%2Fcd") {
		t.Errorf("scrub = %q", got)
	}
}

func TestFillURL(t *testing.T) {
	cat := Feed{Catalog: "urlhaus", URL: "https://urlhaus-api.abuse.ch/v2/files/exports/{Auth-Key}/recent.csv", Source: SourceUI}
	if _, _, err := fillURL(cat, cat.URL); err == nil || !strings.Contains(err.Error(), "needs an API key") {
		t.Errorf("no key = %v", err)
	}
	for _, bad := range []string{".", ".."} {
		fd := cat
		fd.Headers = map[string]string{"auth-key": bad}
		if _, _, err := fillURL(fd, fd.URL); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	fd := cat
	fd.Headers = map[string]string{"auth-key": "k"} // header names ignore case
	got, used, err := fillURL(fd, fd.URL)
	if err != nil || got != "https://urlhaus-api.abuse.ch/v2/files/exports/k/recent.csv" || !used["auth-key"] {
		t.Errorf("fill = %q %v %v", got, used, err)
	}
	if _, _, err := fillURL(fd, "http://plain.example/{Auth-Key}/x"); err == nil {
		t.Error("key put into a plain http URL")
	}
	for _, bad := range []string{"https://feeds.example/x?key={Auth-Key}", "https://{Auth-Key}.feeds.example/x", "https://feeds.example/x#{Auth-Key}"} {
		if _, _, err := fillURL(fd, bad); err == nil {
			t.Errorf("key put outside the path: %s", bad)
		}
	}
	if got, used, err := fillURL(fd, "https://feeds.example/list.txt"); err != nil || got != "https://feeds.example/list.txt" || used != nil {
		t.Errorf("no placeholder = %q %v %v", got, used, err)
	}
}

func TestKeyInURLProblems(t *testing.T) {
	cases := []struct {
		spec FeedSpec
		want string // "" for no problem
	}{
		{FeedSpec{URL: "https://mb-api.abuse.ch/v2/files/exports/{Auth-Key}/recent.csv", Headers: map[string]string{"Auth-Key": "k"}}, ""},
		{FeedSpec{URL: "https://mb-api.abuse.ch/v2/files/exports/{Auth-Key}/recent.csv"}, "set header Auth-Key"},
		{FeedSpec{URL: "http://feeds.example/{Auth-Key}/x", Headers: map[string]string{"Auth-Key": "k"}}, "must start with https://"},
		{FeedSpec{URL: "https://feeds.example/x?key={Auth-Key}", Headers: map[string]string{"Auth-Key": "k"}}, "only be in the url's path"},
		{FeedSpec{Kind: KindTAXII, URL: "https://cti.example/{Auth-Key}/", Collection: "c", Headers: map[string]string{"Auth-Key": "k"}}, "TAXII"},
	}
	for _, c := range cases {
		s := c.spec
		s.Name = "keyed"
		if s.Type == "" {
			s.Type = TypeSHA256
		}
		s.Defaults()
		var msgs []string
		for _, p := range s.Problems(false) {
			msgs = append(msgs, p.Msg)
		}
		got := strings.Join(msgs, "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: problems %q, want %q", s.URL, got, c.want)
		}
	}
}

// Feeds still set to a retired abuse.ch address, from the page or from
// signalith.yaml, move to the current export when they load.
func TestRetiredCatalogURLs(t *testing.T) {
	for id, urls := range retiredURLs {
		e, _ := CatalogByID(id)
		for _, old := range urls {
			for _, u := range []string{old, strings.TrimSuffix(old, "/"), strings.Replace(old, "https://", "HTTPS://", 1)} {
				fd := FeedSpec{Name: id, URL: u, Format: FormatLines, Type: e.Type, Headers: map[string]string{"Auth-Key": "k"}}.Feed(SourceUI)
				if fd.URL != e.URL || fd.Format != e.Format || fd.Column != e.Column || fd.Headers["Auth-Key"] != "k" {
					t.Errorf("%s: %s -> %s %s %s", id, u, fd.URL, fd.Format, fd.Column)
				}
			}
		}
	}
	// Other feeds keep their settings.
	fd := FeedSpec{Name: "other", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", Format: FormatLines}.Feed(SourceUI)
	if fd.URL != "https://feodotracker.abuse.ch/downloads/ipblocklist.txt" || fd.Format != FormatLines {
		t.Errorf("feodo = %+v", fd)
	}
	// A migrated feed is marked as added on the catalog.
	f := newTestFeeds(t, FeedSpec{Name: "urlhaus", URL: "https://urlhaus.abuse.ch/downloads/text_recent/", Type: TypeURL}.Feed(SourceConfig))
	for _, v := range f.Catalog() {
		if v.ID == "urlhaus" && (!v.Added || v.Feed != "urlhaus") {
			t.Errorf("urlhaus = %+v", v)
		}
	}
}

// A catalog feed that needs a key says so once, with where to get one.
func TestCatalogKeyProblemOnce(t *testing.T) {
	f := newTestFeeds(t)
	_, err := f.AddFeed(FeedInput{Catalog: "malwarebazaar"})
	ie, ok := err.(*InputError)
	if !ok || len(ie.Problems) != 1 || !strings.Contains(ie.Problems[0].Msg, "auth.abuse.ch") {
		t.Fatalf("add without key = %v", err)
	}
}
