// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

// TestStaticFilesStayInTheirFolder: the public /assets/ route serves only
// the assets folder, lists no folder, and refuses encoded slashes and dot
// segments, so the app's own scripts stay behind sign-in.
func TestStaticFilesStayInTheirFolder(t *testing.T) {
	ts, _ := newUsersServer(t, func(s *Server) {
		s.UI = fstest.MapFS{
			"index.html":       {Data: []byte("<h1>app</h1>")},
			"login.html":       {Data: []byte("<h1>sign in</h1>")},
			"app.js":           {Data: []byte("// app")},
			"assets/login.js":  {Data: []byte("// login")},
			"assets/css/a.css": {Data: []byte("body{}")},
		}
	})
	get := func(path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", ts.URL+"/", nil)
		req.URL.Opaque = path // sent exactly as written
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, b.String()
	}
	for _, path := range []string{"/assets/login.js", "/assets/css/a.css"} {
		if code, _ := get(path); code != 200 {
			t.Errorf("%s = %d, want 200", path, code)
		}
	}
	for _, path := range []string{
		"/assets/..%2fapp.js", "/assets/..%2Fapp.js", "/assets/%2e%2e/app.js", "/assets/%2e%2e%2fapp.js",
		"/assets/..%5capp.js", "/assets/", "/assets/css/", "/assets/..%2f", "/assets/%2e%2e/",
	} {
		code, body := get(path)
		if code != 404 || strings.Contains(body, "// app") || strings.Contains(body, "<h1>app") {
			t.Errorf("%s without a session = %d %q, want 404", path, code, body)
		}
	}
	if code, _ := get("/app.js"); code != 401 {
		t.Errorf("/app.js without a session = %d, want 401", code)
	}
	// Signed in, folders are still not listed.
	_, _, c := login(t, ts, "admin", adminPass)
	req, _ := http.NewRequest("GET", ts.URL+"/assets/css/", nil)
	req.AddCookie(c)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("signed-in folder listing = %d, want 404", resp.StatusCode)
	}
}

// TestStaticFilesGzipped: scripts and stylesheets go gzipped to a browser
// that takes it, with an ETag that answers 304 when unchanged; small
// files, a Range request and a client without gzip get the file as it is.
func TestStaticFilesGzipped(t *testing.T) {
	big := strings.Repeat("body { color: red; }\n", 200)
	ts, _ := newUsersServer(t, func(s *Server) {
		s.UI = fstest.MapFS{
			"index.html":       {Data: []byte("<h1>app</h1>")},
			"login.html":       {Data: []byte("<h1>sign in</h1>")},
			"assets/css/a.css": {Data: []byte(big)},
			"assets/small.js":  {Data: []byte("// small")},
		}
	})
	get := func(path string, h map[string]string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	resp := get("/assets/css/a.css", map[string]string{"Accept-Encoding": "br, gzip"})
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "gzip" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/css") ||
		resp.Header.Get("Vary") != "Accept-Encoding" || resp.Header.Get("ETag") == "" {
		t.Fatalf("gzip: %d %v", resp.StatusCode, resp.Header)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(zr); string(b) != big {
		t.Errorf("gzipped body differs: %d bytes", len(b))
	}
	if r := get("/assets/css/a.css", map[string]string{"Accept-Encoding": "gzip", "If-None-Match": resp.Header.Get("ETag")}); r.StatusCode != 304 {
		t.Errorf("If-None-Match = %d, want 304", r.StatusCode)
	}
	for name, h := range map[string]map[string]string{
		"no gzip":  {"Accept-Encoding": "identity"},
		"refused":  {"Accept-Encoding": "gzip;q=0"},
		"range":    {"Accept-Encoding": "gzip", "Range": "bytes=0-9"},
		"small.js": {"Accept-Encoding": "gzip"},
	} {
		path := "/assets/css/a.css"
		if name == "small.js" {
			path = "/assets/small.js"
		}
		if r := get(path, h); r.Header.Get("Content-Encoding") != "" || r.StatusCode >= 400 {
			t.Errorf("%s: %d %q, want the file as it is", name, r.StatusCode, r.Header.Get("Content-Encoding"))
		}
	}
	// The folder rules still apply.
	if r := get("/assets/..%2fcss/a.css", map[string]string{"Accept-Encoding": "gzip"}); r.StatusCode != 404 {
		t.Errorf("encoded slash = %d, want 404", r.StatusCode)
	}
}

func TestAcceptsGzip(t *testing.T) {
	for h, want := range map[string]bool{
		"gzip": true, "deflate, gzip;q=1.0, *;q=0.5": true, "GZIP": true, "gzip ; q=0.5": true,
		"": false, "br": false, "gzip;q=0": false, "gzip; q=0.000": false, "x-gzip": false,
	} {
		if acceptsGzip(h) != want {
			t.Errorf("acceptsGzip(%q) = %v", h, !want)
		}
	}
}
