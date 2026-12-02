// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

// The web UI's scripts and stylesheets are about 2.6 MB, and they are
// asked for again on every page load (revalidate), so they are sent
// gzipped to browsers that take it: each file is compressed once, kept,
// and served with an ETag so a reload that changed nothing costs a 304.
// Only these files of the web UI: never an API answer, which can hold a
// secret next to text an attacker chose (BREACH).

// gzipTypes are the extensions sent compressed; fonts and images are
// compressed already.
var gzipTypes = map[string]bool{".js": true, ".css": true, ".svg": true, ".json": true, ".txt": true, ".map": true}

// gzipMin is the size below which a file is sent as it is.
const gzipMin = 1024

type gzipped struct {
	body []byte // nil: send the file as it is
	etag string
}

// gzipFiles serves fsys's files gzipped, from a cache filled on first use.
type gzipFiles struct {
	fsys fs.FS
	mu   sync.Mutex
	done map[string]gzipped
}

// serve sends the file at p (a URL path) gzipped and reports true, or
// reports false when the request or the file is not one for it.
func (g *gzipFiles) serve(w http.ResponseWriter, r *http.Request, p string) bool {
	ext := strings.ToLower(path.Ext(p))
	if !gzipTypes[ext] || r.Header.Get("Range") != "" || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
		return false
	}
	name := strings.TrimPrefix(path.Clean(p), "/")
	if !fs.ValidPath(name) || name == "." {
		return false
	}
	z, ok := g.get(name)
	if !ok || z.body == nil {
		return false
	}
	h := w.Header()
	h.Add("Vary", "Accept-Encoding")
	h.Set("Content-Encoding", "gzip")
	if ct := mime.TypeByExtension(ext); ct != "" {
		h.Set("Content-Type", ct)
	}
	h.Set("ETag", z.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(z.body))
	return true
}

func (g *gzipFiles) get(name string) (gzipped, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if z, ok := g.done[name]; ok {
		return z, true
	}
	b, err := fs.ReadFile(g.fsys, name)
	if err != nil {
		return gzipped{}, false // not cached: FileServer answers it
	}
	z := gzipped{}
	if len(b) >= gzipMin {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		_, _ = zw.Write(b)
		if zw.Close() == nil {
			sum := sha256.Sum256(b)
			z = gzipped{body: buf.Bytes(), etag: `"` + hex.EncodeToString(sum[:12]) + `-gz"`}
		}
	}
	if g.done == nil {
		g.done = map[string]gzipped{}
	}
	g.done[name] = z
	return z, true
}

// acceptsGzip reports whether an Accept-Encoding header takes gzip (and
// does not refuse it with q=0).
func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		enc, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
			continue
		}
		q := strings.ReplaceAll(strings.TrimSpace(params), " ", "")
		return !(q == "q=0" || q == "q=0.0" || q == "q=0.00" || q == "q=0.000")
	}
	return false
}
