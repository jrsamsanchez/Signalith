// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A server whose certificate does not cover the name in its address is
// told apart from one whose certificate is not from the cluster's
// certificate authority: the fix is its address.
func TestDialBackNameNotCovered(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	// httptest's certificate covers 127.0.0.1 and example.com, not
	// "localhost".
	u := strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)
	s := &Server{}
	_, detail := s.dialBack(context.Background(), u)
	if !strings.Contains(detail, "does not cover the name localhost") {
		t.Fatalf("a name the certificate does not cover: %q", detail)
	}
	// Its address the certificate covers, from an authority this server
	// does not trust.
	if _, detail := s.dialBack(context.Background(), ts.URL); !strings.Contains(detail, "is not from the cluster's") {
		t.Fatalf("an unknown authority: %q", detail)
	}
}
