// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"strings"
	"testing"
)

// DATA-05: events are stored without HTML escaping, so text of < > & takes
// the room it arrived in rather than six times it.
func TestBulkIsNotHTMLEscaped(t *testing.T) {
	text := strings.Repeat("<&>", 1000)
	body, err := encodeBulk([]IndexedDoc{{Index: "signalith-x", Doc: map[string]any{"message": text}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), text) || len(body) > len(text)+200 {
		t.Errorf("bulk body is %d bytes for %d bytes of text", len(body), len(text))
	}
}
