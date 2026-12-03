// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/intel"
)

// threatmatch finds indicators however an event writes them: any letter
// case, a trailing dot, IPv6 written out, an upper-case URL host (DET3-03),
// in a feed of thousands.
func TestThreatMatchIgnoresCaseAndForm(t *testing.T) {
	cl, eng, prefix := setup(t)
	ctx := context.Background()
	now := time.Now().UTC()
	index := prefix + "-network_resolution-" + now.Format("2006.01.02")
	events := []map[string]any{
		{"query": "evil-audit.example"},
		{"query": "EVIL-AUDIT.EXAMPLE"},
		{"query": "Evil-Audit.Example"},
		{"query": "eViL-aUdIt.example"},
		{"query": "evil-audit.example."},
		{"sender": "Bad@Evil-Audit.example"},
		{"recipient": "BAD@EVIL-AUDIT.EXAMPLE"},
		{"dest": "2001:DB8::BAD"},
		{"dest": "2001:0db8:0000:0000:0000:0000:0000:0bad"},
		{"url": "http://EVIL-AUDIT.EXAMPLE/payload"},
		{"query": "fine.example"},
	}
	var bulk bytes.Buffer
	for i, ev := range events {
		ev["@timestamp"] = now.Add(-time.Duration(i+1) * time.Second).Format(time.RFC3339Nano)
		ev["datamodel"] = "Network_Resolution"
		meta, _ := json.Marshal(map[string]any{"index": map[string]any{"_index": index}})
		doc, _ := json.Marshal(ev)
		bulk.Write(meta)
		bulk.WriteByte('\n')
		bulk.Write(doc)
		bulk.WriteByte('\n')
	}
	if err := cl.Do(ctx, http.MethodPost, "/_bulk?refresh=true", bulk.Bytes(), nil); err != nil {
		t.Fatal(err)
	}
	backend := intel.NewOpenSearch(cl, prefix)
	if err := backend.EnsureIndex(ctx); err != nil {
		t.Fatal(err)
	}
	store := intel.NewStore(backend)
	var inds []intel.Indicator
	for _, raw := range [][2]string{
		{intel.TypeDomain, "evil-audit.example"},
		{intel.TypeEmail, "bad@evil-audit.example"},
		{intel.TypeIP, "2001:db8::bad"},
		{intel.TypeURL, "http://evil-audit.example/payload"},
	} {
		typ, v, err := intel.Normalize(raw[0], raw[1])
		if err != nil {
			t.Fatal(err)
		}
		inds = append(inds, intel.Indicator{Type: typ, Value: v, Source: intel.ManualSource, Weight: 1})
	}
	// A feed of 20,000 domains, past what regexp clauses hold: the
	// lowercased copy of each field matches the one that matters, which
	// sorts after the rest.
	for i := range 20000 {
		inds = append(inds, intel.Indicator{Type: intel.TypeDomain, Value: fmt.Sprintf("aaa-%d.example", i), Source: intel.ManualSource, Weight: 1})
	}
	if err := store.Add(ctx, inds); err != nil {
		t.Fatal(err)
	}
	eng.Intel = store
	res := run(t, eng, "index="+prefix+"-network_resolution-* | threatmatch")
	if len(res.Rows) != len(events)-1 {
		t.Errorf("threatmatch found %d of %d: %v", len(res.Rows), len(events)-1, res.Rows)
	}
}
