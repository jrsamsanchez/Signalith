// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/store"
)

type tplBulk struct{ *osDoer }

func (tplBulk) Bulk(context.Context, []store.IndexedDoc) ([]store.BulkItemError, error) {
	return nil, nil
}

// A changed audit template is raised once as audit.tamper and saved
// again; an unchanged one raises nothing.
func TestHealPutsTheTemplateBack(t *testing.T) {
	HealEvery = 0
	defer func() { HealEvery = 5 * time.Minute }()
	s := newTestSink(t, SinkOptions{Dir: filepath.Join(t.TempDir(), "spool"), NodeID: "n1", Prefix: testPrefix})
	var tapped []Event
	s.SetTap(func(ev Event) { tapped = append(tapped, ev) })
	d := &osDoer{answers: map[string]string{}}
	s.SetTarget(tplBulk{d}, testPrefix)
	s.CheckTemplate("")
	sim := http.MethodPost + " /_index_template/_simulate_index/" + url.PathEscape(IndexName(testPrefix, time.Date(s.now().UTC().Year(), s.now().UTC().Month()+1, 1, 0, 0, 0, 0, time.UTC)))
	d.answers[sim] = simulated(t, testPrefix, "", nil)
	cur := http.MethodPost + " /_index_template/_simulate_index/" + url.PathEscape(IndexName(testPrefix, s.now()))
	d.answers[cur] = simulated(t, testPrefix, "", nil)
	s.healNow(context.Background(), true)
	if n := tamperCount(tapped, ActionTamper); n != 0 {
		t.Fatalf("%d tamper records for an unchanged template", n)
	}
	d.answers[sim] = simulated(t, testPrefix, "", func(m map[string]any) {
		m["template"].(map[string]any)["settings"].(map[string]any)["index"].(map[string]any)["blocks"] = map[string]any{"write": "true"}
	})
	put := http.MethodPut + " /_index_template/" + url.PathEscape(TemplateName(testPrefix))
	for range 2 {
		s.healNow(context.Background(), true)
	}
	if n := tamperCount(tapped, ActionTamper); n != 1 {
		t.Fatalf("%d tamper records, want 1: %+v", n, tapped)
	}
	puts := 0
	for _, k := range d.sent {
		if k == put {
			puts++
		}
	}
	if puts == 0 {
		t.Fatal("the template was not saved again")
	}
}

func tamperCount(evs []Event, action string) int {
	n := 0
	for _, ev := range evs {
		if ev.Action == action {
			n++
		}
	}
	return n
}
