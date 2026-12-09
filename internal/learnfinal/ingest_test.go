// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/ingest"
	"github.com/jrsamsanchez/signalith/internal/store"
)

// The exam file goes through the code /api/ingest runs, in process: the
// handler hands the body to ingest.Pipeline.IngestBody, which checks the
// body's limits, decodes each record as the server does and parses it
// with the built-in parsers. Only the store is a fake, holding the
// documents OpenSearch would get. The tag is any a learner might choose.

type memStore struct{ docs []store.IndexedDoc }

func (m *memStore) Bulk(_ context.Context, docs []store.IndexedDoc) ([]store.BulkItemError, error) {
	m.docs = append(m.docs, docs...)
	return nil, nil
}

func ingestPlan(t *testing.T, p *Plan, tag string) []map[string]any {
	t.Helper()
	ev := p.Events()
	ms := &memStore{}
	// Loaded half an hour after issue, as a learner would.
	pl := &ingest.Pipeline{Store: ms, Prefix: "signalith", Now: func() time.Time { return p.End.Add(30 * time.Minute) }}
	res, err := pl.IngestBody(context.Background(), tag, ev)
	if err != nil {
		t.Fatalf("seed %d: ingest: %v", p.Seed, err)
	}
	lines := bytes.Count(ev, []byte("\n"))
	if res.Received != lines || res.Indexed != lines || res.Rejected != 0 || res.Retimed != 0 || res.FieldsDropped != 0 || len(res.Errors) != 0 {
		t.Fatalf("seed %d: %d lines, result %+v", p.Seed, lines, res)
	}
	out := make([]map[string]any, len(ms.docs))
	for i, d := range ms.docs {
		out[i] = d.Doc
	}
	return out
}

// values is every text value of a document, list members included.
func values(doc map[string]any) []string {
	var out []string
	for _, v := range doc {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case []string:
			out = append(out, x...)
		case []any:
			for _, e := range x {
				out = append(out, fmt.Sprint(e))
			}
		}
	}
	return out
}

func TestIngestParsesEveryRecord(t *testing.T) {
	seeds := []uint64{1, 2, 3, 4, 5, 6, 7, 8}
	if quick() {
		seeds = seeds[:2]
	}
	for _, tag := range []string{"final", "custom.final-exam", "exam"} {
		for _, seed := range seeds {
			p := mustPlan(t, seed, end1)
			docs := ingestPlan(t, p, tag)
			times := eventTimes(t, p.Events())
			other := 0
			for i, d := range docs {
				// Every event keeps its own time, never the arrival time.
				ts, _ := d["@timestamp"].(string)
				got, err := time.Parse(time.RFC3339Nano, ts)
				if err != nil || !got.Equal(times[i]) {
					t.Fatalf("seed %d doc %d: @timestamp %q, the line says %v", seed, i, ts, times[i])
				}
				if d[ingest.DeviceClockField] != nil {
					t.Fatalf("seed %d doc %d: kept a device clock", seed, i)
				}
				if d["datamodel"] == "Other" {
					other++
				}
				if d["datamodel"] != "Other" && d["host"] == nil && d["dest"] == nil {
					t.Errorf("seed %d doc %d: no host: %v", seed, i, d)
				}
			}
			// Only cron lines and sensor health are left in Other.
			if other > len(docs)/5 {
				t.Errorf("seed %d tag %s: %d of %d events parsed into no data model", seed, tag, other, len(docs))
			}
		}
	}
}

// The answers a learner types are values of parsed fields, so a field
// search finds them; and every threat intel indicator the plan counts as
// present is in a stored field, every other one in none.
func TestIngestAnswersAreInParsedFields(t *testing.T) {
	seeds := []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if quick() {
		seeds = seeds[:2]
	}
	for _, seed := range seeds {
		p := mustPlan(t, seed, end1)
		docs := ingestPlan(t, p, "final")
		fieldVals := map[string]map[string]bool{} // kind -> normalised values
		var all bytes.Buffer
		for _, d := range docs {
			for _, v := range values(d) {
				for _, k := range []string{KindAccount, KindHost, KindIP, KindDomain} {
					if fieldVals[k] == nil {
						fieldVals[k] = map[string]bool{}
					}
					fieldVals[k][Normalize(k, v)] = true
				}
				all.WriteString(strings.ToLower(v))
				all.WriteByte('\n')
			}
		}
		briefNames := map[string]bool{}
		for _, a := range p.Brief.Assets {
			briefNames[Normalize(KindHost, a.Name)] = true
			briefNames[Normalize(KindAccount, a.Owner)] = true
		}
		for _, it := range p.Items {
			switch it.Kind {
			case KindAccount, KindHost, KindIP, KindDomain:
			default:
				continue
			}
			found := false
			for _, a := range it.Answers {
				found = found || fieldVals[it.Kind][a] || it.Template == "in.owner" && briefNames[a]
			}
			if !found {
				t.Errorf("seed %d %s (%s): no parsed field holds %v", seed, it.ID, it.Template, it.Answers)
			}
		}
		present := map[string]bool{}
		w, _, err := build(p.Seed, p.End)
		if err != nil {
			t.Fatal(err)
		}
		for _, ind := range w.intelPresent {
			present[ind.Value] = true
		}
		for _, ind := range p.Brief.Intel {
			if got := appears(all.Bytes(), ind.Value); got != present[ind.Value] {
				t.Errorf("seed %d: indicator %s in parsed fields: %v, counted present: %v", seed, ind.Value, got, present[ind.Value])
			}
		}
	}
}
