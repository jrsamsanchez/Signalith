// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

// Package learnfinal builds the practical final exam of the Signalith
// Fundamentals course: from a seed and an end time, a scenario of six
// hours of a fictional company's logs with one intrusion, one or two
// smaller attacks and two or three harmless look-alikes hidden in
// ordinary activity; the briefing the learner reads (asset list, threat
// intel, answer rules); and ten questions, graded from the stored plan.
//
// The learner loads Events into their own Signalith the way module 2's
// lab does: a JSON lines file POSTed to /api/ingest with an agent token.
// Every record has a shape Signalith's ingest already parses into fields
// (Windows Security and Sysmon events, Linux syslog lines, Zeek logs), so
// every answer can be found by searching. No answer is a finding ID.
//
// The server stores the Plan (about 20 kB of JSON, most of it the asset
// list, which names every host so it gives nothing away) and grades from
// it. The plan holds the seed, the end time, the briefing and the
// questions with their normalised answers; Events renders the file again
// from the seed and checks it against the digest the plan recorded, so a
// stored plan can never be served events it was not built for.
package learnfinal

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// Format is the plan and file format. A change to what a seed makes
	// (new stories, other names, other record shapes) needs a new one.
	// Format 2 moved the generator from a PCG to ChaCha8 (FB-08). No
	// Format 1 plan was ever stored by a running server, so only the
	// current Format is graded and rendered.
	Format = 2
	// NumQuestions is how many questions a plan asks.
	NumQuestions = 10
	// PassMark is how many must be right to pass.
	PassMark = 8
	// Window is how long the scenario's events span, ending at end.
	Window = 6 * time.Hour
)

// Question is one exam question as the page shows it. Choices is set for
// Kind choice: twenty items, one of them right.
type Question struct {
	ID      string   `json:"id"`
	Text    string   `json:"text"`
	Kind    string   `json:"kind"`
	Choices []string `json:"choices,omitempty"`
}

// Item is a question with what grading needs. It never leaves the server.
type Item struct {
	Question
	// Answers are the accepted answers, normalised.
	Answers []string `json:"answers"`
	// Decoys are plausible wrong answers from the scenario's other
	// stories, normalised; kept so tests and reviewers can see the trap.
	Decoys []string `json:"decoys,omitempty"`
	// Template is the bank template the question came from.
	Template string `json:"template"`
	// Decision marks a question that needs telling the attack from a
	// look-alike.
	Decision bool `json:"decision,omitempty"`
}

// Plan is a scenario: what the server stores for an attempt.
type Plan struct {
	Format int       `json:"format"`
	Seed   uint64    `json:"seed,string"`
	End    time.Time `json:"end"`
	// Shape names the scenario's stories and variants, for reviewers and
	// the variety tests. It is never shown to the learner.
	Shape string `json:"shape"`
	// Digest is the lower-case hex SHA-256 of Events.
	Digest string   `json:"digest"`
	Brief  Briefing `json:"briefing"`
	Items  []Item   `json:"questions"`
}

// NewPlan builds the scenario for seed, ending at end (truncated to the
// minute, in UTC). The events start no earlier than end minus Window.
func NewPlan(seed uint64, end time.Time) (*Plan, error) {
	if seed == 0 {
		return nil, errors.New("learnfinal: seed must not be 0")
	}
	if end.IsZero() {
		return nil, errors.New("learnfinal: no end time")
	}
	end = end.UTC().Truncate(time.Minute)
	if y := end.Year(); y < 2000 || y > 9999 {
		// RFC 3339 has four-digit years, and Signalith files an event
		// older than a week under its arrival anyway.
		return nil, fmt.Errorf("learnfinal: end time %s is out of range", end.Format(time.RFC3339))
	}
	w, events, err := build(seed, end)
	if err != nil {
		return nil, err
	}
	items, err := w.drawQuestions()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(events)
	return &Plan{
		Format: Format,
		Seed:   seed,
		End:    end,
		Shape:  w.shape(),
		Digest: hex.EncodeToString(sum[:]),
		Brief:  Briefing{Assets: w.assets, Intel: w.intel, Rules: w.rules()},
		Items:  items,
	}, nil
}

// build makes the world and its events. It runs the same way for NewPlan
// and Events, so both see the same bytes.
func build(seed uint64, end time.Time) (w *world, events []byte, err error) {
	defer func() {
		// A bug in a story must not take the server down: it is an error
		// for this seed, and the tests run thousands of seeds to find it.
		if r := recover(); r != nil {
			w, events, err = nil, nil, fmt.Errorf("learnfinal: seed %d: %v", seed, r)
		}
	}()
	w = newWorld(seed, end)
	w.pickServices()
	w.buildIntrusion()
	w.buildSides()
	w.noise()
	if w.err != nil {
		return nil, nil, w.err
	}
	events = w.render()
	w.makeAssets()
	w.makeIntel(events)
	return w, events, nil
}

// shape names the scenario's stories and their variants.
func (w *world) shape() string {
	in := w.in
	where := "first"
	if in.persistOnTarget {
		where = "target"
	}
	var lesser, decoys []string
	for _, s := range w.others {
		if s.lesser {
			lesser = append(lesser, s.id)
		} else {
			decoys = append(decoys, s.id)
		}
	}
	return fmt.Sprintf("%s/%s/%s/%s/%s@%s/%s/%d|%s|%s", in.entry.id, in.exec.id, in.cred.id, in.lateral.id,
		in.persist.id, where, in.exfil.id, len(in.targets), strings.Join(lesser, ","), strings.Join(decoys, ","))
}

// Events is the exam file: JSON lines for /api/ingest, the same bytes
// for the same (seed, end). It is nil when the plan is of another Format
// or its digest does not match what this version of the package makes:
// a stored plan is never served events it was not built for.
func (p *Plan) Events() []byte {
	if p == nil || p.Format != Format || p.Seed == 0 {
		return nil
	}
	_, events, err := build(p.Seed, p.End.UTC())
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(events)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.Digest)) != 1 {
		return nil
	}
	return events
}

// Briefing is what the exam page shows: assets, intel and answer rules.
func (p *Plan) Briefing() Briefing {
	return Briefing{
		Assets: append([]Asset(nil), p.Brief.Assets...),
		Intel:  append([]Indicator(nil), p.Brief.Intel...),
		Rules:  append([]string(nil), p.Brief.Rules...),
	}
}

// Questions are the plan's questions, without their answers.
func (p *Plan) Questions() []Question {
	out := make([]Question, len(p.Items))
	for i, it := range p.Items {
		q := it.Question
		q.Choices = append([]string(nil), it.Choices...)
		out[i] = q
	}
	return out
}

// Grade counts the right answers in answers, keyed by question ID. Each
// answer is normalised for its question's kind and compared in constant
// time with every accepted answer. A missing answer is wrong; keys that
// are no question's ID are ignored. A choice must be one of the listed
// items.
func (p *Plan) Grade(answers map[string]string) int {
	right := 0
	for _, it := range p.Items {
		a, ok := answers[it.ID]
		n := Normalize(it.Kind, a)
		match := 0
		for _, want := range it.Answers {
			// Every accepted answer is compared, whether or not one
			// already matched.
			eq := subtle.ConstantTimeCompare([]byte(n), []byte(want))
			match |= eq
		}
		if it.Kind == KindChoice && !inChoices(it.Choices, n) {
			match = 0
		}
		if ok && n != "" && match == 1 {
			right++
		}
	}
	return right
}

func inChoices(choices []string, n string) bool {
	found := false
	for _, c := range choices {
		if Normalize(KindChoice, c) == n {
			found = true
		}
	}
	return found
}

// nameHash is a stable hex SHA-256 of a name, for made-up file hashes.
func nameHash(s string) string {
	sum := sha256.Sum256([]byte("learnfinal:" + s))
	return hex.EncodeToString(sum[:])
}
