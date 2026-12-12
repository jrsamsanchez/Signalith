// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"strings"
	"testing"
	"time"
)

// DATA-06: a query's length, the nesting of its search and its number of
// terms and commands are capped, and printing it back is linear.
func TestQueryShapeLimits(t *testing.T) {
	for name, src := range map[string]string{
		"long":     "a=" + strings.Repeat("x", MaxQueryBytes),
		"not":      strings.Repeat("NOT ", maxSearchNesting+1) + "a=1",
		"parens":   strings.Repeat("(", maxSyntaxNesting+1) + "a=1" + strings.Repeat(")", maxSyntaxNesting+1),
		"or":       strings.Repeat("(a=1 OR ", maxSearchNesting+1) + "a=1" + strings.Repeat(")", maxSearchNesting+1),
		"terms":    strings.Repeat("a ", maxSearchTerms+1),
		"commands": "a" + strings.Repeat(" | head 1", maxCommands+1),
	} {
		if _, err := Parse(src); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	for name, src := range map[string]string{
		"not":      strings.Repeat("NOT ", maxSearchNesting-1) + "a=1",
		"parens":   strings.Repeat("(", maxSearchNesting) + "a=1" + strings.Repeat(")", maxSearchNesting),
		"terms":    strings.Repeat("a ", 1000),
		"commands": "a" + strings.Repeat(" | head 1", 100),
	} {
		q, err := Parse(src)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, err := Parse(q.String()); err != nil {
			t.Errorf("%s printed back does not parse: %v", name, err)
		}
	}
}

func TestPrintingDeepSearchIsQuick(t *testing.T) {
	src := strings.Repeat("NOT (a=1 OR ", maxSearchNesting/2-1) + "a=1" + strings.Repeat(")", maxSearchNesting/2-1)
	src += strings.Repeat(" b=2", maxSearchTerms/2)
	q, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for range 10 {
		_ = q.String()
		_ = q.Drilldown()
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("printing took %s", d)
	}
}

// Printing a query never takes it past the limits: what prints is what
// the limits measure, so a query that parsed once parses again from its
// printed form (M-02).
func TestPrintedQueriesStayWithinLimits(t *testing.T) {
	for name, src := range limitEdgeQueries() {
		q, err := Parse(src)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, err := Parse(q.String()); err != nil {
			t.Errorf("%s printed (%d bytes) does not parse: %v", name, len(q.String()), err)
		}
	}
}

// limitEdgeQueries are queries at the limits whose printed form is deeper
// or longer than the text: printing adds parentheses and AND.
func limitEdgeQueries() map[string]string {
	return map[string]string{
		"implicit and in or": strings.Repeat("NOT ", 97) + "(x=1 OR a=1 b=2)",
		"long where":         "* | where " + strings.Repeat("a=1 AND ", 2000) + "a=1",
		"long search":        strings.Repeat("a b ", MaxQueryBytes/8/4) + "(x OR y z)",
		"negative number":    "* | eval x=" + strings.Repeat("- ", maxEvalDepth) + "1",
		"negative number 2":  "* | eval x=" + strings.Repeat("- ", maxEvalDepth-1) + "1",
	}
}
