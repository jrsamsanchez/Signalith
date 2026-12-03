// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"slices"
	"sort"
	"sync"
)

// searchNotes collects, over every request a search makes (its pages,
// subsearches, timechart series and ranked groups), what the result must
// say about the data it could not read as asked.
type searchNotes struct {
	mu      sync.Mutex
	mixed   map[string]bool
	skipped map[string]bool
	intel   map[string]bool
}

type notesKey struct{}

// withNotes returns ctx with the search's notes, the ones ctx already
// has for a search inside another.
func withNotes(ctx context.Context) (context.Context, *searchNotes) {
	if n, ok := ctx.Value(notesKey{}).(*searchNotes); ok {
		return ctx, n
	}
	n := &searchNotes{mixed: map[string]bool{}, skipped: map[string]bool{}, intel: map[string]bool{}}
	return context.WithValue(ctx, notesKey{}, n), n
}

func notesFrom(ctx context.Context) *searchNotes {
	n, _ := ctx.Value(notesKey{}).(*searchNotes)
	return n
}

func (n *searchNotes) addMixed(fields []string) {
	n.add(func() map[string]bool { return n.mixed }, fields)
}
func (n *searchNotes) addSkipped(indices []string) {
	n.add(func() map[string]bool { return n.skipped }, indices)
}

func (n *searchNotes) addIntel(fields []string) {
	if len(fields) > 0 {
		n.add(func() map[string]bool { return n.intel }, fields)
	}
}

func (n *searchNotes) add(set func() map[string]bool, names []string) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	to := set()
	for _, s := range names {
		to[s] = true
	}
}

// apply puts the notes on res.
func (n *searchNotes) apply(res *Result) {
	if n == nil || res == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	list := func(m map[string]bool) []string {
		if len(m) == 0 {
			return nil
		}
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	res.MixedFields = merged(res.MixedFields, list(n.mixed))
	res.SkippedIndices = merged(res.SkippedIndices, list(n.skipped))
	res.IntelCaseLimited = merged(res.IntelCaseLimited, list(n.intel))
}

func merged(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	sort.Strings(out)
	return slices.Compact(out)
}
