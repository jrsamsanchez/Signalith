// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"strings"
	"unicode"
)

// A word in a search after a pipe matches a row's values as the pushed-
// down search matches the raw text (textQuery), not as a substring
// (SRCH3-09): the text is split into words where the raw text's analyzer
// splits it, keeping dots and underscores inside a word; a plain word
// matches a word or the start of a dotted one (mimikatz finds
// mimikatz.exe); * and ? are wildcards within words; and words with
// punctuation between them match in order.

// textWords splits s into lower-case words; keep also keeps * and ?
// inside words, for a search term's wildcards.
func textWords(s string, keep bool) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || keep && (r == '*' || r == '?'))
	}) {
		for _, part := range splitDots(w) {
			if part = strings.Trim(part, "."); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// splitDots splits a word at each dot the raw text's analyzer (Unicode
// word boundaries) splits at: one not between two letters or between two
// digits, so ws1.corp is ws1 and corp, while mimikatz.exe and 10.0.1.5
// stay whole.
func splitDots(w string) []string {
	rs := []rune(w)
	var out []string
	start := 0
	for i := 1; i+1 < len(rs); i++ {
		if rs[i] != '.' {
			continue
		}
		a, b := rs[i-1], rs[i+1]
		if unicode.IsLetter(a) && unicode.IsLetter(b) || unicode.IsDigit(a) && unicode.IsDigit(b) {
			continue
		}
		out = append(out, string(rs[start:i]))
		start = i + 1
	}
	return append(out, string(rs[start:]))
}

// textMatch reports whether a value holds the search word term.
func (m *matcher) textMatch(value, term string) bool {
	if strings.Trim(term, "*") == "" {
		return true
	}
	words := textWords(value, false)
	want := textWords(term, true)
	switch {
	case len(want) == 0:
		return false
	case strings.ContainsAny(term, "*?"):
		// Each word of the pattern, anywhere, as the pushed-down
		// query_string ANDs them.
		for _, w := range want {
			found := false
			for _, x := range words {
				if m.equals(x, w) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	case len(want) == 1:
		w := want[0]
		for _, x := range words {
			if x == w || strings.HasPrefix(x, w+".") || strings.HasPrefix(x, w+"_") {
				return true
			}
		}
		return false
	}
	// A phrase: its words one after another.
	for i := 0; i+len(want) <= len(words); i++ {
		if equalWords(words[i:i+len(want)], want) {
			return true
		}
	}
	return false
}

func equalWords(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
