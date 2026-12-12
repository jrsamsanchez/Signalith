// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// A user's search result is written out as JSON after the search has
// freed its slot, so what it may hold is measured as that JSON: escapes,
// field names and column names included, and without building the text
// (DATA-03, DATA-04). JSONSize and RowJSONSize are never less than what
// encoding/json writes, with or without HTML escaping.

const (
	// MaxRowBytes caps one row of a user's search, written out: a single
	// row is encoded in one piece. A stored event is at most 1 MB.
	MaxRowBytes = 16 << 20
	// MaxFieldNameBytes caps the name of a field or column in a user's
	// search result; senders' field names are far shorter.
	MaxFieldNameBytes = 1024
)

// JSONStringSize is how many bytes s takes as a JSON string, quotes
// included.
func JSONStringSize(s string) int {
	n := 2
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch {
			case b == '"' || b == '\\' || b == '\n' || b == '\r' || b == '\t':
				n += 2
			case b < 0x20 || b == '<' || b == '>' || b == '&':
				n += 6 // \u00XX
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			n += 6 // �
		case r == ' ' || r == ' ':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}

// JSONSize is how many bytes v takes written as JSON.
func JSONSize(v any) int {
	switch x := v.(type) {
	case nil:
		return 4
	case string:
		return JSONStringSize(x)
	case bool:
		return 5
	case json.Number:
		return max(len(x), 1)
	case float64, float32:
		return 24
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return 20
	case []any:
		if x == nil {
			return 4 // null
		}
		n := 2
		for _, e := range x {
			n += JSONSize(e) + 1
		}
		return n
	case []string:
		if x == nil {
			return 4
		}
		n := 2
		for _, e := range x {
			n += JSONStringSize(e) + 1
		}
		return n
	case map[string]any:
		if x == nil {
			return 4
		}
		return objectSize(x)
	case Row:
		if x == nil {
			return 4
		}
		return objectSize(x)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return len(fmt.Sprint(v)) * 6
	}
	return len(b)
}

func objectSize(m map[string]any) int {
	n := 2
	for k, v := range m {
		n += JSONStringSize(k) + 1 + JSONSize(v) + 1
	}
	return n
}

// RowJSONSize is how many bytes r takes written as JSON.
func RowJSONSize(r Row) int { return JSONSize(r) }

// ResultJSONSize is how many bytes res's rows and columns take written as
// JSON, the most of a result that can grow with what the search finds.
func ResultJSONSize(res *Result) int {
	n := JSONSize(res.Columns)
	for _, r := range res.Rows {
		n += RowJSONSize(r) + 1
	}
	return n
}

// checkResultSize refuses a user's search result that would write out
// past MaxResultBytes, that has a row past MaxRowBytes, or a field or
// column name past MaxFieldNameBytes.
func checkResultSize(res *Result) error {
	n := 0
	for _, c := range res.Columns {
		if len(c) > MaxFieldNameBytes {
			return errLongName(c)
		}
		n += JSONStringSize(c) + 1
	}
	if res.Columns == nil {
		n = 4
	}
	tooMuch := &QueryError{Msg: fmt.Sprintf("the search's results come to more than the %d MB a search may return; narrow it, keep fewer fields (fields, table) or fewer rows (head)", MaxResultBytes>>20)}
	if n > MaxResultBytes {
		return tooMuch
	}
	for _, r := range res.Rows {
		row := 2
		for k, v := range r {
			if len(k) > MaxFieldNameBytes {
				return errLongName(k)
			}
			row += JSONStringSize(k) + 1 + JSONSize(v) + 1
		}
		if row > MaxRowBytes {
			return &QueryError{Msg: fmt.Sprintf("one of the search's rows comes to about %d MB, more than the %d MB a row may; keep fewer fields (fields, table) or shorter values (substr)", row>>20, MaxRowBytes>>20)}
		}
		if n += row + 1; n > MaxResultBytes {
			return tooMuch
		}
	}
	return nil
}

func errLongName(name string) error {
	return &QueryError{Msg: fmt.Sprintf("the search makes a field name %d bytes long (%.40q…), more than the %d a name may have; name its fields with rename or eval", len(name), name, MaxFieldNameBytes)}
}
