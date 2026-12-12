// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// MaxStoredValue caps one text value of a stored event. A record may be
// up to MaxRecordBytes as received, but every search and detection that
// reads the event reads all of it back, so one long value would make the
// events around it costly to read (DATA-05). Splunk cuts lines at 10,000
// bytes by default; this keeps far more.
//
// A cut value keeps its start and its end, so padding cannot push what
// matters out of it, with a marker between them that says how much was
// cut and the whole value's SHA-256, which a search can find:
// "Signalith cut". The pipeline counts cut events and warns with their
// senders.
const MaxStoredValue = 64 << 10

// MaxStoredEvent caps the text of one stored event's values together:
// past it, every value longer than cutEventValue is cut to that size, so
// many values each just under MaxStoredValue cannot make one large event.
const MaxStoredEvent = 256 << 10

// cutEventValue is what each long value of an event past MaxStoredEvent
// is cut to.
const cutEventValue = 8 << 10

// cutText keeps the start and end of s with a marker between them, to
// MaxStoredValue bytes and a marker.
func cutText(s string) string { return cutTextTo(s, MaxStoredValue) }

// cutTextTo keeps about limit bytes of s: three quarters from its start,
// the rest from its end.
func cutTextTo(s string, limit int) string {
	head := truncateUTF8(s, limit*3/4)
	tailStart := len(s) - (limit - limit*3/4 - 256)
	for tailStart < len(s) && !utf8RuneStart(s[tailStart]) {
		tailStart++
	}
	sum := sha256.Sum256([]byte(s))
	return head + fmt.Sprintf("\n…[Signalith cut %d bytes from this value; it was %d bytes, SHA-256 %s]…\n", tailStart-len(head), len(s), hex.EncodeToString(sum[:])) + s[tailStart:]
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// cutLongValues cuts the text values of fields, at any depth, to
// MaxStoredValue bytes, and then, if together they still come to more
// than MaxStoredEvent, those longer than cutEventValue to that; it reports
// whether it cut any.
func cutLongValues(fields map[string]any) bool {
	limit := MaxStoredValue
	if textSize(fields, MaxStoredValue) > MaxStoredEvent {
		// From the values as received, so each marker gives the
		// whole value's size and hash.
		limit = cutEventValue
	}
	return cutFields(fields, limit)
}

func cutFields(fields map[string]any, limit int) bool {
	cut := false
	for k, v := range fields {
		if nv, c := cutValue(v, limit); c {
			fields[k], cut = nv, true
		}
	}
	return cut
}

func cutValue(v any, limit int) (any, bool) {
	switch x := v.(type) {
	case string:
		if len(x) > limit {
			return cutTextTo(x, limit), true
		}
	case []any:
		cut := false
		for i, e := range x {
			if ne, c := cutValue(e, limit); c {
				x[i], cut = ne, true
			}
		}
		return x, cut
	case []string:
		cut := false
		for i, e := range x {
			if len(e) > limit {
				x[i], cut = cutTextTo(e, limit), true
			}
		}
		return x, cut
	case map[string]any:
		return x, cutFields(x, limit)
	}
	return v, false
}

// textSize is about how large fields are stored, at any depth, with each
// text value cut to limit.
func textSize(fields map[string]any, limit int) int {
	n := 0
	for k, v := range fields {
		n += len(k) + valueSize(v, limit)
	}
	return n
}

func valueSize(v any, limit int) int {
	switch x := v.(type) {
	case string:
		return min(len(x), limit)
	case []any:
		n := 0
		for _, e := range x {
			n += valueSize(e, limit)
		}
		return n
	case []string:
		n := 0
		for _, e := range x {
			n += min(len(e), limit)
		}
		return n
	case map[string]any:
		return textSize(x, limit)
	}
	return 8
}
