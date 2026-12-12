// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

// MaxStoredValue caps one text value of a stored event. A record may be
// up to MaxRecordBytes as received, but every search and detection that
// reads the event reads all of it back, so one long value would make the
// events around it costly to read (DATA-05). Splunk cuts lines at 10,000
// bytes by default; this keeps far more.
const MaxStoredValue = 64 << 10

// cutLongValues cuts the text values of fields, at any depth, to
// MaxStoredValue bytes, and reports whether it cut any.
func cutLongValues(fields map[string]any) bool {
	cut := false
	for k, v := range fields {
		if nv, c := cutValue(v); c {
			fields[k], cut = nv, true
		}
	}
	return cut
}

func cutValue(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		if len(x) > MaxStoredValue {
			return truncateUTF8(x, MaxStoredValue), true
		}
	case []any:
		cut := false
		for i, e := range x {
			if ne, c := cutValue(e); c {
				x[i], cut = ne, true
			}
		}
		return x, cut
	case []string:
		cut := false
		for i, e := range x {
			if len(e) > MaxStoredValue {
				x[i], cut = truncateUTF8(e, MaxStoredValue), true
			}
		}
		return x, cut
	case map[string]any:
		return x, cutLongValues(x)
	}
	return v, false
}
