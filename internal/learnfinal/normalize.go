// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

// Answer kinds. Every question has exactly one.
const (
	KindAccount   = "account"
	KindHost      = "host"
	KindIP        = "ip"
	KindDomain    = "domain"
	KindTime      = "time"
	KindTechnique = "technique"
	KindCount     = "count"
	KindChoice    = "choice"
)

// The rules below follow the course's own answer rules (NORM in
// tools/learn/learnlib.py) for the kinds the two share, so a learner who
// got used to the module labs is never surprised: quotes and trailing
// punctuation are dropped, a leading "field=" is dropped, case is folded.
// Each kind then adds its own canonical form (an IP address through
// net/netip, a technique in upper case, a count as a plain integer, a
// time as "YYYY-MM-DD HH:MM" in UTC).

const quoteChars = "\"'`‘’“”"

var (
	trailingPunct = regexp.MustCompile(`[.,;:!?)]+$`)
	spaces        = regexp.MustCompile(`\s+`)
	fieldPrefix   = regexp.MustCompile(`^[a-z_.]+\s*=\s*`)
	schemePrefix  = regexp.MustCompile(`^[a-z]+://`)
	domainPrefix  = regexp.MustCompile(`^[a-z0-9.-]+\\`)
	atSuffix      = regexp.MustCompile(`@[a-z0-9.-]+$`)
	trailingPort  = regexp.MustCompile(`:\d+$`)
	dottedQuad    = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)
	techniqueID   = regexp.MustCompile(`t\d{4}(\.\d{3})?`)
	numberRe      = regexp.MustCompile(`-?\d+(\.\d+)?`)
	thousands     = regexp.MustCompile(`(\d),(\d{3})\b`)
)

// base is learnlib's _base: NFKC, trimmed of space and quotes, trailing
// sentence punctuation dropped, inner runs of space made one, lower case.
func base(v string) string {
	s := strings.TrimSpace(norm.NFKC.String(v))
	s = strings.Trim(s, quoteChars+" \t\r\n")
	s = trailingPunct.ReplaceAllString(s, "")
	s = spaces.ReplaceAllString(s, " ")
	return strings.ToLower(s)
}

// dropField is learnlib's _drop_field: "user=bob" is "bob".
func dropField(v string) string {
	v = fieldPrefix.ReplaceAllString(v, "")
	v = strings.TrimPrefix(v, `"`)
	v = strings.TrimPrefix(v, `'`)
	v = strings.TrimSuffix(v, `"`)
	return strings.TrimSuffix(v, `'`)
}

// Normalize gives the canonical form of an answer of the given kind, the
// form Grade compares. An answer that cannot be read as its kind (a time
// that is no time, a count with no digits) normalises to "", which never
// matches. Unknown kinds get the shared base rules only.
func Normalize(kind, s string) string {
	switch kind {
	case KindAccount:
		v := dropField(base(s))
		v = domainPrefix.ReplaceAllString(v, "")
		return atSuffix.ReplaceAllString(v, "")
	case KindHost:
		v := dropField(base(s))
		v = strings.TrimPrefix(v, `\\`)
		v = schemePrefix.ReplaceAllString(v, "")
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap().String()
		}
		if dottedQuad.MatchString(v) {
			return v
		}
		h, _, _ := strings.Cut(v, ".")
		return h
	case KindDomain:
		v := dropField(base(s))
		v = schemePrefix.ReplaceAllString(v, "")
		v, _, _ = strings.Cut(v, "/")
		return strings.TrimRight(v, ".")
	case KindIP:
		return normalizeIP(s)
	case KindTime:
		return normalizeTime(s)
	case KindTechnique:
		return strings.ToUpper(techniqueID.FindString(base(s)))
	case KindCount:
		return normalizeCount(s)
	case KindChoice:
		return base(s)
	}
	return base(s)
}

// normalizeIP reads an address as net/netip does, so 2001:DB8::0:1 and
// 2001:db8::1 are one answer, with a port, a scheme or a "src=" around it
// allowed. A text that is no address is kept as learnlib keeps it.
func normalizeIP(s string) string {
	v := dropField(base(s))
	v = schemePrefix.ReplaceAllString(v, "")
	v, _, _ = strings.Cut(v, "/")
	if a, err := netip.ParseAddr(v); err == nil {
		return a.Unmap().WithZone("").String()
	}
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return ap.Addr().Unmap().WithZone("").String()
	}
	if a, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return trailingPort.ReplaceAllString(v, "")
}

// normalizeCount takes the first number in the answer ("16 failures" is
// 16, "1,024" is 1024) and writes it as a plain integer. A number with a
// fraction other than zero is kept as written, so it never equals an
// integer count.
func normalizeCount(s string) string {
	v := thousands.ReplaceAllString(base(s), "$1$2")
	m := numberRe.FindString(v)
	if m == "" {
		return ""
	}
	whole, frac, _ := strings.Cut(m, ".")
	if strings.Trim(frac, "0") != "" {
		return m
	}
	n, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		return m
	}
	return strconv.FormatInt(n, 10)
}

// timeLayouts are the time forms an answer may take. Times with no zone
// are UTC, as the rules shown to the learner say.
var timeLayouts = []string{
	"2006-01-02 15:04",
	"2006-01-02T15:04",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04Z07:00",
	"2006-01-02T15:04Z07:00",
	time.RFC3339Nano,
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04 MST",
	"2006-01-02 15:04:05 MST",
}

// timeFormat is the canonical form of a time answer.
const timeFormat = "2006-01-02 15:04"

// normalizeTime reads "YYYY-MM-DD HH:MM", or RFC 3339 with seconds and
// an offset, and gives the minute it names in UTC. Seconds are dropped,
// never rounded: 10:41:59 is 10:41, as a learner reading an event's time
// to the minute would write it.
func normalizeTime(s string) string {
	v := strings.TrimSpace(norm.NFKC.String(s))
	v = strings.Trim(v, quoteChars+" \t\r\n.")
	v = spaces.ReplaceAllString(v, " ")
	v = strings.TrimSuffix(strings.TrimSuffix(v, " UTC"), " utc")
	if strings.HasSuffix(v, "z") {
		v = v[:len(v)-1] + "Z"
	}
	if len(v) > 10 && (v[10] == 't') {
		v = v[:10] + "T" + v[11:]
	}
	for _, l := range timeLayouts {
		t, err := time.Parse(l, v)
		if err != nil {
			continue
		}
		if strings.HasSuffix(l, "MST") {
			if name, off := t.Zone(); off != 0 || (name != "UTC" && name != "GMT") {
				continue
			}
		}
		return t.UTC().Truncate(time.Minute).Format(timeFormat)
	}
	return ""
}
