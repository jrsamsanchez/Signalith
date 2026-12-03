// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Fields that record where an event came from. Signalith sets them on
// every event it receives; a sender can never set them (see reserved).
const (
	// IntakeField is how the event arrived: agent (an agent's POST to
	// /api/ingest), otlp, hec (a sender built for Splunk's HTTP Event
	// Collector), osquery, syslog, scanner (Signalith's own
	// vulnerability scans) or signalith (what Signalith notices itself,
	// such as a network sensor gone silent).
	IntakeField = "signalith_intake"
	// TokenField is the name of the agent token the event came with, as
	// it was then (never the token itself). Renaming the token later
	// leaves stored events as they are. An event sent with a computer's
	// own key (Origin.Host) names that computer too, as "<token> @
	// <computer>", and one whose host is not the computer that sent it is
	// marked with HostMismatch (see Origin.stampHost).
	TokenField = "signalith_token"
	// TokenIDField is that token's ID.
	TokenIDField = "signalith_token_id"
	// SenderField is the address that sent the event, without a port:
	// the client behind a trusted reverse proxy, not the proxy.
	SenderField = "signalith_sender"
	// TokenPurposeField is what that agent token was made for (linux,
	// windows, otel, osquery, sensor), when it was made for one. What
	// only a network sensor may say (the hosts of the asset list it
	// discovered) is believed only with purpose sensor, so another
	// agent's token cannot claim to be a sensor by naming a Zeek log.
	TokenPurposeField = "signalith_token_purpose"
	// ReceivedField is when an event arrived, on each event filed under
	// a time the sender gave it (see Event.Received), as Splunk's
	// _indextime: a sender may date its events up to ingest.max_event_age
	// back or an hour ahead, and this tells that time from the arrival.
	ReceivedField = "signalith_received"
	// StoredField is when an event was written, on each event written
	// more than receivedMark from its own time (see Event.Stored). It is
	// what the detections key events that come late on: unlike
	// ReceivedField it is never the arrival of a syslog event kept in the
	// spool while OpenSearch refused writes, which is written later.
	StoredField = "signalith_stored"
)

// StoredFormat is how StoredField is written: UTC to the millisecond, at
// a fixed width, so the values order the same whether an index maps the
// field as a date or (an index from before the field) as a keyword.
const StoredFormat = "2006-01-02T15:04:05.000Z07:00"

// FormatStored writes t as StoredField holds it.
func FormatStored(t time.Time) string { return t.UTC().Format(StoredFormat) }

// Intakes, the values of IntakeField.
const (
	IntakeAgent   = "agent"
	IntakeOTLP    = "otlp"
	IntakeHEC     = "hec"
	IntakeOsquery = "osquery"
	IntakeSyslog  = "syslog"
	IntakeScanner = "scanner"
	// IntakeSignalith is what Signalith writes about itself, such as a
	// silent network sensor's event.
	IntakeSignalith = "signalith"
)

// Origin is where events came from: how they arrived, the agent token
// they came with and the address that sent them. Empty parts are not
// recorded.
type Origin struct {
	Intake    string
	TokenID   string
	TokenName string
	Sender    string
	// Purpose is the agent token's purpose; empty for a shared token.
	Purpose string
	// Host is the enrolled computer whose own key sent the events (see
	// agenttokens.Identity.Host); "" when a token sent them.
	Host string
}

// IsZero reports whether o says nothing.
func (o Origin) IsZero() bool { return o == Origin{} }

type originKey struct{}

// WithOrigin returns ctx with the origin of the events a request carries.
// The pipeline records it on every event written with ctx that has no
// Origin of its own.
func WithOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

// OriginFrom returns the origin WithOrigin put in ctx.
func OriginFrom(ctx context.Context) Origin {
	o, _ := ctx.Value(originKey{}).(Origin)
	return o
}

// stamp writes o into an event's fields.
func (o Origin) stamp(f map[string]any) {
	for k, v := range map[string]string{IntakeField: o.Intake, TokenField: o.TokenName, TokenIDField: o.TokenID, SenderField: o.Sender, TokenPurposeField: o.Purpose} {
		if v != "" {
			f[k] = v
		}
	}
}

// HostMismatch ends TokenField on an event whose host is not the computer
// that sent it: one sent with a computer's own key that names another
// host, or one sent with a token (not a computer's key) that names a
// computer that has a key of its own (ING-03). The event is stored as
// sent; the mark says its host is the sender's word, not proven:
// signalith_token="*(host mismatch)" finds them. The known-field budget
// is spent, so the mark reuses TokenField instead of a field of its own.
const HostMismatch = " (host mismatch)"

type enrolledKey struct{}

// Enrolled tells whether a computer has a key of its own, for
// HostMismatch. Both take a cleaned, lower-case name (see NormalizeHost).
type Enrolled struct {
	// Exact reports whether a computer of exactly this name has a key.
	Exact func(host string) bool
	// Short reports whether a computer with a longer name, whose short
	// name (up to its first dot) is host, has a key: dc01 for the key of
	// dc01.corp.example. It may be nil.
	Short func(host string) bool
}

// WithEnrolled returns ctx with how to tell whether a computer has a key
// of its own, for HostMismatch.
func WithEnrolled(ctx context.Context, e Enrolled) context.Context {
	return context.WithValue(ctx, enrolledKey{}, e)
}

// enrolledFrom returns what WithEnrolled put in ctx, or nil parts.
func enrolledFrom(ctx context.Context) Enrolled {
	e, _ := ctx.Value(enrolledKey{}).(Enrolled)
	return e
}

// cachedEnrolled is e with each name's answer kept, for the events of one
// write, which mostly name the same few hosts. nil parts stay nil.
func cachedEnrolled(e Enrolled) Enrolled {
	return Enrolled{Exact: cachedLookup(e.Exact), Short: cachedLookup(e.Short)}
}

func cachedLookup(f func(string) bool) func(string) bool {
	if f == nil {
		return nil
	}
	seen := map[string]bool{}
	return func(host string) bool {
		v, ok := seen[host]
		if !ok {
			v = f(host)
			if len(seen) < 1000 {
				seen[host] = v
			}
		}
		return v
	}
}

func (e Enrolled) exact(h string) bool { return h != "" && e.Exact != nil && e.Exact(h) }
func (e Enrolled) short(h string) bool { return h != "" && e.Short != nil && e.Short(h) }

// claims reports whether the name h, sent with a token rather than a
// key, names a computer that has a key: by its exact name, by its short
// name (dc01 for dc01.corp.example), or as a longer name of a computer
// enrolled by its short name (dc01.corp.example for dc01).
func (e Enrolled) claims(h string) bool {
	return e.exact(h) || e.exact(shortHost(h)) || e.short(h)
}

// hostFields are the fields that name the computer an event is about, as
// the data models and detections read them: host, dvc, and a Windows
// event's Computer. dest and dest_host (hostlessFields) name it too when
// an event has no host; with a host they are where a connection went.
var (
	hostFields     = []string{"host", "dvc", "computer", "Computer"}
	hostlessFields = []string{"dest", "dest_host"}
)

// eventHosts returns the names an event gives for its computer (see
// hostFields), as sent. Addresses are left out: a key names a computer,
// not an address.
func eventHosts(f map[string]any) []string {
	var out []string
	add := func(k string) {
		v, _ := f[k].(string)
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
			return
		}
		out = append(out, v)
	}
	for _, k := range hostFields {
		add(k)
	}
	if h, _ := f["host"].(string); strings.TrimSpace(h) == "" {
		for _, k := range hostlessFields {
			add(k)
		}
	}
	return out
}

// NormalizeHost is a host name as a computer's key names it: lower case,
// without spaces around it, a trailing dot (dc01.corp.example.) or a
// port (web-01:22). hidden is true when s holds a control, format (such
// as a zero-width space) or space character, which are dropped: such a
// name looks like another in most views.
func NormalizeHost(s string) (host string, hidden bool) {
	s = strings.TrimSpace(s)
	if strings.IndexFunc(s, hiddenRune) >= 0 || !utf8.ValidString(s) {
		hidden = true
		s = strings.Map(func(r rune) rune {
			if hiddenRune(r) {
				return -1
			}
			return r
		}, s)
	}
	s = strings.ToLower(s)
	if i := strings.LastIndexByte(s, ':'); i > 0 && strings.Count(s, ":") == 1 && isDigits(s[i+1:]) {
		s = s[:i]
	}
	return strings.TrimRight(s, "."), hidden
}

func hiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) || r == utf8.RuneError
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// stampHost names, in TokenField, the computer whose key sent an event,
// and marks an event whose host is not the computer that sent it (see
// HostMismatch). It reads every field that names the event's computer
// (see eventHosts); a name with hidden characters (see NormalizeHost) is
// always marked. It runs after stamp.
func (o Origin) stampHost(f map[string]any, enrolled Enrolled) {
	if o.TokenName == "" {
		return
	}
	own, _ := NormalizeHost(o.Host)
	mismatch := false
	for _, raw := range eventHosts(f) {
		h, hidden := NormalizeHost(raw)
		switch {
		case hidden:
			mismatch = true
		case own != "":
			mismatch = !sameHost(h, own, enrolled)
		default:
			mismatch = enrolled.claims(h)
		}
		if mismatch {
			break
		}
	}
	v := o.TokenName
	if own != "" {
		v += " @ " + o.Host
	}
	if mismatch {
		v += HostMismatch
	}
	if own != "" || mismatch {
		f[TokenField] = v
	}
}

// sameHost reports whether the cleaned name h is the computer own: equal,
// its short name (web-01 for the key of web-01.corp.example), or a longer
// name of it (web-01.corp.example for the key of web-01). A shorter or
// longer name that another computer has a key for is not the same.
func sameHost(h, own string, enrolled Enrolled) bool {
	switch {
	case h == own:
		return true
	case h == shortHost(own), shortHost(h) == own:
		return !enrolled.exact(h)
	}
	return false
}

// shortHost is a host name up to its first dot.
func shortHost(h string) string {
	if i := strings.IndexByte(h, '.'); i > 0 {
		return h[:i]
	}
	return h
}

// reservedNames are the fields Signalith sets on events itself, which a
// sender must not choose: the event time and data model (from where the
// event is filed), and device_time and dropped_fields (what ingest did to
// the event). Every field named signalith, or starting with signalith_
// or signalith., is Signalith's too: the sample-data marker
// (datamodel.SampleField) and the origin fields above, and any added
// later. Names are compared without regard to case, and a dotted name
// counts by its first part (datamodel.x, signalith_sample.y), since
// OpenSearch would store it as an object of that name.
var reservedNames = []string{"@timestamp", "datamodel", "device_time", "dropped_fields"}

// Reserved reports whether a sender may not set the field name.
func Reserved(name string) bool {
	k := strings.ToLower(name)
	if i := strings.IndexByte(k, '.'); i >= 0 {
		if k[:i] == "signalith" {
			return true
		}
		k = k[:i]
	}
	if k == "signalith" || strings.HasPrefix(k, "signalith_") {
		return true
	}
	for _, r := range reservedNames {
		if k == r {
			return true
		}
	}
	return false
}
