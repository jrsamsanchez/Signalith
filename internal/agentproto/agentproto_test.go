// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package agentproto

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	long := strings.Repeat("é", MaxTextLen)
	in := Status{
		Version: "0.4.0", OS: "linux", Arch: "amd64", System: "Debian GNU/Linux 12 (bookworm)",
		Revision: "0123456789abcdef0123456789abcdef", Started: "2026-10-18T01:45:40Z", ConfigError: "bad\x00\x1b[31m " + long,
		Components: []Component{
			{Name: "fluentbit", Version: "4.0.3", State: StateRunning, Restarts: -3, Error: "line 1\nline 2", BufferBytes: 5 << 20, BufferLimit: -1, Dropped: 2},
			{Name: "<script>", State: StateRunning},
			{Name: "osquery", State: "exploded"},
		},
	}
	for range MaxComponents + 2 {
		in.Components = append(in.Components, Component{Name: "x", State: StateOff})
	}
	out := in.Clean()
	if out.Version != "0.4.0" || out.System != in.System || out.Revision != in.Revision || out.Started != in.Started {
		t.Errorf("plain fields: %+v", out)
	}
	if len(out.ConfigError) > MaxTextLen || !utf8.ValidString(out.ConfigError) || strings.ContainsAny(out.ConfigError, "\x00\x1b") {
		t.Errorf("config error: %d bytes %q...", len(out.ConfigError), out.ConfigError[:20])
	}
	if len(out.Components) != MaxComponents || out.Components[0].Restarts != 0 || out.Components[0].Error != "line 1\nline 2" ||
		out.Components[0].BufferBytes != 5<<20 || out.Components[0].BufferLimit != 0 || out.Components[0].Dropped != 2 {
		t.Errorf("components: %+v", out.Components)
	}
	for _, c := range out.Components {
		if c.Name == "<script>" || c.Name == "osquery" {
			t.Errorf("kept %+v", c)
		}
	}
	bad := Status{Version: "1.0\n<b>", Revision: "not hex", System: strings.Repeat("a", 200)}.Clean()
	if bad.Version != "" || bad.Revision != "" || bad.System != "" || bad.Components == nil {
		t.Errorf("bad: %+v", bad)
	}
}

func TestRevisionOf(t *testing.T) {
	a := Config{PollSeconds: 300, FluentBit: &FluentBit{Config: "a"}}
	r := RevisionOf(a)
	if len(r) != 32 {
		t.Fatalf("revision %q", r)
	}
	a.Revision = "anything"
	if RevisionOf(a) != r {
		t.Error("the revision counts itself")
	}
	a.FluentBit.Config = "b"
	if RevisionOf(a) == r {
		t.Error("a new configuration has the same revision")
	}
}

func TestProgramName(t *testing.T) {
	if ProgramName("windows", "amd64") != "signalith-agent-windows-amd64.exe" || ProgramName("linux", "arm64") != "signalith-agent-linux-arm64" {
		t.Error(ProgramName("windows", "amd64"), ProgramName("linux", "arm64"))
	}
}

func TestOsqueryFlagAllowed(t *testing.T) {
	for line, want := range map[string]bool{
		"--tls_hostname=siem.example.com:7779": true,
		"--utc":                                true,
		"--enable_ntfs_event_publisher=true":   true,
		"--extensions_autoload=/tmp/x":         false,
		"--enroll_secret_path=/tmp/x":          false,
		"--database_path=/tmp/x":               false,
		"tls_hostname=x":                       false,
		"--tls_hostname=a\x00b":                false,
		"--utc=true --extensions_autoload=/x":  false,
		"--utc=true\t--x=/y":                   false,
		"--tls_hostname=[fd00::5]:7779":        true,
		"":                                     false,
	} {
		if got := OsqueryFlagAllowed(line); got != want {
			t.Errorf("OsqueryFlagAllowed(%q) = %v, want %v", line, got, want)
		}
	}
}

// Clean keeps at most MaxCAs certificate authority fingerprints, each
// 64 hex digits, in lowercase.
func TestCleanCAs(t *testing.T) {
	fp := strings.Repeat("Ab", 32)
	in := Status{CAs: []string{fp, "not hex", strings.Repeat("a", 63), "<script>"}}
	for range MaxCAs + 2 {
		in.CAs = append(in.CAs, strings.Repeat("c", 64))
	}
	out := in.Clean()
	if len(out.CAs) != MaxCAs || out.CAs[0] != strings.ToLower(fp) {
		t.Errorf("CAs %v", out.CAs)
	}
	for _, c := range out.CAs {
		if len(c) != 64 {
			t.Errorf("kept %q", c)
		}
	}
}

// RawRevision over what the server sends is RevisionOf, with <, > and &
// in it, however the bytes are spaced; anything but one object with one
// top-level revision string has none.
func TestRawRevision(t *testing.T) {
	c := Config{PollSeconds: 300, CA: "-----BEGIN CERTIFICATE-----\nx\n", FluentBit: &FluentBit{Config: "a & <b> \"revision\":\"z\""},
		Osquery: &Osquery{Flags: "--utc\n"}}
	c.Revision = RevisionOf(c)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		t.Fatal(err)
	}
	if got, ok := RawRevision(buf.Bytes()); !ok || got != c.Revision {
		t.Errorf("as the server sends it: %q %v, want %q", got, ok, c.Revision)
	}
	// The value's place doesn't matter, nor a field this side doesn't know.
	moved := []byte(`{"poll_seconds":1,"later":[{"revision":"n"}],"revision" : "abc"}`)
	blank := []byte(`{"poll_seconds":1,"later":[{"revision":"n"}],"revision":""}`)
	if got, ok := RawRevision(moved); !ok || got != revisionSum(blank) {
		t.Errorf("moved: %q %v", got, ok)
	}
	if LegacyRevisionOf(c) == RevisionOf(c) {
		t.Error("the legacy sum ignored the escaping of &")
	}
	for _, bad := range []string{``, `[]`, `{"poll_seconds":1}`, `{"revision":1}`, `{"revision":"a","revision":"b"}`, `{"revision":"a"} {}`, `{"revision":"a"`} {
		if _, ok := RawRevision([]byte(bad)); ok {
			t.Errorf("%q has a revision", bad)
		}
	}
}
