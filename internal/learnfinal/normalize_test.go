// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnfinal

import (
	"encoding/json"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct{ kind, in, want string }{
		{KindAccount, "  CORP\\Bob.Okafor ", "bob.okafor"},
		{KindAccount, "bob.okafor@corp.example", "bob.okafor"},
		{KindAccount, "user=adm-jsato", "adm-jsato"},
		{KindAccount, "“Administrator”", "administrator"},
		{KindHost, "WS-FIN-07.corp.test", "ws-fin-07"},
		{KindHost, `\\ws-fin-07`, "ws-fin-07"},
		{KindHost, "10.20.10.5", "10.20.10.5"},
		{KindIP, "198.51.100.23:443", "198.51.100.23"},
		{KindIP, "src=198.51.100.23", "198.51.100.23"},
		{KindIP, "2001:DB8:0::1", "2001:db8::1"},
		{KindIP, "[2001:db8::1]:443", "2001:db8::1"},
		{KindIP, "::ffff:192.0.2.9", "192.0.2.9"},
		{KindDomain, "https://Cobalt-Port.example/x/y", "cobalt-port.example"},
		{KindDomain, "query=cobalt-port.example.", "cobalt-port.example"},
		{KindTime, "2026-12-08 14:05", "2026-12-08 14:05"},
		{KindTime, "2026-12-08T14:05:59Z", "2026-12-08 14:05"},
		{KindTime, "2026-12-08T15:05:59+01:00", "2026-12-08 14:05"},
		{KindTime, "2026-12-08 14:05:07.123", "2026-12-08 14:05"},
		{KindTime, "2026-12-08 14:05 UTC", "2026-12-08 14:05"},
		{KindTime, "2026-12-08t14:05z", "2026-12-08 14:05"},
		{KindTime, "14:05", ""},
		{KindTime, "2026-12-08 14:05 PST", ""},
		{KindTime, "yesterday", ""},
		{KindTechnique, "t1059.001 PowerShell", "T1059.001"},
		{KindTechnique, "technique T1047", "T1047"},
		{KindTechnique, "TA0001", ""},
		{KindCount, "16 failures", "16"},
		{KindCount, "1,024", "1024"},
		{KindCount, "016", "16"},
		{KindCount, "16.0", "16"},
		{KindCount, "16.5", "16.5"},
		{KindCount, "１６", "16"},
		{KindCount, "nine", ""},
		{KindChoice, "  Explorer.EXE ", "explorer.exe"},
		{KindChoice, `"A Macro  in a document"`, "a macro in a document"},
		{KindChoice, `A macro in a document.`, "a macro in a document"},
	}
	for _, c := range cases {
		if got := Normalize(c.kind, c.in); got != c.want {
			t.Errorf("Normalize(%s, %q) = %q, want %q", c.kind, c.in, got, c.want)
		}
	}
}

// The rules agree with the course's own (learnlib.NORM, as written to
// tools/learn/norm_cases.json by the course build) for the kinds both
// have, except where this package adds a canonical form: techniques in
// upper case, counts as integers, addresses through net/netip.
func TestNormalizeAgreesWithCourseRules(t *testing.T) {
	b, err := os.ReadFile("../../tools/learn/norm_cases.json")
	if err != nil {
		t.Skip("no course answer cases:", err)
	}
	var cases []struct{ Kind, Input, Want string }
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range cases {
		want := c.Want
		kind := c.Kind
		switch c.Kind {
		case "account", "host", "domain":
		case "technique":
			want = strings.ToUpper(want)
		case "ip":
			if _, err := netip.ParseAddr(want); err != nil {
				continue // not an address: this package may read it differently
			}
		case "number":
			kind = KindCount
			if f, err := strconv.ParseFloat(want, 64); err == nil && f == float64(int64(f)) {
				want = strconv.FormatInt(int64(f), 10)
			}
		default:
			continue
		}
		n++
		if got := Normalize(kind, c.Input); got != want {
			t.Errorf("%s %q: got %q, course rules give %q", c.Kind, c.Input, got, want)
		}
	}
	if n < 100 {
		t.Fatalf("only %d cases compared", n)
	}
}
