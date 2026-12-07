// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestNewerVersionOrder(t *testing.T) {
	order := []string{"v0.4.5", "v0.4.6-0.20261208010203-abcdefabcdef", "v0.4.6", "v0.5.0", "v1.0.0"}
	for i := 0; i+1 < len(order); i++ {
		a, ok1 := parseVersion(order[i])
		b, ok2 := parseVersion(order[i+1])
		if !ok1 || !ok2 || !a.less(b) || b.less(a) {
			t.Fatalf("%s should sort before %s", order[i], order[i+1])
		}
	}
	for _, bad := range []string{"0.4.5", "v0.4", "v0.4.x", "(devel)", "v-1.0.0"} {
		if _, ok := parseVersion(bad); ok {
			t.Fatalf("%q parsed as a version", bad)
		}
	}
}

func TestSetupCodeShape(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		c := randomCode()
		if len(c) != 23 || strings.Count(c, "-") != 3 || strings.ContainsAny(c, "IO01") {
			t.Fatalf("setup code %q has the wrong shape", c)
		}
		if seen[c] {
			t.Fatal("setup code repeated")
		}
		seen[c] = true
	}
}
