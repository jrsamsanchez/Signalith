// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package learnsvc

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "Check for updates now": any passkey may ask, it only writes the check
// request (never the install one), and it is capped per day.
func TestOwnerCanAskForAnUpdateCheck(t *testing.T) {
	p := newPocRig(t)
	phone, hw := newPocKey(true), newPocKey(false)
	p.doSetup(phone, hw)
	p.signIn(phone)
	req := filepath.Join(p.dir, "requests", "update")
	for i := range checksPerDay {
		if c, o := p.action(phone, "check-updates", nil); c != 200 {
			t.Fatalf("check %d with the synced passkey: %d %v", i+1, c, o)
		}
		b, err := os.ReadFile(req)
		if err != nil || strings.TrimSpace(string(b)) != "check" {
			t.Fatalf("request file %q, %v; want a check request", b, err)
		}
		os.Remove(req)
	}
	c, o := p.action(phone, "check-updates", nil)
	if c != 400 || !strings.Contains(fmt.Sprint(o["error"]), fmt.Sprint(checksPerDay)) {
		t.Fatalf("check past the daily cap: %d %v", c, o)
	}
	if _, err := os.Stat(req); err == nil {
		t.Fatal("a refused check still wrote a request")
	}
}
