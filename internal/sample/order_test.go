// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package sample

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The intrusion stories read in order, as an investigator reconstructs them:
// the phishing on ws-fin-07 (where dan.sato's credentials are taken), then
// the file server, then the hidden admin on the domain controller; and on
// the file server the attacker's sign-in comes before anything they do there.
func TestIntrusionStoriesReadInOrder(t *testing.T) {
	for _, now := range []time.Time{
		time.Date(2026, 12, 7, 17, 30, 0, 0, time.UTC),
		time.Date(2026, 12, 8, 0, 20, 0, 0, time.UTC),
		time.Date(2026, 12, 13, 23, 50, 0, 0, time.UTC),
	} {
		t.Run(now.Format(time.RFC3339), func(t *testing.T) {
			d := Generate(Options{Now: now, Size: SizeSmall})
			first := func(desc string, match func(f map[string]any) bool) time.Time {
				t.Helper()
				var at time.Time
				for _, e := range d.Events {
					if match(e.Fields) && (at.IsZero() || e.Time.Before(at)) {
						at = e.Time
					}
				}
				if at.IsZero() {
					t.Fatalf("no event for %s", desc)
				}
				return at
			}
			s := func(f map[string]any, k string) string { return strings.ToLower(fmt.Sprint(f[k])) }
			mimikatz := first("mimikatz on ws-fin-07", func(f map[string]any) bool {
				return s(f, "host") == "ws-fin-07" && strings.Contains(s(f, "process"), "sekurlsa")
			})
			logon := first("dan.sato's network logon on file-01", func(f map[string]any) bool {
				return s(f, "dest") == "file-01" && strings.HasSuffix(s(f, "user"), "dan.sato") && s(f, "logon_type") == "3"
			})
			avFile := first("the first attack antivirus event on file-01", func(f map[string]any) bool {
				sig := s(f, "signature")
				return s(f, "host") == "file-01" && (strings.Contains(sig, "tamper") || strings.Contains(sig, "exclusion") || strings.Contains(sig, "samplecrypt"))
			})
			created := first("svc-helpdesk created on dc-01", func(f map[string]any) bool {
				return s(f, "host") == "dc-01" && strings.Contains(s(f, "object"), "svc-helpdesk") && s(f, "action") == "created"
			})
			if !mimikatz.Before(logon) {
				t.Errorf("file-01 logon %v is not after the credential dumping %v", logon, mimikatz)
			}
			if !logon.Before(avFile) {
				t.Errorf("file-01 logon %v is not before the first antivirus event there %v", logon, avFile)
			}
			if !logon.Before(created) {
				t.Errorf("svc-helpdesk created %v before the attacker reached file-01 %v", created, logon)
			}
		})
	}
}
