// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package agents

import (
	"strings"
	"testing"
)

// Every agent retries within a minute, not Fluent Bit's half hour, so
// what it buffered during an outage arrives soon after (INS3-02); an
// agent too old to allow the setting is not handed it.
func TestRetrySchedule(t *testing.T) {
	for _, o := range []Options{
		{OS: "linux", LinuxSource: "file"},
		{OS: "linux", LinuxSource: "file", Managed: true},
		{OS: "windows"},
		{OS: "linux", LinuxSource: "sensor", Zeek: true},
	} {
		o.ServerURL, o.Token = "https://siem.example.com:7779", EnvToken
		a, err := Generate(o)
		if err != nil {
			t.Fatal(err)
		}
		svc, _, _ := strings.Cut(a.Config, "[INPUT]")
		if !strings.Contains(svc, "scheduler.base       "+RetryBase) || !strings.Contains(svc, "scheduler.cap        "+RetryCap) {
			t.Errorf("%s %s: no retry schedule in SERVICE:\n%s", o.OS, o.LinuxSource, svc)
		}
		o.NoRetrySchedule = true
		if a, err = Generate(o); err != nil || strings.Contains(a.Config, "scheduler.") {
			t.Errorf("%s %s: retry schedule left in: %v", o.OS, o.LinuxSource, err)
		}
	}
}
