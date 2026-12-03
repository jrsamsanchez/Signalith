// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/notify"
)

// The audit integrity alerts shown in Signalith itself are Health page
// warnings for a day, whichever server raised them, with no channel set
// up; and the Notifications page offers that alert with no channel.
func TestInAppAuditAlertsOnTheHealthPage(t *testing.T) {
	ts, n := newNotifyServer(t, nil)
	n.AuditFrom = func() string { return "server" }
	now := time.Now()
	add := func(id string, at time.Time, title string) {
		t.Helper()
		d := notify.Delivery{ID: id, Kind: notify.KindAudit, Channel: notify.InAppChannel, ChannelName: "Health page", Status: notify.StatusSent,
			Message: notify.Message{Kind: notify.KindAudit, Title: title, Urgency: "critical", AuditServer: "siem-b", AuditReason: "connection refused", Created: at},
			Created: at, Updated: at, Claimed: at}
		if _, err := n.Deliveries.Claim(context.Background(), &d); err != nil {
			t.Fatal(err)
		}
	}
	add("old", now.Add(-25*time.Hour), "Audit records lost or settings tampered with: an old one")
	add("new", now.Add(-time.Hour), "Audit records lost or settings tampered with: audit.refused")
	code, body := doAs(t, ts, "admin", "s3cret-pass", "GET", "/api/health", "")
	if code != 200 {
		t.Fatalf("health: %d %v", code, body)
	}
	all := fmt.Sprint(body["warnings"])
	if !strings.Contains(all, "audit.refused, on siem-b") || !strings.Contains(all, "Connection refused.") || strings.Contains(all, "an old one") {
		t.Fatalf("warnings %s", all)
	}

	code, body = doAs(t, ts, "admin", "s3cret-pass", "GET", "/api/notify", "")
	if code != 200 {
		t.Fatalf("notify: %d %v", code, body)
	}
	for _, a := range body["audit_alerts"].([]any) {
		a := a.(map[string]any)
		if (a["id"] == "audit_integrity") != (a["enabled"] == true && a["in_app"] == true) {
			t.Errorf("audit alert %v", a)
		}
	}
}

func TestInAppWarningsAreCapped(t *testing.T) {
	var list []notify.Delivery
	for i := range 5 {
		list = append(list, notify.Delivery{Message: notify.Message{Title: fmt.Sprint("alert ", i), Urgency: "critical", Created: time.Now()}})
	}
	got := inAppWarnings(list)
	if len(got) != inAppMax+1 || !strings.HasPrefix(got[inAppMax], "2 more audit integrity alerts") {
		t.Fatalf("%q", got)
	}
}
