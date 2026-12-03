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
		inApp := a["id"] == "audit_integrity" || a["id"] == "detection_data" || a["id"] == "detections_late"
		if inApp != (a["enabled"] == true && a["in_app"] == true) {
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

// The audit integrity alerts this server kept itself show on the Health
// page with those in OpenSearch, once each, newest first, even when the
// delivery in OpenSearch was removed.
func TestLocalAuditAlertsOnTheHealthPage(t *testing.T) {
	now := time.Now()
	mk := func(id string, at time.Time) notify.Delivery {
		return notify.Delivery{ID: id, Created: at, Message: notify.Message{Title: "alert " + id, Urgency: "critical", Created: at}}
	}
	got := mergeAlerts([]notify.Delivery{mk("a", now.Add(-2*time.Hour))}, []notify.Delivery{mk("b", now.Add(-time.Hour)), mk("a", now.Add(-2*time.Hour))})
	if len(got) != 2 || got[0].ID != "b" || got[1].ID != "a" {
		t.Fatalf("merged %+v", got)
	}
	ts, n := newNotifyServer(t, nil)
	n.AuditFrom = func() string { return "server" }
	n.LocalAlerts = func() []notify.Delivery { return []notify.Delivery{mk("only-here", now)} }
	code, body := doAs(t, ts, "admin", "s3cret-pass", "GET", "/api/health", "")
	if code != 200 || !strings.Contains(fmt.Sprint(body["warnings"]), "alert only-here") {
		t.Fatalf("health: %d %v", code, body["warnings"])
	}
}
