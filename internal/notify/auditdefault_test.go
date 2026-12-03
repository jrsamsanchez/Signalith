// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/signalith/internal/audit"
)

// The audit integrity alert is on when no rule says otherwise, such as on
// an install upgraded from a version where it was off until turned on,
// and shows on the Health page with no channel. An admin who turns it
// off is heard: the rule that is off is kept.
func TestAuditIntegrityIsOnByDefault(t *testing.T) {
	var none Settings
	if r := none.AuditRule("audit_integrity"); !r.Enabled || len(r.Channels) != 0 {
		t.Fatalf("unset rule %+v, want on with no channels", r)
	}
	if r := none.AuditRule("access_change"); r.Enabled {
		t.Fatalf("access_change on by default: %+v", r)
	}
	m := &Manager{File: filepath.Join(t.TempDir(), "n.yaml")}
	// Saved with no audit alerts at all (an older version's file): still on.
	if _, err := m.Save(Input{Channels: []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")}}); err != nil {
		t.Fatal(err)
	}
	s, _ := m.Settings()
	if !s.AuditRule("audit_integrity").Enabled {
		t.Fatal("off after a save that did not touch it")
	}
	// On with no channel is no problem for it, unlike the others.
	if _, err := m.Save(Input{Channels: []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")},
		AuditAlerts: &[]AuditRuleInput{{ID: "audit_integrity", Enabled: true}}}); err != nil {
		t.Fatal(err)
	}
	// Kept as no rule, as it is the default: the settings compare equal
	// with a server's that never saved it.
	fresh := &Manager{File: filepath.Join(t.TempDir(), "n.yaml")}
	if _, err := fresh.Save(Input{Channels: []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")}}); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Settings(); len(s.AuditAlerts) != 0 || m.Fingerprint() != fresh.Fingerprint() {
		t.Fatalf("saved %+v", s.AuditAlerts)
	}
	if _, err := m.Save(Input{Channels: []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")},
		AuditAlerts: &[]AuditRuleInput{{ID: "access_change", Enabled: true}}}); err == nil {
		t.Fatal("access_change saved on with no channel")
	}
	// Turned off: kept off, also when read back from the file.
	if _, err := m.Save(Input{Channels: []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")},
		AuditAlerts: &[]AuditRuleInput{{ID: "audit_integrity", Enabled: false}}}); err != nil {
		t.Fatal(err)
	}
	again := &Manager{File: m.File}
	s, err := again.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if s.AuditRule("audit_integrity").Enabled {
		t.Fatal("turned off, but on after reading the file again")
	}
	// A save that leaves the audit alerts out keeps it off.
	if _, err := again.Save(Input{Channels: []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")}}); err != nil {
		t.Fatal(err)
	}
	if s, _ := again.Settings(); s.AuditRule("audit_integrity").Enabled {
		t.Fatal("turned on again by a save that left it out")
	}
	// Its last channel removed: it stays on, on the Health page.
	if _, err := again.Save(Input{Channels: []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")},
		AuditAlerts: &[]AuditRuleInput{{ID: "audit_integrity", Enabled: true, Channels: []string{"aaa"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Save(Input{}); err != nil {
		t.Fatal(err)
	}
	if s, _ := again.Settings(); !s.AuditRule("audit_integrity").Enabled {
		t.Fatal("off once its channel was removed")
	}
}

// With nothing set up, an audit integrity record shows on the Health page
// once (a delivery to InAppChannel); nothing is sent.
func TestAuditIntegrityShowsInApp(t *testing.T) {
	r, tap := auditRig(t)
	e := ev("audit.refused: the audit records cannot be written to OpenSearch", map[string]string{"reason": "connection refused"})
	e.Action = audit.ActionRefused
	tap.Add(e)
	r.clock.add(time.Minute)
	r.pass()
	r.clock.add(time.Minute)
	r.pass()
	if n := r.sender.count(""); n != 0 {
		t.Fatalf("sent %+v", r.sender.sent)
	}
	list, err := r.store.Recent(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	shown := InAppAlerts(list, r.clock.Now().Add(-InAppWindow))
	if len(shown) != 1 || len(list) != 1 || shown[0].Status != StatusSent || shown[0].Message.AuditAction != audit.ActionRefused ||
		shown[0].Message.Urgency != "critical" || shown[0].Message.AuditReason != "connection refused" {
		t.Fatalf("deliveries %+v", list)
	}
	if got := InAppAlerts(list, r.clock.Now().Add(time.Minute)); len(got) != 0 {
		t.Fatalf("older ones shown: %+v", got)
	}
	// With a channel, it goes there as well; turned off, nowhere.
	r2, tap2 := auditRig(t, AuditRuleInput{ID: "audit_integrity", Enabled: true, Channels: []string{"aaa"}})
	tap2.Add(e)
	r2.clock.add(time.Minute)
	r2.pass()
	list, _ = r2.store.Recent(context.Background(), 10)
	if r2.sender.count("aaa") != 1 || len(InAppAlerts(list, time.Time{})) != 1 {
		t.Fatalf("sent %+v, deliveries %+v", r2.sender.sent, list)
	}
	r3, tap3 := auditRig(t, AuditRuleInput{ID: "audit_integrity", Enabled: false})
	tap3.Add(e)
	r3.clock.add(time.Minute)
	r3.pass()
	if list, _ := r3.store.Recent(context.Background(), 10); len(list) != 0 || r3.sender.count("") != 0 {
		t.Fatalf("turned off, but deliveries %+v", list)
	}
}

// staticSource returns the records it holds.
type staticSource []AuditRecord

func (s staticSource) AuditRecords(_ context.Context, m audit.Match, limit int) ([]AuditRecord, bool, error) {
	var out []AuditRecord
	for _, r := range s {
		if m.Selects(r.Event) {
			out = append(out, r)
		}
	}
	return out, false, nil
}

// The audit.lost and audit.check_failed records this server's tap kept
// are added to what OpenSearch returns, like audit.refused and
// audit.tamper, and once when OpenSearch has them too.
func TestWithRefusalsPassesLostAndCheckFailed(t *testing.T) {
	tap := &AuditTap{}
	lost := ev("audit records lost: the spool was full", map[string]string{"lost": "12"})
	lost.Action = audit.ActionLost
	failed := ev("audit.check_failed: the hourly audit integrity check could not run", map[string]string{"failures": "2"})
	failed.Action = audit.ActionCheckFailed
	other := ev("user created", nil)
	other.Action = "users.create"
	for _, e := range []audit.Event{lost, failed, other} {
		tap.Add(e)
	}
	m := auditMatch(AuditAlerts, time.Time{})
	got, _, err := WithRefusals{Src: failingSource{}, Tap: tap}.AuditRecords(context.Background(), m, 100)
	if err == nil || len(got) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, r := range got {
		if a, _ := FindAuditAlert("audit_integrity"); !a.Matches(r.Event) {
			t.Errorf("%s is no audit integrity record", r.Event.Action)
		}
	}
	// OpenSearch has the audit.lost record too, at the millisecond it
	// stores: it is returned once.
	stored := lost
	stored.Time = lost.Time.Truncate(time.Millisecond)
	got, _, err = WithRefusals{Src: staticSource{{ID: "os-1", Event: stored}}, Tap: tap}.AuditRecords(context.Background(), m, 100)
	if err != nil || len(got) != 2 || got[0].ID != "os-1" && got[1].ID != "os-1" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

// An audit integrity alert is still read, logged and kept here when the
// deliveries in OpenSearch cannot be read, or its delivery cannot be
// stored (one of its ID made first, or the index refusing it): what
// Signalith's own login can do to the deliveries index does not hide it.
func TestAuditIntegrityKeptLocally(t *testing.T) {
	r, tap := auditRig(t)
	logs := r.captureLog()
	fl := &flakyDeliveries{Memory: r.store, due: errors.New("deliveries index unavailable"), claim: errors.New("refused")}
	r.d.Deliveries = fl
	e := ev("audit.tamper: the audit indices' index template was changed", map[string]string{"detail": "x"})
	e.Action = audit.ActionTamper
	tap.Add(e)
	r.clock.add(time.Minute)
	r.pass()
	r.clock.add(time.Minute)
	r.pass()
	got := r.d.LocalAlerts()
	if len(got) != 1 || got[0].Message.AuditAction != audit.ActionTamper || got[0].Channel != InAppChannel {
		t.Fatalf("kept %+v", got)
	}
	if n := strings.Count(logs.String(), LocalAlertPrefix); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}
	r.clock.add(InAppWindow + time.Minute)
	if got := r.d.LocalAlerts(); len(got) != 0 {
		t.Fatalf("kept past the window: %+v", got)
	}
}

// Whoever can make the deliveries or findings reads fail (closing or
// read-blocking those indices) must not silence the audit alerts: the
// Health page copy and the log line are kept, and channels still hear.
func TestAuditAlertsSurviveFailedReads(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(r *rig)
	}{
		{"deliveries", func(r *rig) {
			r.d.Deliveries = &flakyDeliveries{Memory: r.store, existing: errors.New("index closed")}
		}},
		{"findings", func(r *rig) {
			if _, err := r.set.Save(Input{
				Channels:    []ChannelInput{slackInput("aaa", "https://hooks.example.com/a")},
				Rules:       []RuleInput{{ID: "r1", Name: "urgent", Enabled: on(), Channels: []string{"aaa"}}},
				AuditAlerts: &[]AuditRuleInput{{ID: "audit_integrity", Enabled: true, Channels: []string{"aaa"}}},
			}); err != nil {
				t.Fatal(err)
			}
			r.d.Findings = failSearch{r.fs}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, tap := auditRig(t)
			logs := r.captureLog()
			tc.break_(r)
			e := ev("audit.tamper: the audit indices' index template was changed", map[string]string{"detail": "x"})
			e.Action = audit.ActionTamper
			tap.Add(e)
			r.clock.add(time.Minute)
			r.pass()
			r.clock.add(time.Minute)
			r.pass()
			got := r.d.LocalAlerts()
			if len(got) != 1 || got[0].Message.AuditAction != audit.ActionTamper {
				t.Fatalf("kept %+v", got)
			}
			if n := strings.Count(logs.String(), LocalAlertPrefix); n != 1 {
				t.Fatalf("logged %d times:\n%s", n, logs.String())
			}
			if tc.name == "findings" && r.sender.count("aaa") != 1 {
				t.Fatalf("channel got %d messages", r.sender.count("aaa"))
			}
		})
	}
}

// Every server logs, and shows on its own Health page, what its tap holds
// about the audit log itself, from a loop it always runs: not only the
// server that holds the lease that sends alerts, which may be frozen by a
// full disk or missing. Those records may never reach the audit indices.
func TestAuditTapKeptLocallyWhenNotSending(t *testing.T) {
	r, tap := auditRig(t)
	logs := r.captureLog()
	r.d.Allowed = func() bool { return false }
	r.d.Tap = tap
	e := ev("audit.refused: OpenSearch refused this server's audit records", map[string]string{"cause": "login"})
	e.Action = audit.ActionRefused
	tap.Add(e)
	tap.Add(ev("user created", nil)) // not about the audit log itself
	r.clock.add(time.Minute)
	// The lease job does nothing here.
	r.pass()
	if got := r.d.LocalAlerts(); len(got) != 0 {
		t.Fatalf("the lease job kept %+v", got)
	}
	// The loop every server runs, with OpenSearch refusing everything.
	r.d.Deliveries = &flakyDeliveries{Memory: r.store, due: errors.New("down"), existing: errors.New("down"), claim: errors.New("down")}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r.d.RunLocal(ctx)
	got := r.d.LocalAlerts()
	if len(got) != 1 || got[0].Message.AuditAction != audit.ActionRefused {
		t.Fatalf("kept %+v", got)
	}
	if n := strings.Count(logs.String(), LocalAlertPrefix); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}
	if len(r.sender.sent) != 0 {
		t.Fatalf("a server that does not send sent %+v", r.sender.sent)
	}
	// Once this server sends, the same record, read back from the audit
	// indices under another ID, is not logged again.
	r.d.Deliveries = r.store
	r.d.Allowed = nil
	r.pass()
	if n := strings.Count(logs.String(), LocalAlertPrefix); n != 1 {
		t.Fatalf("logged %d times after taking over:\n%s", n, logs.String())
	}
}

// Notification settings that cannot be read leave the audit integrity
// alert on for the local loop.
func TestAuditTapKeptLocallyWithoutSettings(t *testing.T) {
	r, tap := auditRig(t)
	r.d.Tap = tap
	r.d.Settings = nil
	e := ev("audit.lost: records were dropped from the spool", map[string]string{"lost": "3"})
	e.Action = audit.ActionLost
	tap.Add(e)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.d.RunLocal(ctx)
	if got := r.d.LocalAlerts(); len(got) != 1 {
		t.Fatalf("kept %+v", got)
	}
}

// crowdedTap returns a tap holding 2,000 config.tamper records followed
// by one audit.tamper record, and that record.
func crowdedTap() (*AuditTap, audit.Event) {
	tap := &AuditTap{}
	for i := range MaxAudit {
		e := ev("config.tamper: a shared setting was changed in OpenSearch outside Signalith", map[string]string{"n": strconv.Itoa(i)})
		e.Action = "config.tamper"
		tap.Add(e)
	}
	e := ev("audit.tamper: the audit indices' index template was changed", map[string]string{"detail": "x"})
	e.Action = audit.ActionTamper
	e.Time = e.Time.Add(time.Second)
	tap.Add(e)
	return tap, e
}

// Other records the tap keeps, however many, do not crowd out its own
// records about the audit log: the limit applies after they are picked.
func TestAuditTapRecordsNotCrowdedOut(t *testing.T) {
	r, _ := auditRig(t)
	logs := r.captureLog()
	tap, e := crowdedTap()
	r.d.Tap = tap
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.d.RunLocal(ctx)
	got := r.d.LocalAlerts()
	if len(got) != 1 || got[0].Message.AuditAction != audit.ActionTamper {
		t.Fatalf("kept %+v", got)
	}
	if n := strings.Count(logs.String(), LocalAlertPrefix); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}
	list, _, err := WithRefusals{Src: failingSource{}, Tap: tap}.AuditRecords(context.Background(), auditMatch(AuditAlerts, time.Time{}), MaxAudit)
	if err == nil || len(list) != 1 || list[0].Event.Message != e.Message {
		t.Fatalf("got %d records, %v", len(list), err)
	}
}

// A record the tap kept and sent is not sent or shown again once it is
// read back from OpenSearch under its document ID.
func TestAuditTapRecordSentOnce(t *testing.T) {
	r, tap := auditRig(t, AuditRuleInput{ID: "audit_integrity", Enabled: true, Channels: []string{"aaa"}})
	logs := r.captureLog()
	e := ev("audit.tamper: the audit indices' index template was changed", map[string]string{"detail": "x"})
	e.Action = audit.ActionTamper
	tap.Add(e)
	r.d.Audit = func() AuditSource { return WithRefusals{Src: staticSource{}, Tap: tap} }
	r.clock.add(time.Minute)
	r.pass()
	stored := e
	stored.Time = e.Time.Truncate(time.Millisecond)
	r.d.Audit = func() AuditSource {
		return WithRefusals{Src: staticSource{{ID: "os-1", Event: stored}}, Tap: &AuditTap{}}
	}
	for range 2 {
		r.clock.add(time.Minute)
		r.pass()
	}
	list, _ := r.store.Recent(context.Background(), 10)
	if r.sender.count("aaa") != 1 || len(InAppAlerts(list, time.Time{})) != 1 {
		t.Fatalf("sent %d, deliveries %+v", r.sender.count("aaa"), list)
	}
	if n := strings.Count(logs.String(), LocalAlertPrefix); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}
}
