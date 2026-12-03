// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package detect

import "time"

// Audit actions of runs that did not search all their data. The audit
// alert detection_data (notify.AuditAlerts) is about them, so they reach
// the Health page and any notification channel, and the audit log keeps
// their history.
const (
	ActionPartial = "detection.partial"
	ActionGaveUp  = "detection.gave_up"
)

// auditEvery is how often a stretch of degraded runs is written to the
// audit log again while it lasts.
const auditEvery = time.Hour

// Degraded is a stretch of runs of one rule that did not search all their
// data. Count and Since are of the current stretch, or of the last one
// once it ended (Ended set); At is the latest such run and Reason why.
type Degraded struct {
	Count  int       `json:"count"`
	Since  time.Time `json:"since,omitzero"`
	At     time.Time `json:"at,omitzero"`
	Ended  bool      `json:"ended,omitempty"`
	Reason string    `json:"reason,omitempty"`
	// Logged is when the stretch was last written to the audit log.
	Logged time.Time `json:"logged,omitzero"`
}

// note records one more such run at now, and reports whether to write
// it to the audit log: when its reason differs from the last record's, or
// an hour after the last record. A stretch that starts again soon after
// one ended keeps the last record's time and reason, so a rule that flips
// between full and partial runs for the same reason writes one record an
// hour; a restart within the hour for that reason is counted on the
// stretch but not written again until then.
func (d *Degraded) note(now time.Time, reason string) bool {
	if d.Since.IsZero() || d.Ended {
		*d = Degraded{Since: now, Logged: d.Logged, Reason: d.Reason}
	}
	d.Count++
	d.At = now
	log := d.Logged.IsZero() || reason != d.Reason || now.Sub(d.Logged) >= auditEvery
	d.Reason = reason
	if log {
		d.Logged = now
	}
	return log
}

// end marks the stretch as over: the rule searched all its data again.
func (d *Degraded) end() {
	if !d.Since.IsZero() {
		d.Ended = true
	}
}

// Recent reports whether a run did not search all its data within the
// last day, as of now.
func (d *Degraded) Recent(now time.Time) bool {
	return d != nil && !d.At.IsZero() && now.Sub(d.At) < 24*time.Hour
}

func (d Degraded) ptr() *Degraded {
	if d.At.IsZero() {
		return nil
	}
	return &d
}
