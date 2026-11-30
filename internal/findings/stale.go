// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package findings

import (
	"fmt"
	"sort"
	"time"
)

// StaleError refuses a change made from an out-of-date page: a field the
// change was based on was changed by someone else since (WF3-01).
type StaleError struct {
	Field string    `json:"field"`
	By    string    `json:"by,omitempty"`
	At    time.Time `json:"at,omitzero"`
}

func (e *StaleError) Error() string {
	who := e.By
	if who == "" {
		who = "Someone else"
	}
	return fmt.Sprintf("%s changed the %s after you opened this. Nothing was saved: look at their change, then save again.", who, e.Field)
}

// CheckExpected compares the values a change was based on with the
// current ones: expect maps a field to the value the page showed. It
// returns a StaleError for the first field (in name order) that differs,
// naming its last change in history, or nil. Fields not in current are
// ignored.
func CheckExpected(expect, current map[string]string, history []Change) error {
	fields := make([]string, 0, len(expect))
	for k := range expect {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	for _, k := range fields {
		cur, ok := current[k]
		if !ok || cur == expect[k] {
			continue
		}
		e := &StaleError{Field: k}
		for i := len(history) - 1; i >= 0; i-- {
			if history[i].Field == k {
				e.By, e.At = history[i].Author, history[i].Time
				break
			}
		}
		return e
	}
	return nil
}

// ExpectFields are the finding fields an Update's Expect may name.
var ExpectFields = []string{"status", "owner", "severity", "disposition"}

// CheckExpected refuses an Update based on values that changed since.
func (f *Finding) CheckExpected(expect map[string]string) error {
	if len(expect) == 0 {
		return nil
	}
	return CheckExpected(expect, map[string]string{
		"status": f.Status, "owner": f.Owner, "severity": f.Severity, "disposition": f.Disposition,
	}, f.History)
}
