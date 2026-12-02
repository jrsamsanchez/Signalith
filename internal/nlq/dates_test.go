// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package nlq

import (
	"testing"
	"time"
)

// Date phrases become a time range, never a host or user (SRCH3-13).
func TestDatePhrases(t *testing.T) {
	saved := now
	defer func() { now = saved }()
	// Dates without a year are the latest that is not after today, so the
	// test's today is fixed: the 10th of a month, in some year.
	today := time.Date(time.Now().Year(), time.March, 10, 15, 0, 0, 0, time.UTC)
	now = func() time.Time { return today }
	y := today.Format("2006")
	last := today.AddDate(-1, 0, 0).Format("2006")
	cases := map[string]string{
		"failed logins on november 1":                  `datamodel=Authentication action=failure earliest=` + last + `-11-01 latest=` + last + `-11-02`,
		"failed logins on march 3rd":                   `datamodel=Authentication action=failure earliest=` + y + `-03-03 latest=` + y + `-03-04`,
		"failed logins on 3 march":                     `datamodel=Authentication action=failure earliest=` + y + `-03-03 latest=` + y + `-03-04`,
		"failed logins on march 12":                    `datamodel=Authentication action=failure earliest=` + last + `-03-12 latest=` + last + `-03-13`,
		"failed logins on nov 1 2025":                  `datamodel=Authentication action=failure earliest=2025-11-01 latest=2025-11-02`,
		"failed logins on 2025-11-01":                  `datamodel=Authentication action=failure earliest=2025-11-01 latest=2025-11-02`,
		"failed logins in february":                    `datamodel=Authentication action=failure earliest=` + y + `-02-01 latest=` + y + `-03-01`,
		"failed logins since monday":                   `datamodel=Authentication action=failure earliest=@w1`,
		"failed logins on friday":                      `datamodel=Authentication action=failure earliest=@w5 latest=@w5+1d`,
		"failed logins before february 2":              `datamodel=Authentication action=failure latest=` + y + `-02-02`,
		"failed logins after february 2":               `datamodel=Authentication action=failure earliest=` + y + `-02-03`,
		"failed logins between february 1 and 3 march": `datamodel=Authentication action=failure earliest=` + y + `-02-01 latest=` + y + `-03-04`,
		"failed logins from february 1 to february 3":  `datamodel=Authentication action=failure earliest=` + y + `-02-01 latest=` + y + `-02-04`,
		"failed logins on web1 since monday":           `datamodel=Authentication action=failure dest=web1 earliest=@w1`,
		"failed logins for jan":                        `datamodel=Authentication action=failure user=jan`,
	}
	for q, want := range cases {
		res, err := Translate(q, hints{})
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if res.Query != want {
			t.Errorf("%s\n got  %s\n want %s", q, res.Query, want)
		}
		if len(res.Unknown) > 0 {
			t.Errorf("%s: not understood %v", q, res.Unknown)
		}
	}
}
