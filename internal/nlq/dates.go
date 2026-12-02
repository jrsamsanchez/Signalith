// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package nlq

import (
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// now is the current time, which a date without a year is read against.
var now = time.Now

var monthNames = map[string]time.Month{
	"january": 1, "jan": 1, "february": 2, "feb": 2, "march": 3, "mar": 3, "april": 4, "apr": 4,
	"may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7, "august": 8, "aug": 8,
	"september": 9, "sep": 9, "sept": 9, "october": 10, "oct": 10, "november": 11, "nov": 11,
	"december": 12, "dec": 12,
}

var weekdayNames = map[string]int{
	"sunday": 0, "monday": 1, "tuesday": 2, "wednesday": 3, "thursday": 4, "friday": 5, "saturday": 6,
}

// datePrep is how a word before a date uses it.
var datePrep = map[string]string{
	"on": "on", "in": "on", "during": "on", "for": "on",
	"since": "since", "after": "after", "from": "since",
	"before": "before", "until": "until", "till": "until", "through": "until",
	"between": "between",
}

var dayRE = regexp.MustCompile(`^([0-9]{1,2})(st|nd|rd|th)?$`)
var isoDayRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// dateSpan is a day, a month or a weekday a question names: from (as
// earliest= takes it) and to, the start of what follows it.
type dateSpan struct {
	from, to, name string
}

// readDate reads a date at token k: a month with or without a day and a
// year (november 1, nov 1st 2026, 1 november, november), an ISO date
// (2026-11-01) or a weekday (monday). bare is false when a month name
// alone needs a word before it to count as a date ("may" is a verb too).
// A date without a year is the latest one that is not after today.
func (t *translator) readDate(k int, bare bool) (dateSpan, int, bool) {
	w := t.low(k)
	if wd, ok := weekdayNames[w]; ok {
		snap := fmt.Sprintf("@w%d", wd)
		return dateSpan{snap, snap + "+1d", w}, 1, true
	}
	if isoDayRE.MatchString(w) {
		d, err := time.Parse("2006-01-02", w)
		if err != nil {
			return dateSpan{}, 0, false
		}
		return daySpan(d), 1, true
	}
	n, day, year := 0, 0, 0
	var mon time.Month
	if m := dayRE.FindStringSubmatch(w); m != nil {
		// 1 november, 1st of november
		k2 := k + 1
		if t.low(k2) == "of" {
			k2++
		}
		if mm, ok := monthNames[t.low(k2)]; ok {
			day, _ = strconv.Atoi(m[1])
			mon, n = mm, k2-k+1
		}
	} else if mm, ok := monthNames[w]; ok {
		mon, n = mm, 1
		bare = bare && fullMonth(w)
		if m := dayRE.FindStringSubmatch(t.low(k + 1)); m != nil {
			day, _ = strconv.Atoi(m[1])
			n++
		}
	}
	if n == 0 {
		return dateSpan{}, 0, false
	}
	if y, err := strconv.Atoi(t.low(k + n)); err == nil && len(t.low(k+n)) == 4 && y >= 1970 {
		year = y
		n++
	}
	if day == 0 && year == 0 && !bare {
		return dateSpan{}, 0, false
	}
	today := now().UTC()
	if year == 0 {
		year = today.Year()
		if mon > today.Month() || mon == today.Month() && day > today.Day() {
			year--
		}
	}
	if day == 0 {
		start := time.Date(year, mon, 1, 0, 0, 0, 0, time.UTC)
		return dateSpan{start.Format("2006-01-02"), start.AddDate(0, 1, 0).Format("2006-01-02"), start.Format("January 2006")}, n, true
	}
	d := time.Date(year, mon, day, 0, 0, 0, 0, time.UTC)
	if d.Month() != mon {
		return dateSpan{}, 0, false // november 31
	}
	return daySpan(d), n, true
}

func daySpan(d time.Time) dateSpan {
	return dateSpan{d.Format("2006-01-02"), d.AddDate(0, 0, 1).Format("2006-01-02"), d.Format("January 2, 2006")}
}

// ruleDate reads a date phrase: on november 1, since monday, in october,
// before 2026-11-01, between november 1 and november 3. Month and weekday
// names are never values such as a host.
func (t *translator) ruleDate() int {
	prep, k := datePrep[t.low(0)], 0
	if prep != "" {
		k = 1
		if t.low(k) == "the" {
			k++
		}
	}
	d, n, ok := t.readDate(k, prep != "" && prep != "between")
	if !ok {
		return 0
	}
	k += n
	// between X and Y, from X to Y
	if prep == "between" || prep == "since" && t.low(0) == "from" {
		if sep := t.low(k); sep == "and" || sep == "to" || sep == "until" || sep == "through" || sep == "-" {
			if d2, n2, ok := t.readDate(k+1, true); ok {
				t.earliest, t.latest = d.from, d2.to
				return t.note(k+1+n2, "time range: %s through %s", d.name, d2.name)
			}
		}
		if prep == "between" {
			return 0
		}
	}
	switch prep {
	case "since":
		t.earliest, t.latest = d.from, ""
		return t.note(k, "time range: since %s", d.name)
	case "after":
		t.earliest, t.latest = d.to, ""
		return t.note(k, "time range: after %s", d.name)
	case "before":
		t.earliest, t.latest = "", d.from
		return t.note(k, "time range: before %s", d.name)
	case "until":
		t.earliest, t.latest = "", d.to
		return t.note(k, "time range: through %s", d.name)
	}
	t.earliest, t.latest = d.from, d.to
	return t.note(k, "time range: %s", d.name)
}

// fullMonth reports whether a month name may stand alone as a date
// after a word such as "in": a full name, and not "may", which is a verb
// too. A short one (jan) could be a name, and needs a day or a year.
func fullMonth(w string) bool {
	return len(w) > 3 && w != "sept"
}

// isDateWord reports whether a word names a month or a weekday, and so
// is not a value such as a host.
func isDateWord(w string) bool {
	_, d := weekdayNames[w]
	_, m := monthNames[w]
	return d || m && fullMonth(w)
}
