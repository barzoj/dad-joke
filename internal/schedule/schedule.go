// Package schedule evaluates weekly blocked-app windows in machine-local
// wall-clock time. Evaluation is a pure function of (schedule, now).
package schedule

import (
	"fmt"
	"strings"
	"time"
)

// Day tokens match catalog / logon_hours (Sunday-first).
var dayTokens = map[string]time.Weekday{
	"su": time.Sunday,
	"mo": time.Monday,
	"tu": time.Tuesday,
	"we": time.Wednesday,
	"th": time.Thursday,
	"fr": time.Friday,
	"sa": time.Saturday,
}

// Window is one weekly blocked interval at minute precision.
// Start and End are minutes from local midnight in [0, 1440).
// When Start > End the window crosses midnight onto the next calendar day.
// The active half-open range is [start, end) in continuous local time.
type Window struct {
	Days  []time.Weekday
	Start int // inclusive, minutes from midnight
	End   int // exclusive end on the same day, or next-day exclusive when Start > End
}

// Schedule is a list of blocked windows. Empty is invalid for product use.
type Schedule struct {
	Windows []Window
}

// Eval is the result of evaluating a schedule at a local wall-clock instant.
type Eval struct {
	Active         bool
	NextTransition time.Time // next active↔inactive boundary (zero if none within look-ahead)
	NextStart      time.Time // next window start at or after now (zero if none)
	WarnAt         time.Time // NextStart - warnMinutes (zero if warnMinutes<=0 or NextStart zero)
}

// ParseHHMM parses "HH:MM" into minutes from midnight (0..1439).
func ParseHHMM(s string) (int, error) {
	s = strings.TrimSpace(s)
	var h, m int
	n, err := fmt.Sscanf(s, "%d:%d", &h, &m)
	if err != nil || n != 2 {
		return 0, fmt.Errorf("time must be HH:MM")
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("time must be HH:MM")
	}
	if len(s) != 5 || s[2] != ':' {
		// Allow H:MM / HH:M only when zero-padded? Require exact HH:MM.
		parts := strings.Split(s, ":")
		if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
			return 0, fmt.Errorf("time must be HH:MM")
		}
	}
	return h*60 + m, nil
}

// FormatHHMM formats minutes from midnight as HH:MM.
func FormatHHMM(minutes int) string {
	if minutes < 0 {
		minutes = 0
	}
	minutes %= 24 * 60
	return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60)
}

// ParseDay token su|mo|…|sa → Weekday.
func ParseDay(s string) (time.Weekday, error) {
	d, ok := dayTokens[strings.ToLower(strings.TrimSpace(s))]
	if !ok {
		return 0, fmt.Errorf("day must be su|mo|tu|we|th|fr|sa")
	}
	return d, nil
}

// DayToken returns the catalog token for a weekday.
func DayToken(d time.Weekday) string {
	switch d {
	case time.Sunday:
		return "su"
	case time.Monday:
		return "mo"
	case time.Tuesday:
		return "tu"
	case time.Wednesday:
		return "we"
	case time.Thursday:
		return "th"
	case time.Friday:
		return "fr"
	case time.Saturday:
		return "sa"
	default:
		return ""
	}
}

// Validate rejects empty / invalid schedules.
func Validate(s Schedule) error {
	if len(s.Windows) == 0 {
		return fmt.Errorf("schedule must contain at least one window")
	}
	for i, w := range s.Windows {
		if len(w.Days) == 0 {
			return fmt.Errorf("window[%d]: days must be non-empty", i)
		}
		seen := map[time.Weekday]struct{}{}
		for _, d := range w.Days {
			if d < time.Sunday || d > time.Saturday {
				return fmt.Errorf("window[%d]: invalid weekday", i)
			}
			if _, ok := seen[d]; ok {
				return fmt.Errorf("window[%d]: duplicate day", i)
			}
			seen[d] = struct{}{}
		}
		if w.Start < 0 || w.Start >= 24*60 {
			return fmt.Errorf("window[%d]: start out of range", i)
		}
		if w.End < 0 || w.End >= 24*60 {
			return fmt.Errorf("window[%d]: end out of range", i)
		}
		if w.Start == w.End {
			return fmt.Errorf("window[%d]: start and end must differ", i)
		}
	}
	return nil
}

// Evaluate returns whether the schedule is active at now (in now's location),
// the next transition, and optionally the warn instant warnMinutes before the
// next start. now should already be in the machine's local zone.
func Evaluate(s Schedule, now time.Time, warnMinutes int) (Eval, error) {
	if err := Validate(s); err != nil {
		return Eval{}, err
	}
	if warnMinutes < 0 {
		return Eval{}, fmt.Errorf("warn_minutes must be >= 0")
	}
	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	now = now.In(loc)

	active := false
	var nextTrans time.Time
	var nextStart time.Time

	// Scan a full week plus one day so midnight-crossing windows near the
	// horizon are visible; collect candidate boundaries.
	type bound struct {
		at    time.Time
		start bool // true = window start (→ active), false = window end (→ inactive)
	}
	var bounds []bound

	// Build wall-clock instants with time.Date (not duration-from-midnight) so
	// DST spring-forward / fall-back days keep HH:MM as local civil time.
	base := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, loc) // noon avoids DST edges
	for dayOffset := -1; dayOffset <= 8; dayOffset++ {
		mid := base.AddDate(0, 0, dayOffset)
		y, m, day := mid.Date()
		weekday := time.Date(y, m, day, 12, 0, 0, 0, loc).Weekday()
		for _, w := range s.Windows {
			for _, d := range w.Days {
				if d != weekday {
					continue
				}
				startAt := wallClock(y, m, day, w.Start, loc)
				var endAt time.Time
				if w.Start < w.End {
					endAt = wallClock(y, m, day, w.End, loc)
				} else {
					ny, nm, nd := mid.AddDate(0, 0, 1).Date()
					endAt = wallClock(ny, nm, nd, w.End, loc)
				}
				if !endAt.After(startAt) {
					// Pathological DST collapse (e.g. end in a skipped hour mapped
					// earlier than start): treat as non-covering.
					continue
				}
				// Active iff startAt <= now < endAt
				if !now.Before(startAt) && now.Before(endAt) {
					active = true
				}
				bounds = append(bounds, bound{at: startAt, start: true}, bound{at: endAt, start: false})
			}
		}
	}

	for _, b := range bounds {
		if !b.at.After(now) {
			continue
		}
		if nextTrans.IsZero() || b.at.Before(nextTrans) {
			nextTrans = b.at
		}
		if b.start {
			if nextStart.IsZero() || b.at.Before(nextStart) {
				nextStart = b.at
			}
		}
	}

	out := Eval{Active: active, NextTransition: nextTrans, NextStart: nextStart}
	if warnMinutes > 0 && !nextStart.IsZero() {
		out.WarnAt = nextStart.Add(-time.Duration(warnMinutes) * time.Minute)
	}
	return out, nil
}

// ActiveAt reports whether any window covers now (convenience for tests).
func ActiveAt(s Schedule, now time.Time) (bool, error) {
	ev, err := Evaluate(s, now, 0)
	if err != nil {
		return false, err
	}
	return ev.Active, nil
}

// wallClock builds a local civil time for minutes-from-midnight on (y,m,d).
// Missing spring-forward times are skipped by Go's Date normalization; ambiguous
// fall-back times resolve to the earlier occurrence (Go's choice for Date).
func wallClock(year int, month time.Month, day, minutes int, loc *time.Location) time.Time {
	h := minutes / 60
	m := minutes % 60
	return time.Date(year, month, day, h, m, 0, 0, loc)
}
