package schedule

import (
	"fmt"
	"time"
)

const (
	logonHoursBytes = 21
	logonHoursBits  = 168
)

// LogonEval is the result of evaluating a 168-bit local logon-hours mask.
type LogonEval struct {
	Allowed       bool
	NextForbidden time.Time // next allowed→forbidden hour boundary (zero if none)
	WarnAt        time.Time // NextForbidden - warnMinutes (zero if warnMinutes<=0 or NextForbidden zero)
}

// EvaluateLogonHours evaluates a 21-byte local wall-clock SAM mask at now.
// Bit 0 = Sunday 00:00–00:59 … bit 167 = Saturday 23:00–23:59 (LSB-first).
// NextForbidden is the start of the next hour that is forbidden while the prior
// hour is allowed (week wrap included). When the current hour is already
// forbidden, Allowed is false and callers must not warn. warnMinutes <= 0
// yields a zero WarnAt.
func EvaluateLogonHours(mask []byte, now time.Time, warnMinutes int) (LogonEval, error) {
	if len(mask) != logonHoursBytes {
		return LogonEval{}, fmt.Errorf("hours must be exactly 168 bits (21 bytes)")
	}
	if warnMinutes < 0 {
		return LogonEval{}, fmt.Errorf("warn_minutes must be >= 0")
	}
	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	now = now.In(loc)

	allowed := logonHourAllowed(mask, now.Weekday(), now.Hour())
	next := nextAllowedToForbidden(mask, now, loc)
	out := LogonEval{Allowed: allowed, NextForbidden: next}
	if warnMinutes > 0 && !next.IsZero() {
		out.WarnAt = next.Add(-time.Duration(warnMinutes) * time.Minute)
	}
	return out, nil
}

func logonHourAllowed(mask []byte, day time.Weekday, hour int) bool {
	if hour < 0 || hour > 23 {
		return false
	}
	bit := int(day)*24 + hour
	if bit < 0 || bit >= logonHoursBits {
		return false
	}
	return mask[bit/8]&(1<<uint(bit%8)) != 0
}

// nextAllowedToForbidden finds the next civil-hour boundary where the mask
// flips from allowed → forbidden, scanning up to one full week ahead.
func nextAllowedToForbidden(mask []byte, now time.Time, loc *time.Location) time.Time {
	// Civil arithmetic via time.Date so DST gaps/folds stay wall-clock labels.
	for i := 1; i <= logonHoursBits; i++ {
		cand := time.Date(now.Year(), now.Month(), now.Day(), now.Hour()+i, 0, 0, 0, loc)
		prev := time.Date(now.Year(), now.Month(), now.Day(), now.Hour()+i-1, 0, 0, 0, loc)
		if !logonHourAllowed(mask, cand.Weekday(), cand.Hour()) &&
			logonHourAllowed(mask, prev.Weekday(), prev.Hour()) {
			return cand
		}
	}
	return time.Time{}
}
