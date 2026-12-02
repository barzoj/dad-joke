package policy

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

const (
	// LogonHoursBytes is the SAM logon-hours bitfield size (7×24).
	LogonHoursBytes = 21
	logonHoursBits  = 168
)

// CheckHours requires standard (not URL-safe) base64 of exactly 21 bytes.
func CheckHours(hours, field string) error {
	raw, err := base64.StdEncoding.DecodeString(hours)
	if err != nil {
		return fail(field, "hours must be standard base64")
	}
	if len(raw) != LogonHoursBytes {
		return fail(field, "hours must be exactly 168 bits (21 bytes)")
	}
	return nil
}

// DecodeHoursMask decodes standard base64 into a 21-byte SAM logon-hours mask.
func DecodeHoursMask(hours string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(hours)
	if err != nil {
		return nil, fmt.Errorf("hours must be standard base64")
	}
	if len(raw) != LogonHoursBytes {
		return nil, fmt.Errorf("hours must be exactly 168 bits (21 bytes)")
	}
	return raw, nil
}

// EncodeHoursMask encodes a 21-byte mask as standard base64.
func EncodeHoursMask(mask []byte) (string, error) {
	if len(mask) != LogonHoursBytes {
		return "", fmt.Errorf("hours must be exactly 168 bits (21 bytes)")
	}
	return base64.StdEncoding.EncodeToString(mask), nil
}

// AllAllowedHours returns the `/times:all` mask (every hour permitted).
func AllAllowedHours() []byte {
	out := make([]byte, LogonHoursBytes)
	for i := range out {
		out[i] = 0xff
	}
	return out
}

// AllDeniedHours returns a mask that permits no hours.
func AllDeniedHours() []byte {
	return make([]byte, LogonHoursBytes)
}

// HoursEqual reports whether two 21-byte masks are identical.
func HoursEqual(a, b []byte) bool {
	if len(a) != LogonHoursBytes || len(b) != LogonHoursBytes {
		return false
	}
	for i := 0; i < LogonHoursBytes; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CanonicalLogonHours returns GMTHoursToLocal(LocalHoursToGMT(mask)) for
// loc/now — the local mask that Get would observe after Set. Spring-gap and
// fall-back folds make this a stable compare frame for equal-skip / drift.
func CanonicalLogonHours(mask []byte, loc *time.Location, now time.Time) ([]byte, error) {
	gmt, err := LocalHoursToGMT(mask, loc, now)
	if err != nil {
		return nil, err
	}
	return GMTHoursToLocal(gmt, loc, now)
}

// HoursEqualEffective reports whether two product local masks are equal after
// canonicalizing through the NetUser GMT round-trip for loc/now. Use for apply
// equal-skip and drift: a raw HoursEqual(Get, want) false-drifts when spring
// gap expands one GMT bit into two local labels (or when an unreachable GMT
// hole still reads back as a full local week).
func HoursEqualEffective(a, b []byte, loc *time.Location, now time.Time) bool {
	ca, err := CanonicalLogonHours(a, loc, now)
	if err != nil {
		return false
	}
	cb, err := CanonicalLogonHours(b, loc, now)
	if err != nil {
		return false
	}
	return HoursEqual(ca, cb)
}

// hourBitIndex returns the bit index for local wall-clock time.
//
// Product / document / manifest masks are local wall-clock (spike T-24 /
// catalog weekly windows): bit 0 = Sunday 00:00–00:59 … bit 167 = Saturday
// 23:00–23:59, LSB-first within each byte. NetUser USER_INFO_* logon_hours on
// the wire are GMT; Host Get/Set converts with LocalHoursToGMT / GMTHoursToLocal
// (matching what `net user /times:` did for local time strings). HoursAllowedAt
// always indexes the local product mask.
func hourBitIndex(t time.Time) int {
	local := t.In(t.Location())
	day := int(local.Weekday()) // Sunday=0 … Saturday=6
	return day*24 + local.Hour()
}

// HoursAllowedAt reports whether mask permits logon at local time t.
// t's Location is used (product mask = local). An invalid mask length is denied.
func HoursAllowedAt(mask []byte, t time.Time) bool {
	if len(mask) != LogonHoursBytes {
		return false
	}
	bit := hourBitIndex(t)
	if bit < 0 || bit >= logonHoursBits {
		return false
	}
	return mask[bit/8]&(1<<uint(bit%8)) != 0
}

// LocalHoursToGMT converts a product local-wall-clock mask into the GMT bitfield
// NetUserSetInfo / LSA store. loc and now select the timezone and which calendar
// week (and DST offsets) to use — same role `net user /times:` had when it
// accepted local hour strings. All-allowed / all-denied are timezone-invariant.
func LocalHoursToGMT(local []byte, loc *time.Location, now time.Time) ([]byte, error) {
	if len(local) != LogonHoursBytes {
		return nil, fmt.Errorf("hours must be exactly 168 bits (21 bytes)")
	}
	if loc == nil {
		loc = time.UTC
	}
	if HoursEqual(local, AllAllowedHours()) {
		return AllAllowedHours(), nil
	}
	if HoursEqual(local, AllDeniedHours()) {
		return AllDeniedHours(), nil
	}
	out := AllDeniedHours()
	for localBit := 0; localBit < logonHoursBits; localBit++ {
		if local[localBit/8]&(1<<uint(localBit%8)) == 0 {
			continue
		}
		for _, gmtBit := range localBitToGMTBits(localBit, loc, now) {
			out[gmtBit/8] |= 1 << uint(gmtBit%8)
		}
	}
	return out, nil
}

// GMTHoursToLocal converts a NetUserGetInfo GMT bitfield into the product
// local-wall-clock mask. Inverse of LocalHoursToGMT for the same loc/now week.
// A local hour is allowed if any of its GMT images is set (fall-back fold).
func GMTHoursToLocal(gmt []byte, loc *time.Location, now time.Time) ([]byte, error) {
	if len(gmt) != LogonHoursBytes {
		return nil, fmt.Errorf("hours must be exactly 168 bits (21 bytes)")
	}
	if loc == nil {
		loc = time.UTC
	}
	if HoursEqual(gmt, AllAllowedHours()) {
		return AllAllowedHours(), nil
	}
	if HoursEqual(gmt, AllDeniedHours()) {
		return AllDeniedHours(), nil
	}
	out := AllDeniedHours()
	for localBit := 0; localBit < logonHoursBits; localBit++ {
		for _, gmtBit := range localBitToGMTBits(localBit, loc, now) {
			if gmt[gmtBit/8]&(1<<uint(gmtBit%8)) == 0 {
				continue
			}
			out[localBit/8] |= 1 << uint(localBit%8)
			break
		}
	}
	return out, nil
}

// localBitToGMTBits returns the GMT bit index(es) for one local wall-clock hour
// in the week containing now. On a fall-back fold the ambiguous civil hour maps
// to both GMT occurrences so no allowed local hour loses a GMT slot. On a
// spring-forward gap, time.Date collapses the missing hour onto the next civil
// hour, so two local labels can share one GMT bit (documented expansion).
func localBitToGMTBits(localBit int, loc *time.Location, now time.Time) []int {
	day := localBit / 24
	hour := localBit % 24
	sunday := localWeekSunday(now, loc)
	nominal := time.Date(sunday.Year(), sunday.Month(), sunday.Day()+day, hour, 0, 0, 0, loc)

	seen := make(map[int]struct{}, 2)
	var out []int
	add := func(t time.Time) {
		u := t.UTC()
		b := int(u.Weekday())*24 + u.Hour()
		if _, ok := seen[b]; ok {
			return
		}
		seen[b] = struct{}{}
		out = append(out, b)
	}
	// Always include time.Date's choice (covers spring-gap collapse onto the
	// following civil hour, and the post-fold offset on fall-back).
	add(nominal)

	// Scan the local calendar day in UTC for every absolute hour whose civil
	// label equals `hour` — picks up the pre-fold fall-back occurrence that
	// time.Date alone drops.
	dayStart := time.Date(sunday.Year(), sunday.Month(), sunday.Day()+day, 0, 0, 0, 0, loc)
	scanY, scanYD := dayStart.Year(), dayStart.YearDay()
	start := dayStart.UTC().Add(-2 * time.Hour)
	end := dayStart.UTC().Add(28 * time.Hour)
	for t := start; !t.After(end); t = t.Add(time.Hour) {
		lt := t.In(loc)
		if lt.Year() != scanY || lt.YearDay() != scanYD || lt.Hour() != hour {
			continue
		}
		add(t)
	}
	return out
}

// localWeekSunday is local midnight of the Sunday of the week containing now.
func localWeekSunday(now time.Time, loc *time.Location) time.Time {
	now = now.In(loc)
	wd := int(now.Weekday())
	return time.Date(now.Year(), now.Month(), now.Day()-wd, 0, 0, 0, 0, loc)
}

// SetHourBit sets or clears one hour in mask (mutates). day is time.Weekday
// (Sunday=0); hour is 0..23.
func SetHourBit(mask []byte, day time.Weekday, hour int, allowed bool) {
	if len(mask) != LogonHoursBytes || hour < 0 || hour > 23 {
		return
	}
	bit := int(day)*24 + hour
	if allowed {
		mask[bit/8] |= 1 << uint(bit%8)
	} else {
		mask[bit/8] &^= 1 << uint(bit%8)
	}
}

// netUserDayNames are the day tokens accepted by `net user … /times:` (spike T-24).
var netUserDayNames = [7]string{"Su", "M", "T", "W", "Th", "F", "Sa"}

// NetUserTimesSpec converts a 21-byte SAM mask into a `net user /times:` argument.
// Returns "all" for every hour allowed, "" (never) for every hour denied, or a
// semicolon-joined list such as "Sa,5-6" / "Sa,22-24;Su,0-2". Hour ranges use
// exclusive end (hour 23 → "23-24"), matching the T-24 spike.
func NetUserTimesSpec(mask []byte) (string, error) {
	if len(mask) != LogonHoursBytes {
		return "", fmt.Errorf("hours must be exactly 168 bits (21 bytes)")
	}
	if HoursEqual(mask, AllAllowedHours()) {
		return "all", nil
	}
	if HoursEqual(mask, AllDeniedHours()) {
		return "", nil
	}
	var parts []string
	for d := 0; d < 7; d++ {
		var ranges []string
		start := -1
		flush := func(end int) {
			if start < 0 {
				return
			}
			ranges = append(ranges, fmt.Sprintf("%d-%d", start, end))
			start = -1
		}
		for h := 0; h < 24; h++ {
			bit := d*24 + h
			on := mask[bit/8]&(1<<uint(bit%8)) != 0
			if on {
				if start < 0 {
					start = h
				}
			} else {
				flush(h)
			}
		}
		flush(24)
		if len(ranges) == 0 {
			continue
		}
		parts = append(parts, netUserDayNames[d]+","+strings.Join(ranges, ","))
	}
	if len(parts) == 0 {
		return "", nil
	}
	return strings.Join(parts, ";"), nil
}

// MidnightWrapMask builds a mask that allows only hours from startHour inclusive
// through endHour exclusive on day, wrapping across midnight when endHour <= startHour
// (the wrap continues onto the next weekday). Used by tests for midnight-crossing windows.
func MidnightWrapMask(day time.Weekday, startHour, endHour int) []byte {
	mask := AllDeniedHours()
	if startHour < 0 || startHour > 23 || endHour < 0 || endHour > 23 {
		return mask
	}
	if startHour < endHour {
		for h := startHour; h < endHour; h++ {
			SetHourBit(mask, day, h, true)
		}
		return mask
	}
	// Wrap: day startHour..23 and nextDay 0..endHour-1.
	for h := startHour; h < 24; h++ {
		SetHourBit(mask, day, h, true)
	}
	next := time.Weekday((int(day) + 1) % 7)
	for h := 0; h < endHour; h++ {
		SetHourBit(mask, next, h, true)
	}
	return mask
}
