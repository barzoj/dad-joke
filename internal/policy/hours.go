package policy

import (
	"encoding/base64"
	"fmt"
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

// hourBitIndex returns the bit index for local wall-clock time.
//
// Standalone SAM logon hours use local time (spike T-24). Layout matches
// NetUser* USER_INFO_1020: bit 0 = Sunday 00:00–00:59, bit 1 = Sunday 01:00–…,
// through bit 167 = Saturday 23:00–23:59. Bits are packed LSB-first within each
// byte (day d hour h → bit index d*24+h at byte index/8, bit index%8).
//
// Wall-clock → mask conversion (schedules, DST rules) belongs on the ControlAPI
// when the upper layer writes masks; the agent applies the stored mask as-is.
func hourBitIndex(t time.Time) int {
	local := t.In(t.Location())
	day := int(local.Weekday()) // Sunday=0 … Saturday=6
	return day*24 + local.Hour()
}

// HoursAllowedAt reports whether mask permits logon at local time t.
// t's Location is used (standalone SAM = local). An invalid mask length is denied.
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
