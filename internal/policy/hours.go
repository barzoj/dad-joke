package policy

import "encoding/base64"

const logonHoursBytes = 21 // 168 bits

// CheckHours requires standard (not URL-safe) base64 of exactly 21 bytes.
func CheckHours(hours, field string) error {
	raw, err := base64.StdEncoding.DecodeString(hours)
	if err != nil {
		return fail(field, "hours must be standard base64")
	}
	if len(raw) != logonHoursBytes {
		return fail(field, "hours must be exactly 168 bits (21 bytes)")
	}
	return nil
}
