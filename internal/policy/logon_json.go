package policy

import (
	"strings"
)

const (
	defaultLogonWarnMinutes = 10
	maxLogonWarnMinutes     = 60
)

// parseLogonHoursEntryJSON maps JSON probe → LogonHoursEntry with default warn.
func parseLogonHoursEntryJSON(e logonHoursEntry, field string) (LogonHoursEntry, error) {
	out := LogonHoursEntry{
		SID:         strings.TrimSpace(e.SID),
		WarnMinutes: defaultLogonWarnMinutes,
	}
	if e.WarnMinutes != nil {
		out.WarnMinutes = *e.WarnMinutes
	}
	mask, err := DecodeHoursMask(e.Hours)
	if err != nil {
		return LogonHoursEntry{}, fail(field+".hours", err.Error())
	}
	out.Hours = mask
	return out, nil
}

// CheckLogonHoursEntry validates one extras.logon_hours entry.
func CheckLogonHoursEntry(e LogonHoursEntry, field string) error {
	if err := CheckSID(e.SID, field+".sid"); err != nil {
		return err
	}
	if err := CheckHoursMask(e.Hours, field+".hours"); err != nil {
		return err
	}
	if e.WarnMinutes < 0 || e.WarnMinutes > maxLogonWarnMinutes {
		return fail(field+".warn_minutes", "warn_minutes must be 0..60")
	}
	return nil
}

// CheckHoursMask validates a decoded 21-byte mask (used after DecodeHoursMask).
func CheckHoursMask(mask []byte, field string) error {
	if len(mask) != LogonHoursBytes {
		return fail(field, "hours must be exactly 168 bits (21 bytes)")
	}
	return nil
}
