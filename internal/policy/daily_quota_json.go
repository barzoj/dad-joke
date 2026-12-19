package policy

import (
	"strings"
)

type dailyAppQuotaJSON struct {
	SID         string              `json:"sid"`
	Rules       []appLockerRuleJSON `json:"rules"`
	WarnMinutes *int                `json:"warn_minutes"`
	BlockedDate string              `json:"blocked_date"`
	WarnDate    string              `json:"warn_date"`
}

func parseDailyAppQuotaJSON(e dailyAppQuotaJSON, field string) (DailyAppQuota, error) {
	out := DailyAppQuota{
		SID:         strings.TrimSpace(e.SID),
		WarnMinutes: 10,
		BlockedDate: strings.TrimSpace(e.BlockedDate),
		WarnDate:    strings.TrimSpace(e.WarnDate),
	}
	if e.WarnMinutes != nil {
		out.WarnMinutes = *e.WarnMinutes
	}
	if e.Rules == nil {
		return DailyAppQuota{}, fail(field+".rules", "rules is required")
	}
	out.Rules = make([]AppLockerRule, len(e.Rules))
	for i, r := range e.Rules {
		out.Rules[i] = AppLockerRule{
			SHA256:         strings.TrimSpace(r.SHA256),
			Publisher:      strings.TrimSpace(r.Publisher),
			BinaryName:     r.BinaryName,
			Path:           strings.TrimSpace(r.Path),
			SourceFileName: strings.TrimSpace(r.SourceFileName),
		}
	}
	return out, nil
}
