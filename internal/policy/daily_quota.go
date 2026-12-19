package policy

import (
	"fmt"
	"regexp"
	"strings"
)

// dateYYYYMMDD matches a calendar date stamp used in extras.daily_app_quotas.
var dateYYYYMMDD = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// DailyAppQuota is extras.daily_app_quotas[] desired state.
// Limit minutes and day-of-week filters live in the assignment params only;
// the compiled document carries rules + warn + server stamps for the agent.
type DailyAppQuota struct {
	SID         string
	Rules       []AppLockerRule
	WarnMinutes int
	BlockedDate string // YYYY-MM-DD or ""
	WarnDate    string // YYYY-MM-DD or ""
}

// CheckDailyAppQuota validates one extras entry.
func CheckDailyAppQuota(q DailyAppQuota, field string) error {
	if err := CheckSID(q.SID, field+".sid"); err != nil {
		return err
	}
	if len(q.Rules) == 0 {
		return fail(field+".rules", "rules must contain at least one AppLocker condition set")
	}
	for i, r := range q.Rules {
		if err := CheckAppLockerRule(r, fmt.Sprintf("%s.rules[%d]", field, i)); err != nil {
			return err
		}
	}
	if q.WarnMinutes < 0 {
		return fail(field+".warn_minutes", "warn_minutes must be >= 0")
	}
	if q.WarnMinutes > 60 {
		return fail(field+".warn_minutes", "warn_minutes must be <= 60")
	}
	if err := checkOptionalDate(q.BlockedDate, field+".blocked_date"); err != nil {
		return err
	}
	if err := checkOptionalDate(q.WarnDate, field+".warn_date"); err != nil {
		return err
	}
	return nil
}

func checkOptionalDate(s, field string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if !dateYYYYMMDD.MatchString(s) {
		return fail(field, "must be YYYY-MM-DD")
	}
	return nil
}
