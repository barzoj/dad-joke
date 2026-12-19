package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/schedule"
)

type scheduledAppBlockJSON struct {
	SID         string              `json:"sid"`
	Rules       []appLockerRuleJSON `json:"rules"`
	Blocked     []blockedWindowJSON `json:"blocked"`
	WarnMinutes *int                `json:"warn_minutes"`
}

type appLockerRuleJSON struct {
	SHA256         string `json:"sha256"`
	Publisher      string `json:"publisher"`
	BinaryName     string `json:"binary_name"`
	Path           string `json:"path"`
	SourceFileName string `json:"source_file_name"`
}

type blockedWindowJSON struct {
	Days  []string `json:"days"`
	Start string   `json:"start"`
	End   string   `json:"end"`
}

func parseScheduledAppBlockJSON(e scheduledAppBlockJSON, field string) (ScheduledAppBlock, error) {
	out := ScheduledAppBlock{
		SID:         strings.TrimSpace(e.SID),
		WarnMinutes: 10,
	}
	if e.WarnMinutes != nil {
		out.WarnMinutes = *e.WarnMinutes
	}
	if e.Rules == nil {
		return ScheduledAppBlock{}, fail(field+".rules", "rules is required")
	}
	out.Rules = make([]AppLockerRule, len(e.Rules))
	for i, r := range e.Rules {
		out.Rules[i] = AppLockerRule{
			SHA256:         strings.TrimSpace(r.SHA256),
			Publisher:      strings.TrimSpace(r.Publisher),
			BinaryName:     strings.TrimSpace(r.BinaryName),
			Path:           strings.TrimSpace(r.Path),
			SourceFileName: strings.TrimSpace(r.SourceFileName),
		}
	}
	if e.Blocked == nil {
		return ScheduledAppBlock{}, fail(field+".blocked", "blocked is required")
	}
	out.Blocked = make([]BlockedWindow, 0, len(e.Blocked))
	for i, w := range e.Blocked {
		wf := fmt.Sprintf("%s.blocked[%d]", field, i)
		if len(w.Days) == 0 {
			return ScheduledAppBlock{}, fail(wf+".days", "days must be a non-empty array")
		}
		days := make([]time.Weekday, 0, len(w.Days))
		seen := map[time.Weekday]struct{}{}
		for j, d := range w.Days {
			day, err := schedule.ParseDay(d)
			if err != nil {
				return ScheduledAppBlock{}, fail(fmt.Sprintf("%s.days[%d]", wf, j), err.Error())
			}
			if _, ok := seen[day]; ok {
				return ScheduledAppBlock{}, fail(fmt.Sprintf("%s.days[%d]", wf, j), "duplicate day")
			}
			seen[day] = struct{}{}
			days = append(days, day)
		}
		start, err := schedule.ParseHHMM(w.Start)
		if err != nil {
			return ScheduledAppBlock{}, fail(wf+".start", err.Error())
		}
		end, err := schedule.ParseHHMM(w.End)
		if err != nil {
			return ScheduledAppBlock{}, fail(wf+".end", err.Error())
		}
		out.Blocked = append(out.Blocked, BlockedWindow{Days: days, Start: start, End: end})
	}
	return out, nil
}
