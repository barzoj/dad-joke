package policycatalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/schedule"
)

func emitAppLockerBlockAppsScheduled(params map[string]any) (json.RawMessage, error) {
	if err := requireOnlyKeys(params, "sid", "rules", "blocked", "warn_minutes"); err != nil {
		return nil, err
	}
	sid, err := requireString(params, "sid")
	if err != nil {
		return nil, err
	}
	if err := policy.CheckSID(sid, "params.sid"); err != nil {
		var pe *policy.Error
		if errors.As(err, &pe) {
			return nil, emitFail("params.sid", pe.Msg)
		}
		return nil, emitFail("params.sid", err.Error())
	}

	rules, err := parseRulesParam(params["rules"])
	if err != nil {
		return nil, err
	}
	blocked, err := parseBlockedParam(params["blocked"])
	if err != nil {
		return nil, err
	}
	warn := 10
	if v, ok := params["warn_minutes"]; ok && v != nil {
		n, err := asNonNegInt(v, "params.warn_minutes")
		if err != nil {
			return nil, err
		}
		warn = n
	}

	block := policy.ScheduledAppBlock{
		SID:         sid,
		Rules:       rules,
		Blocked:     blocked,
		WarnMinutes: warn,
	}
	if err := policy.CheckScheduledAppBlock(block, "params"); err != nil {
		var pe *policy.Error
		if errors.As(err, &pe) {
			return nil, emitFail(pe.Field, pe.Msg)
		}
		return nil, emitFail("params", err.Error())
	}

	rulesOut := make([]any, 0, len(rules))
	for _, r := range rules {
		m := map[string]any{}
		if r.SHA256 != "" {
			hash := r.SHA256
			if !strings.HasPrefix(strings.ToLower(hash), "0x") {
				hash = "0x" + hash
			}
			m["sha256"] = hash
		}
		if r.Publisher != "" {
			m["publisher"] = r.Publisher
		}
		if bn := strings.TrimSpace(r.BinaryName); bn != "" {
			m["binary_name"] = bn
		}
		if r.Path != "" {
			m["path"] = r.Path
		}
		if r.SourceFileName != "" {
			m["source_file_name"] = r.SourceFileName
		}
		rulesOut = append(rulesOut, m)
	}
	blockedOut := make([]any, 0, len(blocked))
	for _, w := range blocked {
		days := make([]any, 0, len(w.Days))
		for _, d := range w.Days {
			days = append(days, schedule.DayToken(d))
		}
		blockedOut = append(blockedOut, map[string]any{
			"days":  days,
			"start": schedule.FormatHHMM(w.Start),
			"end":   schedule.FormatHHMM(w.End),
		})
	}

	doc := emptyDoc()
	doc["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid":          sid,
				"rules":        rulesOut,
				"blocked":      blockedOut,
				"warn_minutes": warn,
			},
		},
	}
	return marshalDoc(doc)
}

func emitAppLockerBlockAppsScheduledDisabled(params map[string]any) (json.RawMessage, error) {
	// Disabled form writes nothing restrictive. Still validate sid so
	// privileged SIDs fail closed; rules/blocked may be omitted.
	if err := requireOnlyKeys(params, "sid", "rules", "blocked", "warn_minutes"); err != nil {
		return nil, err
	}
	sid, err := requireString(params, "sid")
	if err != nil {
		return nil, err
	}
	if err := policy.CheckSID(sid, "params.sid"); err != nil {
		var pe *policy.Error
		if errors.As(err, &pe) {
			return nil, emitFail("params.sid", pe.Msg)
		}
		return nil, emitFail("params.sid", err.Error())
	}
	return marshalDoc(emptyDoc())
}

func parseRulesParam(raw any) ([]policy.AppLockerRule, error) {
	if raw == nil {
		return nil, emitFail("params.rules", "rules is required")
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil, emitFail("params.rules", "rules must be an array")
	}
	if len(slice) == 0 {
		return nil, emitFail("params.rules", "rules must contain at least one AppLocker condition set")
	}
	out := make([]policy.AppLockerRule, 0, len(slice))
	for i, item := range slice {
		field := fmt.Sprintf("params.rules[%d]", i)
		m, ok := item.(map[string]any)
		if !ok {
			return nil, emitFail(field, "rule must be an object")
		}
		for k := range m {
			switch k {
			case "sha256", "publisher", "binary_name", "path", "source_file_name":
			default:
				return nil, emitFail(field+"."+k, "unknown param")
			}
		}
		r := policy.AppLockerRule{}
		if v, ok, err := optionalString(m, "sha256"); err != nil {
			return nil, err
		} else if ok {
			r.SHA256 = v
		}
		if v, ok, err := optionalString(m, "publisher"); err != nil {
			return nil, err
		} else if ok {
			r.Publisher = v
		}
		if bn, err := optionalBinaryName(m, field+".binary_name"); err != nil {
			return nil, err
		} else {
			r.BinaryName = bn
		}
		if v, ok, err := optionalString(m, "path"); err != nil {
			return nil, err
		} else if ok {
			r.Path = v
		}
		if v, ok, err := optionalString(m, "source_file_name"); err != nil {
			return nil, err
		} else if ok {
			r.SourceFileName = v
		}
		out = append(out, r)
	}
	return out, nil
}

func parseBlockedParam(raw any) ([]policy.BlockedWindow, error) {
	if raw == nil {
		return nil, emitFail("params.blocked", "blocked is required")
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil, emitFail("params.blocked", "blocked must be an array")
	}
	if len(slice) == 0 {
		return nil, emitFail("params.blocked", "blocked must contain at least one window")
	}
	out := make([]policy.BlockedWindow, 0, len(slice))
	for i, item := range slice {
		field := fmt.Sprintf("params.blocked[%d]", i)
		m, ok := item.(map[string]any)
		if !ok {
			return nil, emitFail(field, "window must be an object")
		}
		for k := range m {
			switch k {
			case "days", "start", "end":
			default:
				return nil, emitFail(field+"."+k, "unknown param")
			}
		}
		daysRaw, ok := m["days"]
		if !ok {
			return nil, emitFail(field+".days", "days is required")
		}
		daysList, ok := daysRaw.([]any)
		if !ok || len(daysList) == 0 {
			return nil, emitFail(field+".days", "days must be a non-empty array")
		}
		days := make([]time.Weekday, 0, len(daysList))
		seen := map[time.Weekday]struct{}{}
		for j, d := range daysList {
			ds, ok := d.(string)
			if !ok {
				return nil, emitFail(fmt.Sprintf("%s.days[%d]", field, j), "day must be a string")
			}
			day, err := schedule.ParseDay(ds)
			if err != nil {
				return nil, emitFail(fmt.Sprintf("%s.days[%d]", field, j), err.Error())
			}
			if _, dup := seen[day]; dup {
				return nil, emitFail(fmt.Sprintf("%s.days[%d]", field, j), "duplicate day")
			}
			seen[day] = struct{}{}
			days = append(days, day)
		}
		startStr, err := requireString(map[string]any{"start": m["start"]}, "start")
		if err != nil {
			return nil, emitFail(field+".start", "start is required")
		}
		endStr, err := requireString(map[string]any{"end": m["end"]}, "end")
		if err != nil {
			return nil, emitFail(field+".end", "end is required")
		}
		start, err := schedule.ParseHHMM(startStr)
		if err != nil {
			return nil, emitFail(field+".start", err.Error())
		}
		end, err := schedule.ParseHHMM(endStr)
		if err != nil {
			return nil, emitFail(field+".end", err.Error())
		}
		out = append(out, policy.BlockedWindow{Days: days, Start: start, End: end})
	}
	return out, nil
}

func asNonNegInt(v any, field string) (int, error) {
	switch n := v.(type) {
	case int:
		if n < 0 {
			return 0, emitFail(field, "must be >= 0")
		}
		return n, nil
	case int32:
		if n < 0 {
			return 0, emitFail(field, "must be >= 0")
		}
		return int(n), nil
	case int64:
		if n < 0 {
			return 0, emitFail(field, "must be >= 0")
		}
		return int(n), nil
	case float64:
		if n != float64(int(n)) || n < 0 {
			return 0, emitFail(field, "must be an integer >= 0")
		}
		return int(n), nil
	default:
		return 0, emitFail(field, "must be an integer")
	}
}
