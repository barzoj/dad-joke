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

func emitAppLockerDailyAppQuota(params map[string]any) (json.RawMessage, error) {
	return emitAppLockerDailyAppQuotaInner(params, false)
}

func emitAppLockerDailyAppQuotaDisabled(params map[string]any) (json.RawMessage, error) {
	return emitAppLockerDailyAppQuotaInner(params, true)
}

func emitAppLockerDailyAppQuotaInner(params map[string]any, disabled bool) (json.RawMessage, error) {
	// blocked_date / warn_date are injected by the resolver from durable quota
	// state (not parent-authored assignment params). Accept them so Resolve can
	// overlay stamps onto emit params.
	if err := requireOnlyKeys(params, "sid", "rules", "limit_minutes", "days", "warn_minutes", "blocked_date", "warn_date"); err != nil {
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
	if disabled {
		return marshalDoc(emptyDoc())
	}

	rules, err := parseRulesParam(params["rules"])
	if err != nil {
		return nil, err
	}
	if _, err := asPosInt(params["limit_minutes"], "params.limit_minutes"); err != nil {
		return nil, err
	}
	if _, err := parseOptionalDaysParam(params["days"]); err != nil {
		return nil, err
	}
	warn := 10
	if v, ok := params["warn_minutes"]; ok && v != nil {
		n, err := asNonNegInt(v, "params.warn_minutes")
		if err != nil {
			return nil, err
		}
		if n > 60 {
			return nil, emitFail("params.warn_minutes", "warn_minutes must be <= 60")
		}
		warn = n
	}

	q := policy.DailyAppQuota{
		SID:         sid,
		Rules:       rules,
		WarnMinutes: warn,
		BlockedDate: optionalDateParam(params, "blocked_date"),
		WarnDate:    optionalDateParam(params, "warn_date"),
	}
	if err := policy.CheckDailyAppQuota(q, "params"); err != nil {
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

	entry := map[string]any{
		"sid":          sid,
		"rules":        rulesOut,
		"warn_minutes": warn,
	}
	if q.BlockedDate != "" {
		entry["blocked_date"] = q.BlockedDate
	}
	if q.WarnDate != "" {
		entry["warn_date"] = q.WarnDate
	}

	doc := emptyDoc()
	doc["extras"] = map[string]any{
		"daily_app_quotas": []any{entry},
	}
	return marshalDoc(doc)
}

func optionalDateParam(params map[string]any, key string) string {
	v, ok := params[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func parseOptionalDaysParam(raw any) ([]time.Weekday, error) {
	if raw == nil {
		return nil, nil
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil, emitFail("params.days", "days must be an array")
	}
	if len(slice) == 0 {
		return nil, emitFail("params.days", "days must be a non-empty array when provided")
	}
	out := make([]time.Weekday, 0, len(slice))
	seen := map[time.Weekday]struct{}{}
	for i, d := range slice {
		ds, ok := d.(string)
		if !ok {
			return nil, emitFail(fmt.Sprintf("params.days[%d]", i), "day must be a string")
		}
		day, err := schedule.ParseDay(ds)
		if err != nil {
			return nil, emitFail(fmt.Sprintf("params.days[%d]", i), err.Error())
		}
		if _, dup := seen[day]; dup {
			return nil, emitFail(fmt.Sprintf("params.days[%d]", i), "duplicate day")
		}
		seen[day] = struct{}{}
		out = append(out, day)
	}
	return out, nil
}

func asPosInt(v any, field string) (int, error) {
	if v == nil {
		return 0, emitFail(field, "must be an integer >= 1")
	}
	n, err := asNonNegInt(v, field)
	if err != nil {
		return 0, err
	}
	if n < 1 {
		return 0, emitFail(field, "must be an integer >= 1")
	}
	return n, nil
}
