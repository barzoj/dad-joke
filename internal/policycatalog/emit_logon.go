package policycatalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

var dayTokens = map[string]time.Weekday{
	"su": time.Sunday,
	"mo": time.Monday,
	"tu": time.Tuesday,
	"we": time.Wednesday,
	"th": time.Thursday,
	"fr": time.Friday,
	"sa": time.Saturday,
}

// emitLogonHours builds extras.logon_hours for the target machine's local
// wall-clock. Standalone SAM (and the agent apply path) interpret the 168 bits
// as local time: bit 0 = Sunday 00:00–00:59, LSB-first within each byte. The
// weekly window params map 1:1 onto those bits — no timezone conversion.
func emitLogonHours(params map[string]any) (json.RawMessage, error) {
	if err := requireOnlyKeys(params, "sid", "allowed", "warn_minutes"); err != nil {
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

	warn, err := parseLogonWarnMinutes(params)
	if err != nil {
		return nil, err
	}

	rawAllowed, ok := params["allowed"]
	if !ok || rawAllowed == nil {
		return nil, emitFail("params.allowed", "allowed is required")
	}
	allowedSlice, ok := rawAllowed.([]any)
	if !ok {
		return nil, emitFail("params.allowed", "allowed must be an array")
	}
	if len(allowedSlice) == 0 {
		return nil, emitFail("params.allowed", "allowed must contain at least one window")
	}

	mask := policy.AllDeniedHours()
	anyBit := false
	for i, item := range allowedSlice {
		field := fmt.Sprintf("params.allowed[%d]", i)
		win, ok := item.(map[string]any)
		if !ok {
			return nil, emitFail(field, "window must be an object")
		}
		for k := range win {
			switch k {
			case "days", "start_hour", "end_hour":
			default:
				return nil, emitFail(field+"."+k, "unknown param")
			}
		}
		daysRaw, ok := win["days"]
		if !ok {
			return nil, emitFail(field+".days", "days is required")
		}
		daysList, ok := daysRaw.([]any)
		if !ok || len(daysList) == 0 {
			return nil, emitFail(field+".days", "days must be a non-empty array")
		}
		start, err := asHour(win["start_hour"], field+".start_hour", 0, 23)
		if err != nil {
			return nil, err
		}
		end, err := asHour(win["end_hour"], field+".end_hour", 1, 24)
		if err != nil {
			return nil, err
		}
		if start >= end {
			return nil, emitFail(field, "start_hour must be less than end_hour (cannot form 168-bit window)")
		}
		for j, d := range daysList {
			ds, ok := d.(string)
			if !ok {
				return nil, emitFail(fmt.Sprintf("%s.days[%d]", field, j), "day must be a string")
			}
			day, ok := dayTokens[strings.ToLower(strings.TrimSpace(ds))]
			if !ok {
				return nil, emitFail(fmt.Sprintf("%s.days[%d]", field, j), "day must be su|mo|tu|we|th|fr|sa")
			}
			for h := start; h < end; h++ {
				policy.SetHourBit(mask, day, h, true)
				anyBit = true
			}
		}
	}
	if !anyBit {
		return nil, emitFail("params.allowed", "hours params cannot form 168 bits")
	}
	b64, err := policy.EncodeHoursMask(mask)
	if err != nil {
		return nil, emitFail("params.allowed", err.Error())
	}

	doc := emptyDoc()
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": sid, "hours": b64, "warn_minutes": warn},
		},
	}
	return marshalDoc(doc)
}

// emitLogonHoursDisabled emits all-allowed hours for the SID (restriction off).
// Params still require sid (+ optional allowed ignored keys are rejected).
func emitLogonHoursDisabled(params map[string]any) (json.RawMessage, error) {
	// Accept the same keys as enabled so profile params validate; allowed is optional when disabling.
	if err := requireOnlyKeys(params, "sid", "allowed", "warn_minutes"); err != nil {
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
	warn, err := parseLogonWarnMinutes(params)
	if err != nil {
		return nil, err
	}
	b64, err := policy.EncodeHoursMask(policy.AllAllowedHours())
	if err != nil {
		return nil, emitFail("hours", err.Error())
	}
	doc := emptyDoc()
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": sid, "hours": b64, "warn_minutes": warn},
		},
	}
	return marshalDoc(doc)
}

// parseLogonWarnMinutes returns catalog warn_minutes (default 10, range 0..60).
func parseLogonWarnMinutes(params map[string]any) (int, error) {
	warn := 10
	if v, ok := params["warn_minutes"]; ok && v != nil {
		n, err := asNonNegInt(v, "params.warn_minutes")
		if err != nil {
			return 0, err
		}
		if n > 60 {
			return 0, emitFail("params.warn_minutes", "must be 0..60")
		}
		warn = n
	}
	return warn, nil
}

func asHour(v any, field string, min, max int) (int, error) {
	if v == nil {
		return 0, emitFail(field, "is required")
	}
	var n int
	switch t := v.(type) {
	case float64:
		if t != float64(int(t)) {
			return 0, emitFail(field, "must be an integer hour")
		}
		n = int(t)
	case int:
		n = t
	case int32:
		n = int(t)
	case int64:
		n = int(t)
	default:
		return 0, emitFail(field, "must be an integer hour")
	}
	if n < min || n > max {
		return 0, emitFail(field, fmt.Sprintf("must be %d..%d", min, max))
	}
	return n, nil
}
