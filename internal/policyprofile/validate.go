package policyprofile

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/store"
)

// ValidationError is a fail-closed profile rejection.
type ValidationError struct {
	Field string
	Msg   string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Field == "" {
		return e.Msg
	}
	return e.Field + ": " + e.Msg
}

func fail(field, msg string) *ValidationError {
	return &ValidationError{Field: field, Msg: msg}
}

// ValidateProfile checks a profile document against the T-30 catalog.
// Empty settings, unknown definition_id, bad params, privileged SIDs in
// params, and any raw registry "key" on a setting are rejected. Params
// with $CHILD_SID / $EXE_SHA256 are substituted with fixtures, then
// policycatalog.Emit is called (which calls policy.Validate) — no
// duplicated catalog validation.
func ValidateProfile(p *store.Profile) error {
	if p == nil {
		return fail("profile", "profile is required")
	}
	if strings.TrimSpace(p.ID) == "" {
		return fail("id", "id is required")
	}
	if len(p.Settings) == 0 {
		return fail("settings", "settings must be non-empty")
	}
	for i, s := range p.Settings {
		prefix := fmt.Sprintf("settings[%d]", i)
		if err := ValidateSetting(s); err != nil {
			var ve *ValidationError
			if asValidation(err, &ve) {
				return fail(joinField(prefix, ve.Field), ve.Msg)
			}
			return fail(prefix, err.Error())
		}
	}
	return nil
}

func asValidation(err error, target **ValidationError) bool {
	if err == nil {
		return false
	}
	if ve, ok := err.(*ValidationError); ok {
		*target = ve
		return true
	}
	return false
}

func joinField(prefix, field string) string {
	if field == "" {
		return prefix
	}
	return prefix + "." + field
}

// ValidateSetting validates one profile setting via catalog Emit after
// placeholder substitution. A raw registry "key" anywhere is rejected.
func ValidateSetting(s store.ProfileSetting) error {
	if strings.TrimSpace(s.DefinitionID) == "" {
		return fail("definition_id", "definition_id is required")
	}
	switch s.State {
	case store.ProfileSettingEnabled, store.ProfileSettingDisabled:
	default:
		return fail("state", "state must be enabled or disabled")
	}
	if err := rejectRawRegistryKey(s); err != nil {
		return err
	}
	params := substitutePlaceholders(s.Params)
	// builtin:games_evening omits rules (parent fills at assignment). Profile
	// validation injects a fixture rule so catalog Emit can still run.
	if s.DefinitionID == policycatalog.IDAppLockerBlockAppsScheduled {
		params = withFixtureScheduledRules(params)
	}
	if _, err := policycatalog.Emit(s.DefinitionID, params); err != nil {
		return mapEmitErr(err)
	}
	return nil
}

func withFixtureScheduledRules(params map[string]any) map[string]any {
	if params == nil {
		params = map[string]any{}
	}
	if rules, ok := params["rules"]; ok {
		if slice, ok := rules.([]any); ok && len(slice) > 0 {
			return params
		}
	}
	out := make(map[string]any, len(params)+1)
	for k, v := range params {
		out[k] = v
	}
	out["rules"] = []any{
		map[string]any{"sha256": FixtureExeSHA256},
	}
	return out
}

// rejectRawRegistryKey ensures a setting cannot carry a registry key.
// The typed store.ProfileSetting has no Key field; this also rejects when
// callers round-trip through JSON that smuggles a "key" property.
func rejectRawRegistryKey(s store.ProfileSetting) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return fail("setting", "encode failed")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return fail("setting", "decode failed")
	}
	if _, ok := m["key"]; ok {
		return fail("key", "raw registry key is not allowed in a profile setting")
	}
	// Also reject if params sneak a top-level registry instruction shape.
	if params, ok := m["params"].(map[string]any); ok {
		if _, ok := params["key"]; ok {
			return fail("params.key", "raw registry key is not allowed in profile params")
		}
	}
	return nil
}

func substitutePlaceholders(params map[string]any) map[string]any {
	if params == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(params))
	for k, v := range params {
		out[k] = substituteValue(v)
	}
	return out
}

func substituteValue(v any) any {
	switch t := v.(type) {
	case string:
		switch t {
		case PlaceholderChildSID:
			return FixtureChildSID
		case PlaceholderExeSHA256:
			return FixtureExeSHA256
		default:
			return t
		}
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = substituteValue(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = substituteValue(e)
		}
		return out
	default:
		return v
	}
}

func mapEmitErr(err error) error {
	if err == nil {
		return nil
	}
	if ee, ok := err.(*policycatalog.EmitError); ok {
		return fail(ee.Field, ee.Msg)
	}
	return fail("params", err.Error())
}

// ResolveParams substitutes assignment-time placeholders with concrete
// child values. Used by AC2 tests and (later) assignment. Unknown
// placeholders are left unchanged.
func ResolveParams(params map[string]any, childSID, exeSHA256 string) map[string]any {
	if params == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(params))
	for k, v := range params {
		out[k] = resolveValue(v, childSID, exeSHA256)
	}
	return out
}

func resolveValue(v any, childSID, exeSHA256 string) any {
	switch t := v.(type) {
	case string:
		switch t {
		case PlaceholderChildSID:
			return childSID
		case PlaceholderExeSHA256:
			return exeSHA256
		default:
			return t
		}
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = resolveValue(e, childSID, exeSHA256)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = resolveValue(e, childSID, exeSHA256)
		}
		return out
	default:
		return v
	}
}
