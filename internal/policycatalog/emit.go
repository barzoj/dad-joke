package policycatalog

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/barzoj/dad-joke/internal/policy"
)

// EmitError is a fail-closed param/definition rejection from Emit.
type EmitError struct {
	Field string
	Msg   string
}

func (e *EmitError) Error() string {
	if e == nil {
		return ""
	}
	if e.Field == "" {
		return e.Msg
	}
	return e.Field + ": " + e.Msg
}

func emitFail(field, msg string) *EmitError {
	return &EmitError{Field: field, Msg: msg}
}

// Emit turns definition params into a complete T-25 PolicyDocument (schema 1).
// Unknown definition_id, schema violations, privileged SIDs, and AppLocker
// safety violations fail closed. Successful output always passes policy.Validate.
func Emit(definitionID string, params map[string]any) (json.RawMessage, error) {
	if params == nil {
		params = map[string]any{}
	}
	var (
		raw json.RawMessage
		err error
	)
	switch definitionID {
	case IDLogonHours:
		raw, err = emitLogonHours(params)
	case IDAppLockerBlockExe:
		raw, err = emitAppLockerBlockExe(params)
	case IDAppLockerBlockAppsScheduled:
		raw, err = emitAppLockerBlockAppsScheduled(params)
	case IDAppLockerDailyAppQuota:
		raw, err = emitAppLockerDailyAppQuota(params)
	case IDDisableTaskMgr:
		raw, err = emitDisableTaskMgr(params)
	case IDNoControlPanel:
		raw, err = emitNoControlPanel(params)
	default:
		return nil, emitFail("definition_id", "unknown definition_id")
	}
	if err != nil {
		return nil, err
	}
	if err := policy.Validate(raw); err != nil {
		return nil, emitFail("document", err.Error())
	}
	return raw, nil
}

// EmitDisabled turns definition params into the disabled / not-restricting
// form of a T-25 fragment (ADMX delete, logon hours all-allowed, AppLocker
// audit-off baseline only). Params are validated the same as Emit so
// privileged SIDs still fail closed. Successful output passes policy.Validate.
func EmitDisabled(definitionID string, params map[string]any) (json.RawMessage, error) {
	if params == nil {
		params = map[string]any{}
	}
	var (
		raw json.RawMessage
		err error
	)
	switch definitionID {
	case IDLogonHours:
		raw, err = emitLogonHoursDisabled(params)
	case IDAppLockerBlockExe:
		raw, err = emitAppLockerDisabled(params)
	case IDAppLockerBlockAppsScheduled:
		raw, err = emitAppLockerBlockAppsScheduledDisabled(params)
	case IDAppLockerDailyAppQuota:
		raw, err = emitAppLockerDailyAppQuotaDisabled(params)
	case IDDisableTaskMgr:
		raw, err = emitUserDWORDDisabled(params, disableTaskMgrKey, disableTaskMgrValue)
	case IDNoControlPanel:
		raw, err = emitUserDWORDDisabled(params, noControlPanelKey, noControlPanelValue)
	default:
		return nil, emitFail("definition_id", "unknown definition_id")
	}
	if err != nil {
		return nil, err
	}
	if err := policy.Validate(raw); err != nil {
		return nil, emitFail("document", err.Error())
	}
	return raw, nil
}

// ValidateSHA256 checks an AppLocker-style SHA-256 file hash (optional 0x + 64 hex).
func ValidateSHA256(hash string) error {
	hash = strings.TrimSpace(hash)
	if hash == "" {
		return fmt.Errorf("sha256 is required")
	}
	if !sha256FileHashRE.MatchString(hash) {
		return fmt.Errorf("invalid hash")
	}
	return nil
}

func requireOnlyKeys(params map[string]any, allowed ...string) error {
	allow := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		allow[k] = struct{}{}
	}
	for k := range params {
		if _, ok := allow[k]; !ok {
			return emitFail("params."+k, "unknown param")
		}
	}
	return nil
}

func requireString(params map[string]any, key string) (string, error) {
	v, ok := params[key]
	if !ok || v == nil {
		return "", emitFail("params."+key, key+" is required")
	}
	s, ok := v.(string)
	if !ok {
		return "", emitFail("params."+key, key+" must be a string")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", emitFail("params."+key, key+" is required")
	}
	return s, nil
}

func optionalString(params map[string]any, key string) (string, bool, error) {
	v, ok := params[key]
	if !ok || v == nil {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, emitFail("params."+key, key+" must be a string")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false, nil
	}
	return s, true, nil
}

// optionalBinaryName keeps a provided value untrimmed so CheckBinaryName can
// reject whitespace and empty-when-provided. Omitted / nil is treated as unset.
func optionalBinaryName(params map[string]any, field string) (string, error) {
	v, ok := params["binary_name"]
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", emitFail(field, "binary_name must be a string")
	}
	if s == "" || strings.TrimSpace(s) == "" {
		return "", emitFail(field, "binary_name must not be empty")
	}
	return s, nil
}

func emptyDoc() map[string]any {
	return map[string]any{
		"schema":  1,
		"machine": []any{},
		"users":   map[string]any{},
	}
}

func marshalDoc(doc map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal document: %w", err)
	}
	return raw, nil
}
