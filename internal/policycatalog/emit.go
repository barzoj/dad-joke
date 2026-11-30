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
