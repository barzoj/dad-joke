package policycatalog

import (
	"encoding/json"
	"errors"

	"github.com/barzoj/dad-joke/internal/policy"
)

// DisableTaskMgr Administrative Template (CtrlAltDel.admx / Policy CSP).
// Registry Key Name: Software\Microsoft\Windows\CurrentVersion\Policies\System
// Registry Value Name: DisableTaskMgr
// Enabled value: REG_DWORD 1 (classic ADM VALUEON / GPO editor).
// Source: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-ctrlaltdel
const (
	disableTaskMgrKey   = `Software\Microsoft\Windows\CurrentVersion\Policies\System`
	disableTaskMgrValue = "DisableTaskMgr"
	disableTaskMgrData  = 1
)

// NoControlPanel Administrative Template (ControlPanel.admx / Policy CSP).
// Registry Key Name: Software\Microsoft\Windows\CurrentVersion\Policies\Explorer
// Registry Value Name: NoControlPanel
// Enabled value: REG_DWORD 1 (GPO editor / ADMX-backed enable).
// Source: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-controlpanel
const (
	noControlPanelKey   = `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
	noControlPanelValue = "NoControlPanel"
	noControlPanelData  = 1
)

func emitDisableTaskMgr(params map[string]any) (json.RawMessage, error) {
	return emitUserDWORD(params, disableTaskMgrKey, disableTaskMgrValue, disableTaskMgrData)
}

func emitNoControlPanel(params map[string]any) (json.RawMessage, error) {
	return emitUserDWORD(params, noControlPanelKey, noControlPanelValue, noControlPanelData)
}

func emitUserDWORD(params map[string]any, key, value string, data int) (json.RawMessage, error) {
	if err := requireOnlyKeys(params, "sid"); err != nil {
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
	doc := emptyDoc()
	doc["users"] = map[string]any{
		sid: []any{
			map[string]any{
				"key": key, "value": value, "type": "REG_DWORD", "data": data, "op": "set",
			},
		},
	}
	return marshalDoc(doc)
}

// emitUserDWORDDisabled emits a delete of the ADMX value (GPO Disabled).
func emitUserDWORDDisabled(params map[string]any, key, value string) (json.RawMessage, error) {
	if err := requireOnlyKeys(params, "sid"); err != nil {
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
	doc := emptyDoc()
	doc["users"] = map[string]any{
		sid: []any{
			map[string]any{
				"key": key, "value": value, "type": "REG_DWORD", "op": "delete",
			},
		},
	}
	return marshalDoc(doc)
}
