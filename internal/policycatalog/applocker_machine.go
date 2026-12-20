package policycatalog

import (
	"strconv"
	"strings"

	"github.com/barzoj/dad-joke/internal/policy"
)

// AppxBaselineRegistryEntries emits SrpV2\Appx EnforcementMode + the Everyone
// signed-packaged Allow. Used when an older Exe-only document is applied so
// Windows Event 8027 does not block packaged apps.
func AppxBaselineRegistryEntries(enforcement int) ([]policy.RegistryEntry, error) {
	doc := emptyDoc()
	doc["machine"] = appxBaselineMachineEntries(enforcement)
	raw, err := marshalDoc(doc)
	if err != nil {
		return nil, err
	}
	decoded, err := policy.Decode(raw)
	if err != nil {
		return nil, err
	}
	return decoded.Machine, nil
}

// AppLockerEnforceMachineEntries builds the same SrpV2 Exe+Appx machine[]
// entries that builtin:applocker.block_exe emit produces (Exe EnforcementMode=1,
// T-27 Exe allow baseline, SrpV2\Appx Everyone signed-packaged Allow, one Exe
// deny rule per condition). Used by the agent when a scheduled app block
// window or a daily app quota blocked_date is active.
func AppLockerEnforceMachineEntries(sid string, rules []policy.AppLockerRule) ([]policy.RegistryEntry, error) {
	if err := policy.CheckSID(sid, "sid"); err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, emitFail("rules", "rules must contain at least one AppLocker condition set")
	}
	for i, r := range rules {
		if err := policy.CheckAppLockerRule(r, "rules["+strconv.Itoa(i)+"]"); err != nil {
			return nil, err
		}
	}

	machine := []any{
		map[string]any{
			"key": srpExeKey, "value": "EnforcementMode", "type": "REG_DWORD",
			"data": 1, "op": "set",
		},
	}
	machine = append(machine, allowBaselineMachineEntries()...)
	machine = append(machine, appxBaselineMachineEntries(1)...)
	for _, r := range rules {
		hash := strings.TrimSpace(r.SHA256)
		pub := strings.TrimSpace(r.Publisher)
		path := strings.TrimSpace(r.Path)
		srcName := strings.TrimSpace(r.SourceFileName)
		if srcName == "" {
			srcName = "blocked.exe"
		}
		if hash != "" {
			if !strings.HasPrefix(strings.ToLower(hash), "0x") {
				hash = "0x" + hash
			}
			id := ruleGUID("hash", sid, hash)
			machine = append(machine, map[string]any{
				"key": srpExeKey + `\` + id, "value": "Value", "type": "REG_SZ",
				"data": hashDenyXML(id, sid, hash, srcName), "op": "set",
			})
		}
		if pub != "" {
			bn := policy.NormalizeBinaryName(r.BinaryName)
			id := publisherRuleGUID(sid, pub, bn)
			machine = append(machine, map[string]any{
				"key": srpExeKey + `\` + id, "value": "Value", "type": "REG_SZ",
				"data": publisherDenyXML(id, sid, pub, bn), "op": "set",
			})
		}
		if path != "" {
			id := ruleGUID("path", sid, path)
			machine = append(machine, map[string]any{
				"key": srpExeKey + `\` + id, "value": "Value", "type": "REG_SZ",
				"data": pathDenyXML(id, sid, path), "op": "set",
			})
		}
	}

	doc := emptyDoc()
	doc["machine"] = machine
	raw, err := marshalDoc(doc)
	if err != nil {
		return nil, err
	}
	decoded, err := policy.Decode(raw)
	if err != nil {
		return nil, err
	}
	return decoded.Machine, nil
}
