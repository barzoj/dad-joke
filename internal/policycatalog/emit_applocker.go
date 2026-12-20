package policycatalog

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/google/uuid"
)

const (
	srpExeKey                           = `Software\Policies\Microsoft\Windows\SrpV2\Exe`
	srpAppxKey                          = `Software\Policies\Microsoft\Windows\SrpV2\Appx`
	sidEveryone                         = "S-1-1-0"
	sidAllApplicationPackages           = "S-1-15-2-1"
	sidAllRestrictedApplicationPackages = "S-1-15-2-2"
)

// sha256FileHashRE matches AppLocker FileHash Data: optional 0x + 64 hex digits.
var sha256FileHashRE = regexp.MustCompile(`^(?i)(0x)?[0-9a-f]{64}$`)

func emitAppLockerBlockExe(params map[string]any) (json.RawMessage, error) {
	if err := requireOnlyKeys(params, "sid", "mode", "sha256", "publisher", "binary_name", "path", "source_file_name"); err != nil {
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
	mode, err := requireString(params, "mode")
	if err != nil {
		return nil, err
	}
	mode = strings.ToLower(mode)
	var enforcement int
	switch mode {
	case "enforce":
		enforcement = 1
	case "audit":
		enforcement = 0
	default:
		return nil, emitFail("params.mode", "mode must be audit or enforce")
	}

	hash, hasHash, err := optionalString(params, "sha256")
	if err != nil {
		return nil, err
	}
	publisher, hasPub, err := optionalString(params, "publisher")
	if err != nil {
		return nil, err
	}
	binaryName, err := optionalBinaryName(params, "params.binary_name")
	if err != nil {
		return nil, err
	}
	path, hasPath, err := optionalString(params, "path")
	if err != nil {
		return nil, err
	}
	srcName, _, err := optionalString(params, "source_file_name")
	if err != nil {
		return nil, err
	}
	if srcName == "" {
		srcName = "blocked.exe"
	}
	rule := policy.AppLockerRule{
		SHA256: hash, Publisher: publisher, BinaryName: binaryName, Path: path, SourceFileName: srcName,
	}
	if err := policy.CheckAppLockerRule(rule, "params"); err != nil {
		var pe *policy.Error
		if errors.As(err, &pe) {
			return nil, emitFail(pe.Field, pe.Msg)
		}
		return nil, emitFail("params", err.Error())
	}
	if hasHash {
		if !sha256FileHashRE.MatchString(hash) {
			return nil, emitFail("params.sha256", "invalid hash")
		}
		if !strings.HasPrefix(strings.ToLower(hash), "0x") {
			hash = "0x" + hash
		}
	}

	machine := []any{
		map[string]any{
			"key": srpExeKey, "value": "EnforcementMode", "type": "REG_DWORD",
			"data": enforcement, "op": "set",
		},
	}
	machine = append(machine, allowBaselineMachineEntries()...)
	machine = append(machine, appxBaselineMachineEntries(enforcement)...)

	if hasHash {
		id := ruleGUID("hash", sid, hash)
		machine = append(machine, map[string]any{
			"key": srpExeKey + `\` + id, "value": "Value", "type": "REG_SZ",
			"data": hashDenyXML(id, sid, hash, srcName), "op": "set",
		})
	}
	if hasPub {
		bn := policy.NormalizeBinaryName(binaryName)
		id := publisherRuleGUID(sid, publisher, bn)
		machine = append(machine, map[string]any{
			"key": srpExeKey + `\` + id, "value": "Value", "type": "REG_SZ",
			"data": publisherDenyXML(id, sid, publisher, bn), "op": "set",
		})
	}
	if hasPath {
		id := ruleGUID("path", sid, path)
		machine = append(machine, map[string]any{
			"key": srpExeKey + `\` + id, "value": "Value", "type": "REG_SZ",
			"data": pathDenyXML(id, sid, path), "op": "set",
		})
	}

	doc := emptyDoc()
	doc["machine"] = machine
	return marshalDoc(doc)
}

// emitAppLockerDisabled emits EnforcementMode=0 with the allow baseline only
// (no deny rule). Params still require sid so privileged SIDs fail closed;
// condition keys are accepted but ignored for the disabled form.
func emitAppLockerDisabled(params map[string]any) (json.RawMessage, error) {
	if err := requireOnlyKeys(params, "sid", "mode", "sha256", "publisher", "binary_name", "path", "source_file_name"); err != nil {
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
	machine := []any{
		map[string]any{
			"key": srpExeKey, "value": "EnforcementMode", "type": "REG_DWORD",
			"data": 0, "op": "set",
		},
	}
	machine = append(machine, allowBaselineMachineEntries()...)
	machine = append(machine, appxBaselineMachineEntries(0)...)
	doc := emptyDoc()
	doc["machine"] = machine
	return marshalDoc(doc)
}

// allowBaselineMachineEntries is the shared T-27 Exe allow baseline: Everyone
// Path=* plus AppContainer Path=* Allows (harmless extras for AppContainer-
// hosted EXEs). Packaged-app execution under Exe enforce additionally requires
// SrpV2\Appx rules — see appxBaselineMachineEntries (Windows Event 8027).
func allowBaselineMachineEntries() []any {
	return []any{
		map[string]any{
			"key": srpExeKey + `\` + allowBaselineGUID, "value": "Value", "type": "REG_SZ",
			"data": allowPathXML(allowBaselineGUID, sidEveryone, "Allow All"), "op": "set",
		},
		map[string]any{
			"key": srpExeKey + `\` + allowAppPackagesGUID, "value": "Value", "type": "REG_SZ",
			"data": allowPathXML(allowAppPackagesGUID, sidAllApplicationPackages, "Allow All Application Packages"), "op": "set",
		},
		map[string]any{
			"key": srpExeKey + `\` + allowRestrictedAppPackagesGUID, "value": "Value", "type": "REG_SZ",
			"data": allowPathXML(allowRestrictedAppPackagesGUID, sidAllRestrictedApplicationPackages, "Allow All Restricted Application Packages"), "op": "set",
		},
	}
}

// appxBaselineMachineEntries emits SrpV2\Appx EnforcementMode + the standard
// Everyone Allow-all-signed-packaged-apps publisher rule. Required whenever
// Exe is configured so Windows does not raise Event 8027 ("No packaged apps
// can be executed while Exe rules are being enforced and no Packaged app
// rules have been configured").
func appxBaselineMachineEntries(enforcement int) []any {
	return []any{
		map[string]any{
			"key": srpAppxKey, "value": "EnforcementMode", "type": "REG_DWORD",
			"data": enforcement, "op": "set",
		},
		map[string]any{
			"key": srpAppxKey + `\` + allowAppxPackagedGUID, "value": "Value", "type": "REG_SZ",
			"data": allowAppxPackagedXML(allowAppxPackagedGUID), "op": "set",
		},
	}
}

func allowPathXML(id, sid, name string) string {
	return `<FilePathRule Id="` + id + `" Name="` + xmlEscapeAttr(name) + `" Description="" UserOrGroupSid="` + sid + `" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>`
}

func allowAppxPackagedXML(id string) string {
	return `<FilePublisherRule Id="` + id + `" Name="Allow All signed packaged apps" Description="" UserOrGroupSid="` + sidEveryone + `" Action="Allow"><Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="0.0.0.0" HighSection="*" /></FilePublisherCondition></Conditions></FilePublisherRule>`
}

func hashDenyXML(id, sid, hash, srcName string) string {
	return `<FileHashRule Id="` + id + `" Name="Deny hash" Description="" UserOrGroupSid="` + sid + `" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA256" Data="` + hash + `" SourceFileName="` + xmlEscapeAttr(srcName) + `" SourceFileLength="1" /></FileHashCondition></Conditions></FileHashRule>`
}

func publisherDenyXML(id, sid, publisher, binaryName string) string {
	bn := policy.NormalizeBinaryName(binaryName)
	return `<FilePublisherRule Id="` + id + `" Name="Deny publisher" Description="" UserOrGroupSid="` + sid + `" Action="Deny"><Conditions><FilePublisherCondition PublisherName="` + xmlEscapeAttr(publisher) + `" ProductName="*" BinaryName="` + xmlEscapeAttr(bn) + `"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions></FilePublisherRule>`
}

// publisherRuleGUID keeps publisher-only (`BinaryName="*"`) GUIDs backward
// compatible and includes binary_name in the material when set so publisher+binary
// rules never collide with publisher-only rules for the same (sid, publisher).
func publisherRuleGUID(sid, publisher, binaryName string) string {
	bn := policy.NormalizeBinaryName(binaryName)
	if bn == "*" {
		return ruleGUID("pub", sid, publisher)
	}
	return ruleGUID("pub", sid, publisher+"\x00"+bn)
}

func pathDenyXML(id, sid, path string) string {
	return `<FilePathRule Id="` + id + `" Name="Deny path" Description="" UserOrGroupSid="` + sid + `" Action="Deny"><Conditions><FilePathCondition Path="` + xmlEscapeAttr(path) + `" /></Conditions></FilePathRule>`
}

func ruleGUID(kind, sid, material string) string {
	// Deterministic AppLocker rule Id from params (not a security hash).
	// SHA-256 → first 16 bytes with RFC 4122 version 8 (custom) + variant bits.
	sum := sha256.Sum256([]byte(kind + "\x00" + sid + "\x00" + material))
	var u uuid.UUID
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x80 // version 8
	u[8] = (u[8] & 0x3f) | 0x80
	return u.String()
}

func xmlEscapeAttr(s string) string {
	r := strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;")
	return r.Replace(s)
}
