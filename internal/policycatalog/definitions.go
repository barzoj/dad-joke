package policycatalog

import (
	"encoding/json"

	"github.com/barzoj/dad-joke/internal/store"
)

// Builtins returns the seeded builtin PolicyDefinition rows (source=builtin).
func Builtins() []store.PolicyDefinition {
	return []store.PolicyDefinition{
		{
			ID:          IDLogonHours,
			Source:      store.PolicyDefinitionSourceBuiltin,
			Class:       store.PolicyDefinitionClassUser,
			DisplayName: "Logon hours",
			Explain:     "Restrict when a standard user may log on. Emits extras.logon_hours as a 168-bit SAM mask (local wall-clock). Privileged SIDs are refused.",
			ParamsSchema: mustJSON(map[string]any{
				"type":                 "object",
				"required":             []string{"sid", "time_zone", "allowed"},
				"additionalProperties": false,
				"properties": map[string]any{
					"sid":       map[string]any{"type": "string", "description": "Target user SID (non-privileged)"},
					"time_zone": map[string]any{"type": "string", "description": "IANA zone the weekly windows were authored in"},
					"allowed": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type":                 "object",
							"required":             []string{"days", "start_hour", "end_hour"},
							"additionalProperties": false,
							"properties": map[string]any{
								"days": map[string]any{
									"type": "array",
									"items": map[string]any{
										"type": "string",
										"enum": []string{"su", "mo", "tu", "we", "th", "fr", "sa"},
									},
									"minItems": 1,
								},
								"start_hour": map[string]any{"type": "integer", "minimum": 0, "maximum": 23},
								"end_hour":   map[string]any{"type": "integer", "minimum": 1, "maximum": 24},
							},
						},
						"minItems": 1,
					},
				},
			}),
			Emits:     []string{"extras.logon_hours"},
			ImportRev: ImportRev,
		},
		{
			ID:          IDAppLockerBlockExe,
			Source:      store.PolicyDefinitionSourceBuiltin,
			Class:       store.PolicyDefinitionClassMachine,
			DisplayName: "AppLocker block executable",
			Explain:     "Deny an executable for a standard user via AppLocker Exe (hash and/or publisher and/or non-user-writable path). Always includes the T-27 allow baseline so enforce cannot become deny-all.",
			ParamsSchema: mustJSON(map[string]any{
				"type":                 "object",
				"required":             []string{"sid", "mode"},
				"additionalProperties": false,
				"properties": map[string]any{
					"sid":  map[string]any{"type": "string"},
					"mode": map[string]any{"type": "string", "enum": []string{"audit", "enforce"}},
					"sha256": map[string]any{
						"type":        "string",
						"description": "SHA256 FileHash Data (0x + 64 hex)",
					},
					"publisher": map[string]any{
						"type":        "string",
						"description": "AppLocker PublisherName (Authenticode subject)",
					},
					"path": map[string]any{
						"type":        "string",
						"description": "Optional FilePathCondition; must not be user-writable as the only condition",
					},
					"source_file_name": map[string]any{
						"type":        "string",
						"description": "Optional SourceFileName for hash rules (default blocked.exe)",
					},
				},
			}),
			Emits:     []string{"machine"},
			ImportRev: ImportRev,
		},
		{
			ID:          IDDisableTaskMgr,
			Source:      store.PolicyDefinitionSourceBuiltin,
			Class:       store.PolicyDefinitionClassUser,
			DisplayName: "Remove Task Manager",
			Explain:     "User Administrative Template: prevent starting Task Manager (DisableTaskMgr).",
			ParamsSchema: mustJSON(map[string]any{
				"type":                 "object",
				"required":             []string{"sid"},
				"additionalProperties": false,
				"properties": map[string]any{
					"sid": map[string]any{"type": "string"},
				},
			}),
			Emits:     []string{"users"},
			ImportRev: ImportRev,
		},
		{
			ID:          IDNoControlPanel,
			Source:      store.PolicyDefinitionSourceBuiltin,
			Class:       store.PolicyDefinitionClassUser,
			DisplayName: "Prohibit Control Panel and PC settings",
			Explain:     "User Administrative Template: prohibit access to Control Panel and PC settings (NoControlPanel).",
			ParamsSchema: mustJSON(map[string]any{
				"type":                 "object",
				"required":             []string{"sid"},
				"additionalProperties": false,
				"properties": map[string]any{
					"sid": map[string]any{"type": "string"},
				},
			}),
			Emits:     []string{"users"},
			ImportRev: ImportRev,
		},
	}
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// BuiltinIDs returns the seeded definition ids in stable order.
func BuiltinIDs() []string {
	defs := Builtins()
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.ID
	}
	return out
}
