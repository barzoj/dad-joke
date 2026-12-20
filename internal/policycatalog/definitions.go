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
			Explain:     "Restrict when a standard user may log on. Weekly windows are hours in the target machine's local wall-clock time and map 1:1 onto the 168-bit SAM extras.logon_hours mask the agent applies as local time (bit 0 = Sunday 00:00–00:59, LSB-first). warn_minutes before an allowed→forbidden transition the agent shows a toast in the child's interactive session (default 10; 0 = no warning). Privileged SIDs are refused.",
			ParamsSchema: mustJSON(map[string]any{
				"type":                 "object",
				"required":             []string{"sid", "allowed"},
				"additionalProperties": false,
				"properties": map[string]any{
					"sid": map[string]any{"type": "string", "description": "Target user SID (non-privileged)"},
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
					"warn_minutes": map[string]any{
						"type":        "integer",
						"minimum":     0,
						"maximum":     60,
						"default":     10,
						"description": "Minutes before logoff (allowed→forbidden) to show a session warning (default 10; 0 = no warning)",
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
			Explain:     "Deny an executable for a standard user via AppLocker Exe (hash and/or publisher and/or non-user-writable path). Always includes the T-27 Exe allow baseline (Everyone Path=* plus AppContainer Path=* Allows) and pairs Exe with SrpV2\\Appx Everyone Allow-all-signed-packaged-apps so enforce cannot become deny-all and Windows 11 packaged shell hosts keep working (Event 8027).",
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
					"binary_name": map[string]any{
						"type":        "string",
						"description": "Optional AppLocker BinaryName for a publisher rule (default \"*\"; requires publisher)",
						"default":     "*",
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
			ID:          IDAppLockerBlockAppsScheduled,
			Source:      store.PolicyDefinitionSourceBuiltin,
			Class:       store.PolicyDefinitionClassBoth,
			DisplayName: "Scheduled AppLocker app block",
			Explain:     "Block listed executables for a standard user only during weekly local-wall-clock windows. The agent evaluates the schedule offline, applies the same AppLocker Exe path as block_exe (with the T-27 allow baseline) while active, warns in the child's session warn_minutes before start, and terminates matching processes in that session at window start. Assigning without rules is refused.",
			ParamsSchema: mustJSON(map[string]any{
				"type":                 "object",
				"required":             []string{"sid", "rules", "blocked"},
				"additionalProperties": false,
				"properties": map[string]any{
					"sid": map[string]any{"type": "string", "description": "Target user SID (non-privileged)"},
					"rules": map[string]any{
						"type":     "array",
						"minItems": 1,
						"items": map[string]any{
							"type":                 "object",
							"additionalProperties": false,
							"properties": map[string]any{
								"sha256":           map[string]any{"type": "string"},
								"publisher":        map[string]any{"type": "string"},
								"binary_name":      map[string]any{"type": "string", "description": "Optional AppLocker BinaryName (default \"*\"; requires publisher)"},
								"path":             map[string]any{"type": "string"},
								"source_file_name": map[string]any{"type": "string"},
							},
						},
					},
					"blocked": map[string]any{
						"type":     "array",
						"minItems": 1,
						"items": map[string]any{
							"type":                 "object",
							"required":             []string{"days", "start", "end"},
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
								"start": map[string]any{"type": "string", "description": "HH:MM local start (inclusive)"},
								"end":   map[string]any{"type": "string", "description": "HH:MM local end (exclusive); may be earlier than start for midnight wrap"},
							},
						},
					},
					"warn_minutes": map[string]any{
						"type":        "integer",
						"minimum":     0,
						"description": "Minutes before window start to show a session warning (default 10)",
					},
				},
			}),
			Emits:     []string{"extras.scheduled_app_blocks"},
			ImportRev: ImportRev,
		},
		{
			ID:          IDAppLockerDailyAppQuota,
			Source:      store.PolicyDefinitionSourceBuiltin,
			Class:       store.PolicyDefinitionClassBoth,
			DisplayName: "Daily AppLocker app quota",
			Explain:     "Limit foreground time for listed executables to limit_minutes per machine-local calendar day. The server accounts fg_seconds only, stamps blocked_date / warn_date into the compiled extras.daily_app_quotas entry, and the agent enforces the stamp offline. Optional days filter (su–sa); warn_minutes before exhaustion shows a one-time session warning (default 10; 0 = off). Coexists with block_exe and block_apps_scheduled on the same SID.",
			ParamsSchema: mustJSON(map[string]any{
				"type":                 "object",
				"required":             []string{"sid", "rules", "limit_minutes"},
				"additionalProperties": false,
				"properties": map[string]any{
					"sid": map[string]any{"type": "string", "description": "Target user SID (non-privileged)"},
					"rules": map[string]any{
						"type":     "array",
						"minItems": 1,
						"items": map[string]any{
							"type":                 "object",
							"additionalProperties": false,
							"properties": map[string]any{
								"sha256":           map[string]any{"type": "string"},
								"publisher":        map[string]any{"type": "string"},
								"binary_name":      map[string]any{"type": "string", "description": "Optional AppLocker BinaryName (default \"*\"; requires publisher)"},
								"path":             map[string]any{"type": "string"},
								"source_file_name": map[string]any{"type": "string"},
							},
						},
					},
					"limit_minutes": map[string]any{
						"type":        "integer",
						"minimum":     1,
						"description": "Daily foreground minutes shared across matching rules",
					},
					"days": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "string",
							"enum": []string{"su", "mo", "tu", "we", "th", "fr", "sa"},
						},
						"minItems":    1,
						"description": "Optional day-of-week filter; omitted means every day",
					},
					"warn_minutes": map[string]any{
						"type":        "integer",
						"minimum":     0,
						"maximum":     60,
						"default":     10,
						"description": "Minutes before exhaustion to warn once (default 10; 0 = off)",
					},
				},
			}),
			Emits:     []string{"extras.daily_app_quotas"},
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
