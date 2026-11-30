package policyprofile

import (
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/store"
)

// Builtins returns the seeded builtin Profile rows (source=builtin).
//
// Child-specific params use assignment-time placeholders ($CHILD_SID,
// $EXE_SHA256). Validation substitutes fixtures and calls catalog Emit.
// At assignment (later ticket) ResolveParams replaces them with the
// child's real SID/hash. No schedule, quota, plugin, or trainer fields.
func Builtins() []store.Profile {
	return []store.Profile{
		{
			ID:          IDSchoolHours,
			Source:      store.ProfileSourceBuiltin,
			Name:        "School hours",
			Description: "Restrict logon to weekday daytime hours (Mon–Fri 08:00–20:00 local wall-clock) for a standard-user child.",
			Version:     1,
			ImportRev:   ImportRev,
			Settings: []store.ProfileSetting{
				{
					DefinitionID: policycatalog.IDLogonHours,
					State:        store.ProfileSettingEnabled,
					Params: map[string]any{
						"sid": PlaceholderChildSID,
						"allowed": []any{
							map[string]any{
								"days":       []any{"mo", "tu", "we", "th", "fr"},
								"start_hour": 8,
								"end_hour":   20,
							},
						},
					},
				},
			},
		},
		{
			ID:          IDBlockExe,
			Source:      store.ProfileSourceBuiltin,
			Name:        "Block executable",
			Description: "AppLocker Exe deny of one executable (by SHA-256) for a standard-user child, with the T-27 allow baseline.",
			Version:     1,
			ImportRev:   ImportRev,
			Settings: []store.ProfileSetting{
				{
					DefinitionID: policycatalog.IDAppLockerBlockExe,
					State:        store.ProfileSettingEnabled,
					Params: map[string]any{
						"sid":    PlaceholderChildSID,
						"mode":   "enforce",
						"sha256": PlaceholderExeSHA256,
					},
				},
			},
		},
		{
			ID:          IDLockdownUI,
			Source:      store.ProfileSourceBuiltin,
			Name:        "Lock down UI",
			Description: "Remove Task Manager and prohibit Control Panel / PC settings for a standard-user child.",
			Version:     1,
			ImportRev:   ImportRev,
			Settings: []store.ProfileSetting{
				{
					DefinitionID: policycatalog.IDDisableTaskMgr,
					State:        store.ProfileSettingEnabled,
					Params:       map[string]any{"sid": PlaceholderChildSID},
				},
				{
					DefinitionID: policycatalog.IDNoControlPanel,
					State:        store.ProfileSettingEnabled,
					Params:       map[string]any{"sid": PlaceholderChildSID},
				},
			},
		},
		{
			ID:          IDGamesBlocked,
			Source:      store.ProfileSourceBuiltin,
			Name:        "Games blocked",
			Description: "AppLocker Exe deny for executables under %PROGRAMFILES%\\Games for a standard-user child (path condition + allow baseline).",
			Version:     1,
			ImportRev:   ImportRev,
			Settings: []store.ProfileSetting{
				{
					DefinitionID: policycatalog.IDAppLockerBlockExe,
					State:        store.ProfileSettingEnabled,
					Params: map[string]any{
						"sid":  PlaceholderChildSID,
						"mode": "enforce",
						"path": `%PROGRAMFILES%\Games\*`,
					},
				},
			},
		},
	}
}

// BuiltinIDs returns the seeded profile ids in stable Builtins() order.
func BuiltinIDs() []string {
	defs := Builtins()
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.ID
	}
	return out
}
