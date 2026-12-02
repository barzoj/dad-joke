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
//
// builtin:games_evening is an example blueprint only: schedule + warn, with
// rules left for the parent to supply via assignment overrides. Assigning it
// without rules is refused (Emit requires rules).
func Builtins() []store.Profile {
	return []store.Profile{
		{
			ID:          IDSchoolHours,
			Source:      store.ProfileSourceBuiltin,
			Name:        "School hours",
			Description: "Restrict logon to weekday daytime hours (Mon–Fri 08:00–20:00 local wall-clock) for a standard-user child. Saturday and Sunday are fully denied (all 48 weekend bits cleared).",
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
			ID:          IDGamesEvening,
			Source:      store.ProfileSourceBuiltin,
			Name:        "Games evening block",
			Description: "Example schedule-only blueprint: every day 20:00–08:00 local wall-clock, warn 10 minutes before start. Rules (publisher/hash/path) must be supplied at assignment via an override; assigning without rules returns 400.",
			Version:     1,
			ImportRev:   ImportRev,
			Settings: []store.ProfileSetting{
				{
					DefinitionID: policycatalog.IDAppLockerBlockAppsScheduled,
					State:        store.ProfileSettingEnabled,
					Params: map[string]any{
						"sid": PlaceholderChildSID,
						"blocked": []any{
							map[string]any{
								"days":  []any{"su", "mo", "tu", "we", "th", "fr", "sa"},
								"start": "20:00",
								"end":   "08:00",
							},
						},
						"warn_minutes": 10,
						// rules intentionally omitted — parent fills via override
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
