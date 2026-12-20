package policycatalog

// Builtin definition ids (stable contracts).
const (
	IDLogonHours                  = "builtin:logon_hours"
	IDAppLockerBlockExe           = "builtin:applocker.block_exe"
	IDAppLockerBlockAppsScheduled = "builtin:applocker.block_apps_scheduled"
	IDAppLockerDailyAppQuota      = "builtin:applocker.daily_app_quota"
	IDDisableTaskMgr              = "builtin:disable_taskmgr"
	IDNoControlPanel              = "builtin:no_control_panel"
)

// ImportRev is the seed revision for all builtins in this ticket.
const ImportRev int32 = 8

// ExpectedBuiltinIDs is the exact sorted set of seeded definition ids (AC1).
var ExpectedBuiltinIDs = []string{
	IDAppLockerBlockAppsScheduled,
	IDAppLockerBlockExe,
	IDAppLockerDailyAppQuota,
	IDDisableTaskMgr,
	IDLogonHours,
	IDNoControlPanel,
}

// Fixed AppLocker allow-baseline rule GUIDs. Stable so re-emit of the same
// brick owns the same T-26/T-27 manifest entries.
//
// Everyone Path=* covers classic Win32 tokens. Windows 11 UWP / packaged shell
// hosts (StartMenuExperienceHost, SearchHost, …) run under AppContainer tokens
// that do not match Everyone; they need explicit Path=* Allows for
// ALL APPLICATION PACKAGES and ALL RESTRICTED APPLICATION PACKAGES.
const (
	allowBaselineGUID              = "00000000-0000-4000-8000-0000000000a1" // Everyone S-1-1-0
	allowAppPackagesGUID           = "00000000-0000-4000-8000-0000000000a2" // S-1-15-2-1
	allowRestrictedAppPackagesGUID = "00000000-0000-4000-8000-0000000000a3" // S-1-15-2-2
)
