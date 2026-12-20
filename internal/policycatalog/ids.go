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
const ImportRev int32 = 9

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
// Exe: Everyone Path=* covers classic Win32. AppContainer Path=* Allows
// (S-1-15-2-1 / S-1-15-2-2) remain harmless extras for AppContainer-hosted
// EXEs. Appx: Windows 11 Event 8027 blocks all packaged apps (including
// StartMenuExperienceHost) when Exe is enforced and no Packaged app rules
// are configured — so emit always pairs Exe with an Everyone signed-packaged
// Allow under SrpV2\Appx.
const (
	allowBaselineGUID              = "00000000-0000-4000-8000-0000000000a1" // Exe Everyone S-1-1-0
	allowAppPackagesGUID           = "00000000-0000-4000-8000-0000000000a2" // Exe S-1-15-2-1
	allowRestrictedAppPackagesGUID = "00000000-0000-4000-8000-0000000000a3" // Exe S-1-15-2-2
	allowAppxPackagedGUID          = "00000000-0000-4000-8000-0000000000b1" // Appx Everyone signed apps
)
