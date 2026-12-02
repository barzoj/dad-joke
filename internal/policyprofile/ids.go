package policyprofile

// Builtin profile ids (stable contracts).
const (
	IDSchoolHours  = "builtin:school_hours"
	IDBlockExe     = "builtin:block_exe"
	IDLockdownUI   = "builtin:lockdown_ui"
	IDGamesEvening = "builtin:games_evening"
)

// ImportRev is the seed revision for all builtin profiles in this ticket.
const ImportRev int32 = 3

// ExpectedBuiltinIDs is the exact sorted set of seeded profile ids.
var ExpectedBuiltinIDs = []string{
	IDBlockExe,
	IDGamesEvening,
	IDLockdownUI,
	IDSchoolHours,
}

// Assignment-time placeholders for params known only per child.
// Validation substitutes fixture values then calls policycatalog.Emit.
const (
	PlaceholderChildSID  = "$CHILD_SID"
	PlaceholderExeSHA256 = "$EXE_SHA256"
)

// Fixture values used only for validation / AC2 emit checks (never applied).
const (
	FixtureChildSID  = "S-1-5-21-1-2-3-1001"
	FixtureExeSHA256 = "0xabababababababababababababababababababababababababababababababab"
)
