package policycatalog_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policyapply"
	"github.com/barzoj/dad-joke/internal/policycatalog"
)

const childSID = "S-1-5-21-1-2-3-1001"

func TestEmit_ValidEachBuiltin_PassesT25(t *testing.T) {
	t.Parallel()
	validHash := "0x" + strings.Repeat("ab", 32)
	cases := []struct {
		name   string
		id     string
		params map[string]any
	}{
		{
			name: "logon_hours",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"sid": childSID,
				"allowed": []any{
					map[string]any{"days": []any{"mo", "tu", "we", "th", "fr"}, "start_hour": 8, "end_hour": 20},
				},
			},
		},
		{
			name: "applocker_hash_enforce",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "sha256": validHash,
			},
		},
		{
			name: "applocker_publisher_audit",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "audit",
				"publisher": "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US",
			},
		},
		{
			name: "applocker_safe_path",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce",
				"path": `%PROGRAMFILES%\Games\cheat.exe`,
			},
		},
		{
			name:   "disable_taskmgr",
			id:     policycatalog.IDDisableTaskMgr,
			params: map[string]any{"sid": childSID},
		},
		{
			name:   "no_control_panel",
			id:     policycatalog.IDNoControlPanel,
			params: map[string]any{"sid": childSID},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := policycatalog.Emit(tc.id, tc.params)
			if err != nil {
				t.Fatalf("emit: %v", err)
			}
			if err := policy.Validate(raw); err != nil {
				t.Fatalf("T-25 validate: %v\n%s", err, raw)
			}
		})
	}
}

func TestEmit_RejectionTable_AC4(t *testing.T) {
	t.Parallel()
	validHash := "0x" + strings.Repeat("cd", 32)
	cases := []struct {
		name   string
		id     string
		params map[string]any
		want   string // substring in error
	}{
		// missing SID
		{
			name: "logon_hours_missing_sid",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"allowed": []any{map[string]any{"days": []any{"mo"}, "start_hour": 8, "end_hour": 9}},
			},
			want: "sid",
		},
		{
			name:   "disable_taskmgr_missing_sid",
			id:     policycatalog.IDDisableTaskMgr,
			params: map[string]any{},
			want:   "sid",
		},
		{
			name:   "no_control_panel_missing_sid",
			id:     policycatalog.IDNoControlPanel,
			params: map[string]any{},
			want:   "sid",
		},
		{
			name: "applocker_missing_sid",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"mode": "enforce", "sha256": validHash,
			},
			want: "sid",
		},
		// privileged SIDs (each its own row)
		{
			name:   "privileged_SYSTEM",
			id:     policycatalog.IDDisableTaskMgr,
			params: map[string]any{"sid": "S-1-5-18"},
			want:   "privileged",
		},
		{
			name:   "privileged_LocalService",
			id:     policycatalog.IDDisableTaskMgr,
			params: map[string]any{"sid": "S-1-5-19"},
			want:   "privileged",
		},
		{
			name:   "privileged_NetworkService",
			id:     policycatalog.IDNoControlPanel,
			params: map[string]any{"sid": "S-1-5-20"},
			want:   "privileged",
		},
		{
			name: "privileged_Administrators",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"sid":     "S-1-5-32-544",
				"allowed": []any{map[string]any{"days": []any{"mo"}, "start_hour": 8, "end_hour": 9}},
			},
			want: "privileged",
		},
		{
			name: "privileged_RID500",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": "S-1-5-21-1-2-3-500", "mode": "enforce", "sha256": validHash,
			},
			want: "RID-500",
		},
		{
			name:   "malformed_sid",
			id:     policycatalog.IDDisableTaskMgr,
			params: map[string]any{"sid": "not-a-sid"},
			want:   "invalid",
		},
		// invalid hash
		{
			name: "applocker_empty_hash",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "sha256": "",
			},
			want: "at least one",
		},
		{
			name: "applocker_invalid_hash_short",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "sha256": "0xDEAD",
			},
			want: "invalid hash",
		},
		{
			name: "applocker_invalid_hash_non_hex",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "sha256": "0x" + strings.Repeat("zz", 32),
			},
			want: "invalid hash",
		},
		// user-writable path as only condition
		{
			name: "applocker_localappdata_only",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce",
				"path": `%LOCALAPPDATA%\Games\cheat.exe`,
			},
			want: "user-writable",
		},
		{
			name: "applocker_appdata_only",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce",
				"path": `%APPDATA%\Games\cheat.exe`,
			},
			want: "user-writable",
		},
		{
			name: "applocker_localappdata_mixed_case",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce",
				"path": `%LocalAppData%\Games\cheat.exe`,
			},
			want: "user-writable",
		},
		{
			name: "applocker_localappdata_forward_slashes",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce",
				"path": `%LOCALAPPDATA%/Games/cheat.exe`,
			},
			want: "user-writable",
		},
		{
			name: "applocker_temp_only",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce",
				"path": `%TEMP%\x.exe`,
			},
			want: "user-writable",
		},
		{
			name: "applocker_userprofile_only",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "audit",
				"path": `%USERPROFILE%\Downloads\a.exe`,
			},
			want: "user-writable",
		},
		// hours that cannot form 168 bits
		{
			name: "logon_hours_empty_allowed",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"sid": childSID, "allowed": []any{},
			},
			want: "allowed",
		},
		{
			name: "logon_hours_start_ge_end",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"sid":     childSID,
				"allowed": []any{map[string]any{"days": []any{"mo"}, "start_hour": 10, "end_hour": 10}},
			},
			want: "168",
		},
		{
			name: "logon_hours_invalid_day",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"sid":     childSID,
				"allowed": []any{map[string]any{"days": []any{"monday"}, "start_hour": 8, "end_hour": 9}},
			},
			want: "day",
		},
		{
			name: "logon_hours_unknown_time_zone_param",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"sid": childSID, "time_zone": "America/New_York",
				"allowed": []any{map[string]any{"days": []any{"mo"}, "start_hour": 8, "end_hour": 9}},
			},
			want: "unknown param",
		},
		// extra unknown params
		{
			name: "logon_hours_extra_param",
			id:   policycatalog.IDLogonHours,
			params: map[string]any{
				"sid": childSID, "extra": true,
				"allowed": []any{map[string]any{"days": []any{"mo"}, "start_hour": 8, "end_hour": 9}},
			},
			want: "unknown param",
		},
		{
			name:   "disable_taskmgr_extra_param",
			id:     policycatalog.IDDisableTaskMgr,
			params: map[string]any{"sid": childSID, "enabled": true},
			want:   "unknown param",
		},
		{
			name: "applocker_extra_param",
			id:   policycatalog.IDAppLockerBlockExe,
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "sha256": validHash, "foo": 1,
			},
			want: "unknown param",
		},
		{
			name:   "unknown_definition",
			id:     "builtin:does_not_exist",
			params: map[string]any{"sid": childSID},
			want:   "unknown definition_id",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := policycatalog.Emit(tc.id, tc.params)
			if err == nil {
				t.Fatal("want error")
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestEmit_AppLocker_IncludesAllowBaseline(t *testing.T) {
	t.Parallel()
	validHash := "0x" + strings.Repeat("11", 32)
	raw, err := policycatalog.Emit(policycatalog.IDAppLockerBlockExe, map[string]any{
		"sid": childSID, "mode": "enforce", "sha256": validHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Validate(raw); err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := policyapply.ExtractExePolicy(doc.Machine)
	if err != nil {
		t.Fatal(err)
	}
	if err := policyapply.ValidateExePolicy(exe); err != nil {
		t.Fatalf("ValidateExePolicy: %v", err)
	}
	if !policyapply.HasAllowBaseline(exe) {
		t.Fatal("missing allow baseline")
	}
	foundDeny := false
	foundEveryone := false
	foundAppPackages := false
	foundRestricted := false
	for _, r := range exe.Rules {
		if strings.Contains(r.XML, `Action="Deny"`) && strings.Contains(r.XML, childSID) {
			foundDeny = true
		}
		if strings.Contains(r.XML, `Action="Allow"`) && strings.Contains(r.XML, `Path="*"`) {
			switch {
			case strings.Contains(r.XML, `UserOrGroupSid="S-1-1-0"`):
				foundEveryone = true
			case strings.Contains(r.XML, `UserOrGroupSid="S-1-15-2-1"`):
				foundAppPackages = true
			case strings.Contains(r.XML, `UserOrGroupSid="S-1-15-2-2"`):
				foundRestricted = true
			}
		}
	}
	if !foundDeny {
		t.Fatal("missing SID-scoped deny")
	}
	if !foundEveryone || !foundAppPackages || !foundRestricted {
		t.Fatalf("missing T-27 allow baseline SIDs: everyone=%v appPackages=%v restricted=%v",
			foundEveryone, foundAppPackages, foundRestricted)
	}
	s := string(raw)
	for _, id := range []string{allowBaselineGUIDLiteral, allowAppPackagesGUIDLiteral, allowRestrictedAppPackagesGUIDLiteral, allowAppxPackagedGUIDLiteral} {
		if !strings.Contains(s, id) {
			t.Fatalf("allow baseline GUID %s missing from document", id)
		}
	}
	appx, err := policyapply.ExtractAppxPolicy(doc.Machine)
	if err != nil {
		t.Fatal(err)
	}
	if err := policyapply.ValidateAppxPolicy(appx); err != nil {
		t.Fatalf("ValidateAppxPolicy: %v", err)
	}
	if err := policyapply.ValidateAppLockerPair(exe, appx); err != nil {
		t.Fatalf("ValidateAppLockerPair: %v", err)
	}
	if !strings.Contains(s, `SrpV2\\Appx`) || !strings.Contains(s, `PublisherName=\"*\"`) {
		t.Fatal("emit must include SrpV2\\Appx Everyone signed-packaged Allow")
	}
}

func TestEmit_AppLocker_DisabledIncludesAppContainerAllows(t *testing.T) {
	t.Parallel()
	raw, err := policycatalog.EmitDisabled(policycatalog.IDAppLockerBlockExe, map[string]any{
		"sid": childSID,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := policyapply.ExtractExePolicy(doc.Machine)
	if err != nil {
		t.Fatal(err)
	}
	if exe.Mode != "AuditOnly" {
		t.Fatalf("disabled emit EnforcementMode want AuditOnly, got %q", exe.Mode)
	}
	s := string(raw)
	for _, id := range []string{allowBaselineGUIDLiteral, allowAppPackagesGUIDLiteral, allowRestrictedAppPackagesGUIDLiteral, allowAppxPackagedGUIDLiteral} {
		if !strings.Contains(s, id) {
			t.Fatalf("disabled emit missing allow GUID %s", id)
		}
	}
	if !strings.Contains(s, `S-1-15-2-1`) || !strings.Contains(s, `S-1-15-2-2`) {
		t.Fatal("disabled emit must keep AppContainer Path=* Allows")
	}
	if !strings.Contains(s, `SrpV2\\Appx`) {
		t.Fatal("disabled emit must keep SrpV2\\Appx baseline")
	}
	if err := policyapply.ValidateExePolicy(exe); err != nil {
		t.Fatalf("ValidateExePolicy: %v", err)
	}
}

func TestAppLockerEnforceMachineEntries_IncludesAppContainerAllows(t *testing.T) {
	t.Parallel()
	validHash := "0x" + strings.Repeat("22", 32)
	ents, err := policycatalog.AppLockerEnforceMachineEntries(childSID, []policy.AppLockerRule{{
		SHA256: validHash, SourceFileName: "probe.exe",
	}})
	if err != nil {
		t.Fatal(err)
	}
	exe, appx, err := policyapply.ExtractAppLockerPolicies(ents)
	if err != nil {
		t.Fatal(err)
	}
	if err := policyapply.ValidateExePolicy(exe); err != nil {
		t.Fatalf("ValidateExePolicy: %v", err)
	}
	if err := policyapply.ValidateAppLockerPair(exe, appx); err != nil {
		t.Fatalf("ValidateAppLockerPair: %v", err)
	}
	ids := map[string]bool{}
	for _, r := range exe.Rules {
		ids[strings.ToLower(r.ID)] = true
	}
	for _, id := range []string{allowBaselineGUIDLiteral, allowAppPackagesGUIDLiteral, allowRestrictedAppPackagesGUIDLiteral} {
		if !ids[id] {
			t.Fatalf("AppLockerEnforceMachineEntries missing baseline GUID %s; got %#v", id, ids)
		}
	}
	foundApp := false
	foundRest := false
	for _, r := range exe.Rules {
		if !strings.Contains(r.XML, `Action="Allow"`) {
			continue
		}
		if strings.Contains(r.XML, `S-1-15-2-1`) {
			foundApp = true
		}
		if strings.Contains(r.XML, `S-1-15-2-2`) {
			foundRest = true
		}
	}
	if !foundApp || !foundRest {
		t.Fatalf("AppContainer allows missing: app=%v restricted=%v", foundApp, foundRest)
	}
	foundAppx := false
	for _, r := range appx.Rules {
		if strings.EqualFold(r.ID, allowAppxPackagedGUIDLiteral) {
			foundAppx = true
		}
	}
	if !foundAppx || appx.Mode != "Enabled" {
		t.Fatalf("AppLockerEnforceMachineEntries missing Appx baseline; mode=%q rules=%#v", appx.Mode, appx.Rules)
	}
}

const (
	allowBaselineGUIDLiteral              = "00000000-0000-4000-8000-0000000000a1"
	allowAppPackagesGUIDLiteral           = "00000000-0000-4000-8000-0000000000a2"
	allowRestrictedAppPackagesGUIDLiteral = "00000000-0000-4000-8000-0000000000a3"
	allowAppxPackagedGUIDLiteral          = "00000000-0000-4000-8000-0000000000b1"
)

func TestEmit_AppLocker_PathOnlyLocalAppDataRejected(t *testing.T) {
	t.Parallel()
	_, err := policycatalog.Emit(policycatalog.IDAppLockerBlockExe, map[string]any{
		"sid": childSID, "mode": "enforce",
		"path": `%LOCALAPPDATA%\Games\cheat.exe`,
	})
	if err == nil || !strings.Contains(err.Error(), "user-writable") {
		t.Fatalf("want user-writable refusal, got %v", err)
	}
}

func TestEmit_ADMX_ExactKeys(t *testing.T) {
	t.Parallel()
	raw, err := policycatalog.Emit(policycatalog.IDDisableTaskMgr, map[string]any{"sid": childSID})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	ents := doc.Users[childSID]
	if len(ents) != 1 {
		t.Fatalf("entries=%d", len(ents))
	}
	if ents[0].Key != `Software\Microsoft\Windows\CurrentVersion\Policies\System` {
		t.Fatalf("key=%q", ents[0].Key)
	}
	if ents[0].Value != "DisableTaskMgr" || ents[0].Type != "REG_DWORD" {
		t.Fatalf("entry=%+v", ents[0])
	}
	var dword int
	if err := json.Unmarshal(ents[0].Data, &dword); err != nil || dword != 1 {
		t.Fatalf("data=%s", ents[0].Data)
	}

	raw2, err := policycatalog.Emit(policycatalog.IDNoControlPanel, map[string]any{"sid": childSID})
	if err != nil {
		t.Fatal(err)
	}
	doc2, err := policy.Decode(raw2)
	if err != nil {
		t.Fatal(err)
	}
	ents2 := doc2.Users[childSID]
	if ents2[0].Key != `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer` ||
		ents2[0].Value != "NoControlPanel" {
		t.Fatalf("entry=%+v", ents2[0])
	}
}

func TestEmit_LogonHours_MaskShape_LocalWallClock(t *testing.T) {
	t.Parallel()
	// Hours are machine-local wall-clock: Saturday 05:00–06:00 sets bit for
	// Saturday hour 5 exactly as the agent / SAM local-time layout expects.
	raw, err := policycatalog.Emit(policycatalog.IDLogonHours, map[string]any{
		"sid": childSID,
		"allowed": []any{
			map[string]any{"days": []any{"sa"}, "start_hour": 5, "end_hour": 6},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.LogonHours) != 1 {
		t.Fatalf("logon_hours=%d", len(doc.LogonHours))
	}
	want := policy.AllDeniedHours()
	policy.SetHourBit(want, time.Saturday, 5, true)
	if !policy.HoursEqual(doc.LogonHours[0].Hours, want) {
		t.Fatalf("mask mismatch")
	}
}
