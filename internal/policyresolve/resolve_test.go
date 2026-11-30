package policyresolve_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/policyresolve"
	"github.com/barzoj/dad-joke/internal/store"
)

const (
	childSID = "S-1-5-21-1-2-3-1001"
	exeHash  = "abababababababababababababababababababababababababababababababab"
)

func TestResolve_Table(t *testing.T) {
	t.Parallel()
	profiles := map[string]store.Profile{}
	for _, p := range policyprofile.Builtins() {
		profiles[p.ID] = p
	}

	tests := []struct {
		name    string
		in      policyresolve.Input
		wantErr string
		check   func(t *testing.T, r *policyresolve.Result)
	}{
		{
			name: "empty assignment",
			in: policyresolve.Input{
				ProfileIDs: nil,
				Profiles:   profiles,
			},
			check: func(t *testing.T, r *policyresolve.Result) {
				var doc map[string]any
				if err := json.Unmarshal(r.Document, &doc); err != nil {
					t.Fatal(err)
				}
				if len(asSlice(doc["machine"])) != 0 {
					t.Fatalf("machine=%v", doc["machine"])
				}
				if len(asMap(doc["users"])) != 0 {
					t.Fatalf("users=%v", doc["users"])
				}
			},
		},
		{
			name: "block_exe emits SrpV2 deny + baseline for SID only",
			in: policyresolve.Input{
				ProfileIDs: []string{policyprofile.IDBlockExe},
				Vars:       store.AssignmentVars{ChildSID: childSID, ExeSHA256: exeHash},
				Profiles:   profiles,
			},
			check: func(t *testing.T, r *policyresolve.Result) {
				var doc map[string]any
				if err := json.Unmarshal(r.Document, &doc); err != nil {
					t.Fatal(err)
				}
				machine := asSlice(doc["machine"])
				if len(machine) < 2 {
					t.Fatalf("machine entries=%d want >=2", len(machine))
				}
				foundDeny := false
				for _, e := range machine {
					m := asMap(e)
					data, _ := m["data"].(string)
					if strings.Contains(data, "Action=\"Deny\"") && strings.Contains(data, childSID) {
						foundDeny = true
					}
					if strings.Contains(data, "Action=\"Deny\"") && strings.Contains(data, "S-1-5-21-9-9-9-1001") {
						t.Fatal("deny must not target other users")
					}
				}
				if !foundDeny {
					t.Fatal("expected deny rule for child SID")
				}
				if _, ok := doc["extras"]; ok {
					t.Fatal("block_exe must not set extras")
				}
			},
		},
		{
			name: "school_hours extras 168 bits",
			in: policyresolve.Input{
				ProfileIDs: []string{policyprofile.IDSchoolHours},
				Vars:       store.AssignmentVars{ChildSID: childSID},
				Profiles:   profiles,
			},
			check: func(t *testing.T, r *policyresolve.Result) {
				var doc map[string]any
				if err := json.Unmarshal(r.Document, &doc); err != nil {
					t.Fatal(err)
				}
				extras := asMap(doc["extras"])
				hours := asSlice(extras["logon_hours"])
				if len(hours) != 1 {
					t.Fatalf("hours=%v", hours)
				}
				h := asMap(hours[0])
				if h["sid"] != childSID {
					t.Fatalf("sid=%v", h["sid"])
				}
				raw, err := base64.StdEncoding.DecodeString(h["hours"].(string))
				if err != nil || len(raw) != 21 {
					t.Fatalf("hours bytes=%d err=%v", len(raw), err)
				}
			},
		},
		{
			name: "unbound CHILD_SID",
			in: policyresolve.Input{
				ProfileIDs: []string{policyprofile.IDBlockExe},
				Vars:       store.AssignmentVars{ExeSHA256: exeHash},
				Profiles:   profiles,
			},
			wantErr: "unbound placeholder $CHILD_SID",
		},
		{
			name: "unbound EXE_SHA256",
			in: policyresolve.Input{
				ProfileIDs: []string{policyprofile.IDBlockExe},
				Vars:       store.AssignmentVars{ChildSID: childSID},
				Profiles:   profiles,
			},
			wantErr: "unbound placeholder $EXE_SHA256",
		},
		{
			name: "privileged SID rejected",
			in: policyresolve.Input{
				ProfileIDs: []string{policyprofile.IDSchoolHours},
				Vars:       store.AssignmentVars{ChildSID: "S-1-5-18"},
				Profiles:   profiles,
			},
			wantErr: "vars.CHILD_SID",
		},
		{
			name: "unknown profile",
			in: policyresolve.Input{
				ProfileIDs: []string{"builtin:nope"},
				Profiles:   profiles,
			},
			wantErr: "unknown profile_id",
		},
		{
			name: "unknown definition in override",
			in: policyresolve.Input{
				Overrides: []store.ProfileSetting{{
					DefinitionID: "builtin:nope",
					State:        store.ProfileSettingEnabled,
					Params:       map[string]any{"sid": childSID},
				}},
				Profiles: profiles,
			},
			wantErr: "unknown definition_id",
		},
		{
			name: "additional properties rejected via emit",
			in: policyresolve.Input{
				Overrides: []store.ProfileSetting{{
					DefinitionID: policycatalog.IDDisableTaskMgr,
					State:        store.ProfileSettingEnabled,
					Params:       map[string]any{"sid": childSID, "extra": true},
				}},
				Profiles: profiles,
			},
			wantErr: "unknown param",
		},
		{
			name: "override wins over profile",
			in: policyresolve.Input{
				ProfileIDs: []string{policyprofile.IDLockdownUI},
				Vars:       store.AssignmentVars{ChildSID: childSID},
				Overrides: []store.ProfileSetting{{
					DefinitionID: policycatalog.IDDisableTaskMgr,
					State:        store.ProfileSettingDisabled,
					Params:       map[string]any{"sid": childSID},
				}},
				Profiles: profiles,
			},
			check: func(t *testing.T, r *policyresolve.Result) {
				var doc map[string]any
				if err := json.Unmarshal(r.Document, &doc); err != nil {
					t.Fatal(err)
				}
				users := asMap(doc["users"])
				entries := asSlice(users[childSID])
				foundDelete := false
				foundNoCP := false
				for _, e := range entries {
					m := asMap(e)
					if m["value"] == "DisableTaskMgr" && m["op"] == "delete" {
						foundDelete = true
					}
					if m["value"] == "NoControlPanel" && m["op"] == "set" {
						foundNoCP = true
					}
				}
				if !foundDelete {
					t.Fatal("override disabled DisableTaskMgr should delete")
				}
				if !foundNoCP {
					t.Fatal("NoControlPanel from profile should remain set")
				}
			},
		},
		{
			name: "conflict without override",
			in: policyresolve.Input{
				ProfileIDs: []string{policyprofile.IDLockdownUI},
				Vars:       store.AssignmentVars{ChildSID: childSID},
				// Second "profile" simulated by duplicating a conflicting override-as-profile via two custom profiles
				Profiles: map[string]store.Profile{
					"a": {
						ID: "a", Version: 1,
						Settings: []store.ProfileSetting{{
							DefinitionID: policycatalog.IDDisableTaskMgr,
							State:        store.ProfileSettingEnabled,
							Params:       map[string]any{"sid": childSID},
						}},
					},
					"b": {
						ID: "b", Version: 1,
						Settings: []store.ProfileSetting{{
							DefinitionID: policycatalog.IDDisableTaskMgr,
							State:        store.ProfileSettingDisabled,
							Params:       map[string]any{"sid": childSID},
						}},
					},
				},
			},
			// Wait - we're using ProfileIDs with custom profiles. Need to set ProfileIDs.
			wantErr: "conflict",
		},
		{
			name: "disabled emit",
			in: policyresolve.Input{
				Overrides: []store.ProfileSetting{{
					DefinitionID: policycatalog.IDNoControlPanel,
					State:        store.ProfileSettingDisabled,
					Params:       map[string]any{"sid": childSID},
				}},
				Profiles: profiles,
			},
			check: func(t *testing.T, r *policyresolve.Result) {
				var doc map[string]any
				if err := json.Unmarshal(r.Document, &doc); err != nil {
					t.Fatal(err)
				}
				entries := asSlice(asMap(doc["users"])[childSID])
				if len(entries) != 1 {
					t.Fatalf("entries=%v", entries)
				}
				m := asMap(entries[0])
				if m["op"] != "delete" || m["value"] != "NoControlPanel" {
					t.Fatalf("entry=%v", m)
				}
			},
		},
		{
			name: "identical slot from two profiles merges",
			in: policyresolve.Input{
				ProfileIDs: []string{"a", "b"},
				Profiles: map[string]store.Profile{
					"a": {
						ID: "a", Version: 1,
						Settings: []store.ProfileSetting{{
							DefinitionID: policycatalog.IDDisableTaskMgr,
							State:        store.ProfileSettingEnabled,
							Params:       map[string]any{"sid": childSID},
						}},
					},
					"b": {
						ID: "b", Version: 2,
						Settings: []store.ProfileSetting{{
							DefinitionID: policycatalog.IDDisableTaskMgr,
							State:        store.ProfileSettingEnabled,
							Params:       map[string]any{"sid": childSID},
						}},
					},
				},
			},
			check: func(t *testing.T, r *policyresolve.Result) {
				if r.ProfileVersions["a"] != 1 || r.ProfileVersions["b"] != 2 {
					t.Fatalf("versions=%v", r.ProfileVersions)
				}
			},
		},
	}

	// Fix conflict test ProfileIDs
	for i := range tests {
		if tests[i].name == "conflict without override" {
			tests[i].in.ProfileIDs = []string{"a", "b"}
		}
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := policyresolve.Resolve(tc.in)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("want err containing %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if tc.check != nil {
				tc.check(t, r)
			}
		})
	}
}

func TestDocumentsEqual_Semantic(t *testing.T) {
	t.Parallel()
	a := json.RawMessage(`{"schema":1,"machine":[],"users":{}}`)
	b := json.RawMessage(`{"users":{},"machine":[],"schema":1}`)
	if !policyresolve.DocumentsEqual(a, b) {
		t.Fatal("key order should not matter")
	}
	c := json.RawMessage(`{"schema":1,"machine":[{"key":"Software\\Policies\\X","value":"V","type":"REG_DWORD","data":1,"op":"set"}],"users":{}}`)
	if policyresolve.DocumentsEqual(a, c) {
		t.Fatal("different content must not equal")
	}
}

func TestSelectReferencing_FanOut(t *testing.T) {
	t.Parallel()
	as := []store.Assignment{
		{TenantID: "t1", MachineID: "m1", ProfileIDs: []string{"builtin:block_exe", "builtin:school_hours"}},
		{TenantID: "t1", MachineID: "m2", ProfileIDs: []string{"builtin:lockdown_ui"}},
		{TenantID: "t2", MachineID: "m3", ProfileIDs: []string{"builtin:block_exe"}},
	}
	got := policyresolve.SelectReferencing(as, "builtin:block_exe")
	if len(got) != 2 {
		t.Fatalf("got=%v", got)
	}
	keys := map[string]bool{}
	for _, a := range got {
		keys[a.TenantID+"|"+a.MachineID] = true
	}
	if !keys["t1|m1"] || !keys["t2|m3"] || keys["t1|m2"] {
		t.Fatalf("keys=%v", keys)
	}
	if n := policyresolve.SelectReferencing(as, "builtin:nope"); len(n) != 0 {
		t.Fatalf("unrelated=%v", n)
	}
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
