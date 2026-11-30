package policyprofile_test

import (
	"context"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/store"
)

func TestValidate_Table(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		profile store.Profile
		want    string
	}{
		{
			name: "unknown_definition",
			profile: store.Profile{
				ID: "test:unknown", Settings: []store.ProfileSetting{
					{DefinitionID: "builtin:nope", State: store.ProfileSettingEnabled, Params: map[string]any{"sid": policyprofile.FixtureChildSID}},
				},
			},
			want: "unknown definition_id",
		},
		{
			name: "bad_params",
			profile: store.Profile{
				ID: "test:bad_params", Settings: []store.ProfileSetting{
					{DefinitionID: policycatalog.IDDisableTaskMgr, State: store.ProfileSettingEnabled, Params: map[string]any{"sid": 123}},
				},
			},
			want: "sid must be a string",
		},
		{
			name: "privileged_sid_in_params",
			profile: store.Profile{
				ID: "test:priv_sid", Settings: []store.ProfileSetting{
					{DefinitionID: policycatalog.IDDisableTaskMgr, State: store.ProfileSettingEnabled, Params: map[string]any{"sid": "S-1-5-18"}},
				},
			},
			want: "privileged SID",
		},
		{
			name: "empty_settings",
			profile: store.Profile{
				ID: "test:empty", Settings: nil,
			},
			want: "settings must be non-empty",
		},
		{
			name: "empty_settings_slice",
			profile: store.Profile{
				ID: "test:empty2", Settings: []store.ProfileSetting{},
			},
			want: "settings must be non-empty",
		},
		{
			name: "raw_registry_key_in_params",
			profile: store.Profile{
				ID: "test:raw_key", Settings: []store.ProfileSetting{
					{
						DefinitionID: policycatalog.IDDisableTaskMgr,
						State:        store.ProfileSettingEnabled,
						Params: map[string]any{
							"sid": policyprofile.PlaceholderChildSID,
							"key": `Software\Policies\Microsoft\Windows\System`,
						},
					},
				},
			},
			want: "raw registry key",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := policyprofile.ValidateProfile(&tc.profile)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%q want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestValidate_BuiltinImmutable_Delete(t *testing.T) {
	t.Parallel()
	st := memoryStore(t)
	ctx := context.Background()
	if _, err := policyprofile.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	err := st.Profiles().Delete(ctx, policyprofile.IDSchoolHours)
	if err != store.ErrConflict {
		t.Fatalf("delete builtin: %v, want ErrConflict", err)
	}
	got, err := st.Profiles().Get(ctx, policyprofile.IDSchoolHours)
	if err != nil || got == nil {
		t.Fatalf("builtin still present: %v %v", got, err)
	}
}

func TestValidate_ValidWithPlaceholders(t *testing.T) {
	t.Parallel()
	p := store.Profile{
		ID: "test:ok",
		Settings: []store.ProfileSetting{
			{
				DefinitionID: policycatalog.IDDisableTaskMgr,
				State:        store.ProfileSettingEnabled,
				Params:       map[string]any{"sid": policyprofile.PlaceholderChildSID},
			},
		},
	}
	if err := policyprofile.ValidateProfile(&p); err != nil {
		t.Fatal(err)
	}
}
