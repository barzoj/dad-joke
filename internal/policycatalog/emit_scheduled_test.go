package policycatalog_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/policyresolve"
	"github.com/barzoj/dad-joke/internal/store"
)

func TestEmit_ScheduledBlock_Valid(t *testing.T) {
	t.Parallel()
	hash := "0x" + strings.Repeat("ab", 32)
	raw, err := policycatalog.Emit(policycatalog.IDAppLockerBlockAppsScheduled, map[string]any{
		"sid": childSID,
		"rules": []any{
			map[string]any{"sha256": hash},
		},
		"blocked": []any{
			map[string]any{"days": []any{"mo", "tu"}, "start": "20:00", "end": "08:00"},
		},
		"warn_minutes": 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.ScheduledAppBlocks) != 1 {
		t.Fatalf("blocks=%d", len(doc.ScheduledAppBlocks))
	}
	if len(doc.Machine) != 0 {
		t.Fatal("scheduled emit must not write machine[] AppLocker until agent activates")
	}
	b := doc.ScheduledAppBlocks[0]
	if b.SID != childSID || b.WarnMinutes != 10 || len(b.Rules) != 1 {
		t.Fatalf("%+v", b)
	}
}

func TestEmit_ScheduledBlock_EmptyRulesRejected(t *testing.T) {
	t.Parallel()
	_, err := policycatalog.Emit(policycatalog.IDAppLockerBlockAppsScheduled, map[string]any{
		"sid":   childSID,
		"rules": []any{},
		"blocked": []any{
			map[string]any{"days": []any{"mo"}, "start": "20:00", "end": "08:00"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "rules") {
		t.Fatalf("want rules error, got %v", err)
	}
}

func TestResolve_GamesEveningWithoutRules_400(t *testing.T) {
	t.Parallel()
	profiles := map[string]store.Profile{}
	for _, p := range policyprofile.Builtins() {
		profiles[p.ID] = p
	}
	_, err := policyresolve.Resolve(policyresolve.Input{
		ProfileIDs: []string{policyprofile.IDGamesEvening},
		Vars:       store.AssignmentVars{ChildSID: childSID},
		Profiles:   profiles,
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "rules") {
		t.Fatalf("want rules required, got %v", err)
	}
}

func TestResolve_GamesEveningWithRulesOverride(t *testing.T) {
	t.Parallel()
	profiles := map[string]store.Profile{}
	for _, p := range policyprofile.Builtins() {
		profiles[p.ID] = p
	}
	hash := "0x" + strings.Repeat("cd", 32)
	res, err := policyresolve.Resolve(policyresolve.Input{
		ProfileIDs: []string{policyprofile.IDGamesEvening},
		Vars:       store.AssignmentVars{ChildSID: childSID},
		Overrides: []store.ProfileSetting{{
			DefinitionID: policycatalog.IDAppLockerBlockAppsScheduled,
			State:        store.ProfileSettingEnabled,
			Params: map[string]any{
				// Overlay only rules; schedule/warn come from the blueprint.
				"rules": []any{
					map[string]any{"sha256": hash},
				},
			},
		}},
		Profiles: profiles,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(res.Document, &doc); err != nil {
		t.Fatal(err)
	}
	extras := doc["extras"].(map[string]any)
	blocks := extras["scheduled_app_blocks"].([]any)
	if len(blocks) != 1 {
		t.Fatalf("blocks=%v", blocks)
	}
}
