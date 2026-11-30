package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"testing"

	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

func TestProfiles_ListGetAuth(t *testing.T) {
	t.Parallel()
	st := memory.New()
	if _, err := policyprofile.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	_, pat := seedTenantPAT(t, st, "profiles-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})

	code, _, raw := doJSON(t, http.MethodGet, base+"/v1/profiles", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth list: %d %s", code, raw)
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/profiles", pat, nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %s", code, raw)
	}
	var profiles []map[string]any
	if err := json.Unmarshal(raw, &profiles); err != nil {
		t.Fatal(err)
	}
	gotIDs := make([]string, len(profiles))
	for i, p := range profiles {
		id, _ := p["id"].(string)
		gotIDs[i] = id
	}
	sort.Strings(gotIDs)
	wantIDs := append([]string(nil), policyprofile.ExpectedBuiltinIDs...)
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("list ids=%v want %v", gotIDs, wantIDs)
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/profiles/"+url.PathEscape(policyprofile.IDLockdownUI), pat, nil)
	if code != http.StatusOK {
		t.Fatalf("get: %d %s", code, raw)
	}
	var one map[string]any
	if err := json.Unmarshal(raw, &one); err != nil {
		t.Fatal(err)
	}
	if one["id"] != policyprofile.IDLockdownUI {
		t.Fatalf("get id=%v", one["id"])
	}
	settings, _ := one["settings"].([]any)
	gotDefs := make([]string, 0, len(settings))
	for _, raw := range settings {
		s, _ := raw.(map[string]any)
		id, _ := s["definition_id"].(string)
		gotDefs = append(gotDefs, id)
	}
	sort.Strings(gotDefs)
	wantDefs := []string{
		"builtin:disable_taskmgr",
		"builtin:no_control_panel",
	}
	if !reflect.DeepEqual(gotDefs, wantDefs) {
		t.Fatalf("lockdown definition_ids=%v want %v", gotDefs, wantDefs)
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/profiles/"+url.PathEscape("builtin:nope"), pat, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown: %d %s", code, raw)
	}
}
