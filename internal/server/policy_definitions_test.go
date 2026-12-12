package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

func TestPolicyDefinitions_ListGetSearchAuth(t *testing.T) {
	t.Parallel()
	st := memory.New()
	if err := policycatalog.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	_, pat := seedTenantPAT(t, st, "catalog-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})

	code, _, raw := doJSON(t, http.MethodGet, base+"/v1/policy-definitions", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth list: %d %s", code, raw)
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/policy-definitions", pat, nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %s", code, raw)
	}
	var defs []map[string]any
	if err := json.Unmarshal(raw, &defs); err != nil {
		t.Fatal(err)
	}
	gotIDs := make([]string, len(defs))
	for i, d := range defs {
		id, _ := d["id"].(string)
		gotIDs[i] = id
	}
	sort.Strings(gotIDs)
	wantIDs := []string{
		"builtin:applocker.block_apps_scheduled",
		"builtin:applocker.block_exe",
		"builtin:disable_taskmgr",
		"builtin:logon_hours",
		"builtin:no_control_panel",
	}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("list ids=%v want %v", gotIDs, wantIDs)
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/policy-definitions/"+url.PathEscape(policycatalog.IDDisableTaskMgr), pat, nil)
	if code != http.StatusOK {
		t.Fatalf("get: %d %s", code, raw)
	}
	var one map[string]any
	if err := json.Unmarshal(raw, &one); err != nil {
		t.Fatal(err)
	}
	if one["id"] != policycatalog.IDDisableTaskMgr {
		t.Fatalf("get id=%v", one["id"])
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/policy-definitions/"+url.PathEscape("builtin:nope"), pat, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown: %d %s", code, raw)
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/policy-definitions?q="+url.QueryEscape("Control Panel"), pat, nil)
	if code != http.StatusOK {
		t.Fatalf("search: %d %s", code, raw)
	}
	if err := json.Unmarshal(raw, &defs); err != nil {
		t.Fatal(err)
	}
	if len(defs) != 1 || defs[0]["id"] != policycatalog.IDNoControlPanel {
		t.Fatalf("search Control Panel = %v", defs)
	}

	code, _, raw = doJSON(t, http.MethodGet, base+"/v1/policy-definitions/"+url.PathEscape(policycatalog.IDLogonHours), pat, nil)
	if code != http.StatusOK {
		t.Fatalf("get logon_hours: %d %s", code, raw)
	}
	var logon map[string]any
	if err := json.Unmarshal(raw, &logon); err != nil {
		t.Fatal(err)
	}
	schema, _ := logon["params_schema"].(map[string]any)
	props, _ := schema["properties"].(map[string]any)
	wm, ok := props["warn_minutes"].(map[string]any)
	if !ok {
		t.Fatalf("logon_hours params_schema missing warn_minutes: %v", schema)
	}
	if wm["minimum"] != float64(0) || wm["maximum"] != float64(60) || wm["default"] != float64(10) {
		t.Fatalf("warn_minutes schema=%v", wm)
	}
}
