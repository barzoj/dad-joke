package policycatalog_test

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
)

func TestSeed_Idempotent(t *testing.T) {
	t.Parallel()
	st := memory.New()
	ctx := context.Background()
	if err := policycatalog.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	first, err := st.PolicyDefinitions().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertExactBuiltinIDs(t, definitionIDs(first))
	if err := policycatalog.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	second, err := st.PolicyDefinitions().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != len(first) {
		t.Fatalf("seed twice duplicated: %d → %d", len(first), len(second))
	}
	assertExactBuiltinIDs(t, definitionIDs(second))
}

func TestListSearch_UnknownID(t *testing.T) {
	t.Parallel()
	st := memory.New()
	ctx := context.Background()
	if err := policycatalog.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	all, err := st.PolicyDefinitions().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertExactBuiltinIDs(t, definitionIDs(all))
	hits, err := st.PolicyDefinitions().Search(ctx, "Task Manager")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].ID != policycatalog.IDDisableTaskMgr {
		t.Fatalf("search Task Manager = %+v", hits)
	}
	hits, err = st.PolicyDefinitions().Search(ctx, "applocker")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("search applocker = %+v", hits)
	}
	ids := map[string]bool{}
	for _, h := range hits {
		ids[h.ID] = true
	}
	if !ids[policycatalog.IDAppLockerBlockExe] || !ids[policycatalog.IDAppLockerBlockAppsScheduled] {
		t.Fatalf("search applocker missing ids: %+v", hits)
	}
	_, err = st.PolicyDefinitions().Get(ctx, "builtin:nope")
	if err == nil {
		t.Fatal("unknown id should be not found")
	}
}

func definitionIDs(defs []store.PolicyDefinition) []string {
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.ID
	}
	return out
}

func assertExactBuiltinIDs(t *testing.T, got []string) {
	t.Helper()
	sorted := append([]string(nil), got...)
	sort.Strings(sorted)
	want := []string{
		"builtin:applocker.block_apps_scheduled",
		"builtin:applocker.block_exe",
		"builtin:disable_taskmgr",
		"builtin:logon_hours",
		"builtin:no_control_panel",
	}
	if !reflect.DeepEqual(sorted, want) {
		t.Fatalf("builtin ids = %v want %v", sorted, want)
	}
}
