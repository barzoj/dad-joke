package mongo

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
)

func TestPolicyDefinitions_SeedIdempotent(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := policycatalog.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	first, err := st.PolicyDefinitions().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gotIDs := make([]string, len(first))
	for i, d := range first {
		gotIDs[i] = d.ID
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
		t.Fatalf("ids=%v want %v", gotIDs, wantIDs)
	}
	if err := policycatalog.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	second, err := st.PolicyDefinitions().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != len(first) {
		t.Fatalf("duplicated: %d → %d", len(first), len(second))
	}
	got, err := st.PolicyDefinitions().Get(ctx, policycatalog.IDLogonHours)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "builtin" || got.ImportRev != policycatalog.ImportRev {
		t.Fatalf("%+v", got)
	}
	hits, err := st.PolicyDefinitions().Search(ctx, "logon")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("search=%v", hits)
	}
}
