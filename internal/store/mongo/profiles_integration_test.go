package mongo

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/store"
)

func TestProfiles_SeedIdempotentAndImmutable(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if _, err := policyprofile.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	first, err := st.Profiles().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gotIDs := make([]string, len(first))
	for i, p := range first {
		gotIDs[i] = p.ID
	}
	sort.Strings(gotIDs)
	wantIDs := append([]string(nil), policyprofile.ExpectedBuiltinIDs...)
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("ids=%v want %v", gotIDs, wantIDs)
	}
	if _, err := policyprofile.Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	second, err := st.Profiles().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != len(first) {
		t.Fatalf("duplicated: %d → %d", len(first), len(second))
	}
	got, err := st.Profiles().Get(ctx, policyprofile.IDSchoolHours)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != store.ProfileSourceBuiltin || got.ImportRev != policyprofile.ImportRev {
		t.Fatalf("%+v", got)
	}
	if err := st.Profiles().Delete(ctx, policyprofile.IDSchoolHours); err != store.ErrConflict {
		t.Fatalf("delete builtin: %v, want ErrConflict", err)
	}
	if _, err := st.Profiles().Get(ctx, "builtin:nope"); err != store.ErrNotFound {
		t.Fatalf("unknown: %v", err)
	}
}
