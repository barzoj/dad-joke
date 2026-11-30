package mongo

import (
	"context"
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
	if len(first) != len(policycatalog.BuiltinIDs()) {
		t.Fatalf("got %d", len(first))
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
