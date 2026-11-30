package policycatalog_test

import (
	"context"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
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
	if len(first) != len(policycatalog.BuiltinIDs()) {
		t.Fatalf("got %d defs want %d", len(first), len(policycatalog.BuiltinIDs()))
	}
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
	if len(all) != 4 {
		t.Fatalf("list=%d", len(all))
	}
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
	if len(hits) != 1 || hits[0].ID != policycatalog.IDAppLockerBlockExe {
		t.Fatalf("search applocker = %+v", hits)
	}
	_, err = st.PolicyDefinitions().Get(ctx, "builtin:nope")
	if err == nil {
		t.Fatal("unknown id should be not found")
	}
}
