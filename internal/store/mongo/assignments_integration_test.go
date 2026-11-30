package mongo

import (
	"context"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
)

func TestIntegration_AssignmentPutGetListByProfile(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	tenant := "t-assign"
	m1 := "11111111-1111-4111-8111-111111111111"
	m2 := "22222222-2222-4222-8222-222222222222"

	a1 := &store.Assignment{
		TenantID: tenant, MachineID: m1,
		ProfileIDs: []string{"builtin:block_exe", "builtin:school_hours"},
		Overrides:  []store.ProfileSetting{},
		Vars:       store.AssignmentVars{ChildSID: "S-1-5-21-1-2-3-1001"},
		UpdatedAt:  time.Now().UTC(),
	}
	if err := st.Assignments().Put(ctx, a1, 0); err != nil {
		t.Fatal(err)
	}
	if a1.Version != 1 {
		t.Fatalf("version=%d", a1.Version)
	}
	got, err := st.Assignments().Get(ctx, tenant, m1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || len(got.ProfileIDs) != 2 {
		t.Fatalf("got=%+v", got)
	}

	a2 := &store.Assignment{
		TenantID: tenant, MachineID: m2,
		ProfileIDs: []string{"builtin:lockdown_ui"},
		UpdatedAt:  time.Now().UTC(),
	}
	if err := st.Assignments().Put(ctx, a2, 0); err != nil {
		t.Fatal(err)
	}

	listed, err := st.Assignments().ListByProfile(ctx, "builtin:block_exe")
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].MachineID != m1 {
		t.Fatalf("list=%v", listed)
	}

	if err := st.Assignments().Put(ctx, a1, 0); err != store.ErrConflict {
		t.Fatalf("dup create: %v", err)
	}
	a1.ProfileIDs = []string{"builtin:block_exe"}
	if err := st.Assignments().Put(ctx, a1, 1); err != nil {
		t.Fatal(err)
	}
	if a1.Version != 2 {
		t.Fatalf("version after update=%d", a1.Version)
	}
	if err := st.Assignments().Put(ctx, a1, 1); err != store.ErrConflict {
		t.Fatalf("stale: %v", err)
	}
}
