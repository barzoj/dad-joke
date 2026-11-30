package policyassign_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policyassign"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
)

const (
	childSID = "S-1-5-21-1-2-3-1001"
	exeHash  = "abababababababababababababababababababababababababababababababab"
	machine  = "11111111-1111-4111-8111-111111111111"
	tenant   = "tenant-a"
)

func seed(t *testing.T, st store.Store) {
	t.Helper()
	if err := policycatalog.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := policyprofile.Seed(context.Background(), st); err != nil {
		t.Fatal(err)
	}
}

func TestPreview_NoStoreWrite(t *testing.T) {
	t.Parallel()
	base := memory.New()
	seed(t, base)
	spy := &writeSpy{Store: base}
	svc := &policyassign.Service{Store: spy, Now: func() time.Time { return time.Unix(1700000000, 0).UTC() }}

	res, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID:        tenant,
		MachineID:       machine,
		ExpectedVersion: 0,
		ProfileIDs:      []string{policyprofile.IDBlockExe},
		Vars:            store.AssignmentVars{ChildSID: childSID, ExeSHA256: exeHash},
		Preview:         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Preview {
		t.Fatal("preview flag")
	}
	if spy.assignmentPuts != 0 || spy.policyPuts != 0 {
		t.Fatalf("writes assignment=%d policy=%d", spy.assignmentPuts, spy.policyPuts)
	}
	if _, err := base.Assignments().Get(context.Background(), tenant, machine); err != store.ErrNotFound {
		t.Fatalf("assignment stored: %v", err)
	}
	if _, err := base.Policies().Get(context.Background(), tenant, machine); err != store.ErrNotFound {
		t.Fatalf("policy stored: %v", err)
	}
	if res.Policy.Document == nil {
		t.Fatal("preview must return document")
	}
}

func TestPut_BumpsAssignmentAlways_PolicyOnlyWhenChanged(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seed(t, st)
	svc := &policyassign.Service{Store: st}

	r1, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		ProfileIDs: []string{policyprofile.IDBlockExe},
		Vars:       store.AssignmentVars{ChildSID: childSID, ExeSHA256: exeHash},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r1.Assignment.Version != 1 || r1.Policy.Version != 1 || !r1.PolicyWritten {
		t.Fatalf("first: assign=%d pol=%d written=%v", r1.Assignment.Version, r1.Policy.Version, r1.PolicyWritten)
	}

	// Same semantic content again: assignment bumps, policy does not.
	r2, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 1,
		ProfileIDs: []string{policyprofile.IDBlockExe},
		Vars:       store.AssignmentVars{ChildSID: childSID, ExeSHA256: exeHash},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Assignment.Version != 2 {
		t.Fatalf("assignment version=%d want 2", r2.Assignment.Version)
	}
	if r2.Policy.Version != 1 || r2.PolicyWritten {
		t.Fatalf("policy should stay at 1; ver=%d written=%v", r2.Policy.Version, r2.PolicyWritten)
	}

	// Different content: both bump.
	r3, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 2,
		ProfileIDs: []string{policyprofile.IDSchoolHours},
		Vars:       store.AssignmentVars{ChildSID: childSID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r3.Assignment.Version != 3 || r3.Policy.Version != 2 || !r3.PolicyWritten {
		t.Fatalf("changed: assign=%d pol=%d written=%v", r3.Assignment.Version, r3.Policy.Version, r3.PolicyWritten)
	}
}

func TestFanOut_OnlyReferencingMachines(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seed(t, st)
	svc := &policyassign.Service{Store: st}
	m1 := "11111111-1111-4111-8111-111111111111"
	m2 := "22222222-2222-4222-8222-222222222222"

	if _, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: m1, ExpectedVersion: 0,
		ProfileIDs: []string{policyprofile.IDBlockExe},
		Vars:       store.AssignmentVars{ChildSID: childSID, ExeSHA256: exeHash},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: m2, ExpectedVersion: 0,
		ProfileIDs: []string{policyprofile.IDSchoolHours},
		Vars:       store.AssignmentVars{ChildSID: childSID},
	}); err != nil {
		t.Fatal(err)
	}
	p1, _ := st.Policies().Get(context.Background(), tenant, m1)
	p2, _ := st.Policies().Get(context.Background(), tenant, m2)

	// Simulate seed change of block_exe: bump stored profile version.
	prof, err := st.Profiles().Get(context.Background(), policyprofile.IDBlockExe)
	if err != nil {
		t.Fatal(err)
	}
	prof.Version = prof.Version + 1
	prof.ImportRev = prof.ImportRev + 1
	// Change a setting description-equivalent: alter params slightly by re-upserting
	// with a different sha placeholder still valid — force document change via override path.
	// Actually fan-out re-resolves; same params → same document → no policy bump.
	// Force content change: update builtin params' mode to audit via store.
	prof.Settings[0].Params["mode"] = "audit"
	if err := st.Profiles().Upsert(context.Background(), prof); err != nil {
		t.Fatal(err)
	}

	n, err := svc.FanOut(context.Background(), policyprofile.IDBlockExe)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("fan-out wrote %d want 1", n)
	}
	p1b, _ := st.Policies().Get(context.Background(), tenant, m1)
	p2b, _ := st.Policies().Get(context.Background(), tenant, m2)
	if p1b.Version != p1.Version+1 {
		t.Fatalf("m1 policy version=%d want %d", p1b.Version, p1.Version+1)
	}
	if p2b.Version != p2.Version {
		t.Fatalf("m2 unrelated bumped: %d → %d", p2.Version, p2b.Version)
	}
	_ = json.RawMessage(nil) // keep encoding/json import used if needed
}

type writeSpy struct {
	store.Store
	assignmentPuts int
	policyPuts     int
}

func (w *writeSpy) Assignments() store.AssignmentStore { return spyAssign{w, w.Store.Assignments()} }
func (w *writeSpy) Policies() store.PolicyStore       { return spyPolicy{w, w.Store.Policies()} }

type spyAssign struct {
	w *writeSpy
	store.AssignmentStore
}

func (s spyAssign) Put(ctx context.Context, a *store.Assignment, expectedVersion int32) error {
	s.w.assignmentPuts++
	return s.AssignmentStore.Put(ctx, a, expectedVersion)
}

type spyPolicy struct {
	w *writeSpy
	store.PolicyStore
}

func (s spyPolicy) Put(ctx context.Context, p *store.Policy, expectedVersion int32) error {
	s.w.policyPuts++
	return s.PolicyStore.Put(ctx, p, expectedVersion)
}
