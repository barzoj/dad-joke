package policyassign_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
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
	if r2.Policy.SourceRev == nil || r2.Policy.SourceRev.AssignmentVersion != 2 {
		t.Fatalf("source_rev must refresh to assignment 2 on semantic no-op: %+v", r2.Policy.SourceRev)
	}
	stored, err := st.Policies().Get(context.Background(), tenant, machine)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Version != 1 || stored.SourceRev == nil || stored.SourceRev.AssignmentVersion != 2 {
		t.Fatalf("stored policy ver=%d source_rev=%+v", stored.Version, stored.SourceRev)
	}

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

	prof, err := st.Profiles().Get(context.Background(), policyprofile.IDBlockExe)
	if err != nil {
		t.Fatal(err)
	}
	prof.Version = prof.Version + 1
	prof.ImportRev = prof.ImportRev + 1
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
}

func TestReconcileAll_ContinuesOnMachineError_AndRepairsStuck(t *testing.T) {
	t.Parallel()
	base := memory.New()
	seed(t, base)
	mOK := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	mBad := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	// Simulate crash between assignment write and policy fan-out: assignments
	// exist, policies do not.
	for _, mid := range []string{mOK, mBad} {
		as := &store.Assignment{
			TenantID: tenant, MachineID: mid, Version: 1,
			ProfileIDs: []string{policyprofile.IDSchoolHours},
			Vars:       store.AssignmentVars{ChildSID: childSID},
			UpdatedAt:  time.Now().UTC(),
		}
		if err := base.Assignments().Put(context.Background(), as, 0); err != nil {
			t.Fatal(err)
		}
	}

	failing := &failMachinePolicyStore{
		Store:   base,
		failFor: map[string]bool{mBad: true},
	}
	var logs []string
	svc := &policyassign.Service{
		Store: failing,
		Log: func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
		},
	}
	n, err := svc.ReconcileAll(context.Background())
	if err == nil {
		t.Fatal("want aggregated error")
	}
	if !strings.Contains(err.Error(), mBad) {
		t.Fatalf("aggregated err missing bad machine: %v", err)
	}
	if n != 1 {
		t.Fatalf("wrote %d want 1 (ok machine)", n)
	}
	if _, err := base.Policies().Get(context.Background(), tenant, mOK); err != nil {
		t.Fatalf("ok machine not recompiled: %v", err)
	}
	if _, err := base.Policies().Get(context.Background(), tenant, mBad); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("bad machine should still lack policy: %v", err)
	}
	for _, line := range logs {
		if strings.Contains(strings.ToLower(line), exeHash) {
			t.Fatalf("log leaked hash: %q", line)
		}
	}

	// Second reconcile after clearing the failure: stuck machine converges.
	failing.failFor = map[string]bool{}
	n2, err := svc.ReconcileAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n2 != 1 {
		t.Fatalf("second reconcile wrote %d want 1", n2)
	}
	if _, err := base.Policies().Get(context.Background(), tenant, mBad); err != nil {
		t.Fatalf("stuck machine not repaired: %v", err)
	}
}

func TestPut_PolicyVersionConflictRetried(t *testing.T) {
	t.Parallel()
	base := memory.New()
	seed(t, base)
	st := &conflictOncePolicyStore{Store: base, remaining: 1}
	svc := &policyassign.Service{Store: st}

	res, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		ProfileIDs: []string{policyprofile.IDSchoolHours},
		Vars:       store.AssignmentVars{ChildSID: childSID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Policy.Version != 1 || !res.PolicyWritten {
		t.Fatalf("want policy v1 written; got ver=%d written=%v", res.Policy.Version, res.PolicyWritten)
	}
	if st.puts < 2 {
		t.Fatalf("expected retry puts >=2, got %d", st.puts)
	}
}

func TestReconcileAll_PolicyVersionConflictRetried(t *testing.T) {
	t.Parallel()
	base := memory.New()
	seed(t, base)
	as := &store.Assignment{
		TenantID: tenant, MachineID: machine, Version: 1,
		ProfileIDs: []string{policyprofile.IDSchoolHours},
		Vars:       store.AssignmentVars{ChildSID: childSID},
		UpdatedAt:  time.Now().UTC(),
	}
	if err := base.Assignments().Put(context.Background(), as, 0); err != nil {
		t.Fatal(err)
	}
	st := &conflictOncePolicyStore{Store: base, remaining: 1}
	n, err := (&policyassign.Service{Store: st}).ReconcileAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("wrote %d want 1", n)
	}
	if st.puts < 2 {
		t.Fatalf("expected retry puts >=2, got %d", st.puts)
	}
	pol, err := base.Policies().Get(context.Background(), tenant, machine)
	if err != nil || pol.Version != 1 {
		t.Fatalf("converged: %v %+v", err, pol)
	}
}

func TestFanOut_PolicyVersionConflictRetried(t *testing.T) {
	t.Parallel()
	base := memory.New()
	seed(t, base)
	as := &store.Assignment{
		TenantID: tenant, MachineID: machine, Version: 1,
		ProfileIDs: []string{policyprofile.IDSchoolHours},
		Vars:       store.AssignmentVars{ChildSID: childSID},
		UpdatedAt:  time.Now().UTC(),
	}
	if err := base.Assignments().Put(context.Background(), as, 0); err != nil {
		t.Fatal(err)
	}
	st := &conflictOncePolicyStore{Store: base, remaining: 1}
	n, err := (&policyassign.Service{Store: st}).FanOut(context.Background(), policyprofile.IDSchoolHours)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("wrote %d want 1", n)
	}
	if st.puts < 2 {
		t.Fatalf("expected retry puts >=2, got %d", st.puts)
	}
}

func TestPut_PersistentPolicyFailureGivesErrPolicyWrite_ReconcileConverges(t *testing.T) {
	t.Parallel()
	base := memory.New()
	seed(t, base)
	st := &failMachinePolicyStore{
		Store:   base,
		failFor: map[string]bool{machine: true},
	}
	svc := &policyassign.Service{Store: st}

	_, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		ProfileIDs: []string{policyprofile.IDSchoolHours},
		Vars:       store.AssignmentVars{ChildSID: childSID},
	})
	if !errors.Is(err, policyassign.ErrPolicyWrite) {
		t.Fatalf("want ErrPolicyWrite, got %v", err)
	}
	as, err := base.Assignments().Get(context.Background(), tenant, machine)
	if err != nil || as.Version != 1 {
		t.Fatalf("assignment must be written: %v %+v", err, as)
	}
	if _, err := base.Policies().Get(context.Background(), tenant, machine); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("policy must be absent: %v", err)
	}

	st.failFor = map[string]bool{}
	n, err := (&policyassign.Service{Store: st}).ReconcileAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("reconcile wrote %d", n)
	}
	pol, err := base.Policies().Get(context.Background(), tenant, machine)
	if err != nil || pol.Version != 1 {
		t.Fatalf("converged policy: %v %+v", err, pol)
	}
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

type failMachinePolicyStore struct {
	store.Store
	failFor map[string]bool
}

func (f *failMachinePolicyStore) Policies() store.PolicyStore {
	return failPolicies{inner: f.Store.Policies(), parent: f}
}

type failPolicies struct {
	inner  store.PolicyStore
	parent *failMachinePolicyStore
}

func (p failPolicies) Get(ctx context.Context, tenantID, machineID string) (*store.Policy, error) {
	return p.inner.Get(ctx, tenantID, machineID)
}

func (p failPolicies) Put(ctx context.Context, pol *store.Policy, expectedVersion int32) error {
	if p.parent.failFor[pol.MachineID] {
		return errors.New("simulated policy write failure")
	}
	return p.inner.Put(ctx, pol, expectedVersion)
}

func (p failPolicies) UpdateSourceRev(ctx context.Context, tenantID, machineID string, rev *store.PolicySourceRev, at time.Time) error {
	if p.parent.failFor[machineID] {
		return errors.New("simulated policy write failure")
	}
	return p.inner.UpdateSourceRev(ctx, tenantID, machineID, rev, at)
}

type conflictOncePolicyStore struct {
	store.Store
	remaining int32
	puts      int32
}

func (c *conflictOncePolicyStore) Policies() store.PolicyStore {
	return conflictOncePolicies{parent: c, inner: c.Store.Policies()}
}

type conflictOncePolicies struct {
	parent *conflictOncePolicyStore
	inner  store.PolicyStore
}

func (p conflictOncePolicies) Get(ctx context.Context, tenantID, machineID string) (*store.Policy, error) {
	return p.inner.Get(ctx, tenantID, machineID)
}

func (p conflictOncePolicies) Put(ctx context.Context, pol *store.Policy, expectedVersion int32) error {
	atomic.AddInt32(&p.parent.puts, 1)
	if atomic.AddInt32(&p.parent.remaining, -1) >= 0 {
		return store.ErrConflict
	}
	// After simulated conflict, expectedVersion from retry is still 0 (no row),
	// so a normal Put succeeds.
	return p.inner.Put(ctx, pol, expectedVersion)
}

func (p conflictOncePolicies) UpdateSourceRev(ctx context.Context, tenantID, machineID string, rev *store.PolicySourceRev, at time.Time) error {
	return p.inner.UpdateSourceRev(ctx, tenantID, machineID, rev, at)
}
