package policyassign_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policyassign"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/barzoj/dad-joke/internal/usage"
)

func quotaOverride(limit int) store.ProfileSetting {
	return store.ProfileSetting{
		DefinitionID: policycatalog.IDAppLockerDailyAppQuota,
		State:        store.ProfileSettingEnabled,
		Params: map[string]any{
			"sid": childSID,
			"rules": []any{
				map[string]any{"publisher": "O=Contoso, C=US", "binary_name": "game.exe"},
			},
			"limit_minutes": limit,
			"warn_minutes":  0,
		},
	}
}

func TestEvaluateAndRecompile_NoAssignmentIsNoop(t *testing.T) {
	t.Parallel()
	st := memory.New()
	svc := &policyassign.Service{Store: st}
	if err := svc.EvaluateAndRecompile(context.Background(), tenant, machine, time.UTC, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluateAndRecompile_ExhaustionStampsWithoutBumpingAssignment(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seed(t, st)
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	svc := &policyassign.Service{Store: st, Now: func() time.Time { return now }}

	res, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		Overrides: []store.ProfileSetting{quotaOverride(1)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Assignment.Version != 1 {
		t.Fatalf("assignment version=%d", res.Assignment.Version)
	}

	fg := usage.FgBucket("game.exe", `C:\Games\game.exe`, "O=Contoso, C=US", exeHash)
	if _, err := st.Usage().Apply(context.Background(), tenant, machine, "s", 1, []store.UsageDelta{
		{Date: "2026-12-19", TimeZone: "UTC", Bucket: fg, Seconds: 60},
		{Date: "2026-12-19", TimeZone: "UTC", Bucket: "app:game.exe", Seconds: 500},
	}); err != nil {
		t.Fatal(err)
	}

	if err := svc.EvaluateAndRecompile(context.Background(), tenant, machine, time.UTC, now); err != nil {
		t.Fatal(err)
	}

	as, err := st.Assignments().Get(context.Background(), tenant, machine)
	if err != nil {
		t.Fatal(err)
	}
	if as.Version != 1 {
		t.Fatalf("assignment version bumped to %d", as.Version)
	}
	stamp, err := st.QuotaStates().Get(context.Background(), tenant, machine, childSID)
	if err != nil {
		t.Fatal(err)
	}
	if stamp.BlockedDate != "2026-12-19" {
		t.Fatalf("blocked_date=%s", stamp.BlockedDate)
	}
	pol, err := st.Policies().Get(context.Background(), tenant, machine)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pol.Document), `"blocked_date":"2026-12-19"`) {
		t.Fatalf("compiled policy missing blocked_date: %s", pol.Document)
	}

	// ReconcileAll must preserve the durable stamp.
	n, err := svc.ReconcileAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("reconcile rewrote %d policies", n)
	}
	pol2, err := st.Policies().Get(context.Background(), tenant, machine)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pol2.Document), `"blocked_date":"2026-12-19"`) {
		t.Fatalf("reconcile wiped stamp: %s", pol2.Document)
	}
}

func TestEvaluateAndRecompile_RaiseLimitClearsStamp_RemoveDeletesState(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seed(t, st)
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	svc := &policyassign.Service{Store: st, Now: func() time.Time { return now }}

	if _, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		Overrides: []store.ProfileSetting{quotaOverride(1)},
	}); err != nil {
		t.Fatal(err)
	}
	fg := usage.FgBucket("game.exe", `C:\Games\game.exe`, "O=Contoso, C=US", exeHash)
	if _, err := st.Usage().Apply(context.Background(), tenant, machine, "s", 1, []store.UsageDelta{
		{Date: "2026-12-19", TimeZone: "UTC", Bucket: fg, Seconds: 60},
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.EvaluateAndRecompile(context.Background(), tenant, machine, time.UTC, now); err != nil {
		t.Fatal(err)
	}

	raised, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 1,
		Overrides: []store.ProfileSetting{quotaOverride(10)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if raised.Assignment.Version != 2 {
		t.Fatalf("assignment version=%d", raised.Assignment.Version)
	}
	if _, err := st.QuotaStates().Get(context.Background(), tenant, machine, childSID); err != store.ErrNotFound {
		t.Fatalf("raised limit should clear stamp: %v", err)
	}
	if strings.Contains(string(raised.Policy.Document), `"blocked_date"`) {
		t.Fatalf("raised policy still blocked: %s", raised.Policy.Document)
	}

	if _, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 2,
		Overrides: []store.ProfileSetting{},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.QuotaStates().ListByMachine(context.Background(), tenant, machine)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("removed quota left state %+v", rows)
	}
}

func TestPut_PreviewKeepsExistingStampsInDocument(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seed(t, st)
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	svc := &policyassign.Service{Store: st, Now: func() time.Time { return now }}
	if err := st.QuotaStates().Put(context.Background(), &store.QuotaState{
		TenantID: tenant, MachineID: machine, SID: childSID,
		BlockedDate: "2026-12-19", UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		Overrides: []store.ProfileSetting{quotaOverride(10)},
		Preview:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(res.Policy.Document, &doc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Policy.Document), `"blocked_date":"2026-12-19"`) {
		t.Fatalf("preview omitted stamp: %s", res.Policy.Document)
	}
	if _, err := st.Assignments().Get(context.Background(), tenant, machine); err != store.ErrNotFound {
		t.Fatalf("preview wrote assignment: %v", err)
	}
}

func TestPut_StripsParentSuppliedQuotaStamps(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seed(t, st)
	svc := &policyassign.Service{Store: st}
	ov := quotaOverride(10)
	ov.Params["blocked_date"] = "2026-12-19"
	ov.Params["warn_date"] = "2026-12-19"
	res, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		Overrides: []store.ProfileSetting{ov},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Policy.Document), `"blocked_date"`) || strings.Contains(string(res.Policy.Document), `"warn_date"`) {
		t.Fatalf("parent stamps compiled into policy: %s", res.Policy.Document)
	}
}

func TestEvaluateAndRecompile_IgnoresOtherSIDFacts(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seed(t, st)
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	svc := &policyassign.Service{Store: st, Now: func() time.Time { return now }}
	if _, err := svc.Put(context.Background(), policyassign.PutInput{
		TenantID: tenant, MachineID: machine, ExpectedVersion: 0,
		Overrides: []store.ProfileSetting{quotaOverride(1)},
	}); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]any{
		"exe": "game.exe", "path": `C:\Games\game.exe`,
		"publisher": "O=Contoso, C=US", "sha256": exeHash,
	})
	if _, err := st.Facts().InsertBatch(context.Background(), []store.Fact{{
		TenantID: tenant, MachineID: machine, StreamID: "s", Seq: 1, Idx: 0,
		TS: now, TSServer: now, Kind: "fg.sample", Plugin: "test",
		UserSID: "S-1-5-21-1-2-3-1002", DurS: 120, Data: data, TimeZone: "UTC", SentAt: now,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.EvaluateAndRecompile(context.Background(), tenant, machine, time.UTC, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.QuotaStates().Get(context.Background(), tenant, machine, childSID); err != store.ErrNotFound {
		t.Fatalf("other SID usage must not exhaust quota: %v", err)
	}

	if _, err := st.Facts().InsertBatch(context.Background(), []store.Fact{{
		TenantID: tenant, MachineID: machine, StreamID: "s", Seq: 2, Idx: 0,
		TS: now, TSServer: now, Kind: "fg.sample", Plugin: "test",
		UserSID: childSID, DurS: 60, Data: data, TimeZone: "UTC", SentAt: now,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.EvaluateAndRecompile(context.Background(), tenant, machine, time.UTC, now); err != nil {
		t.Fatal(err)
	}
	stamp, err := st.QuotaStates().Get(context.Background(), tenant, machine, childSID)
	if err != nil {
		t.Fatal(err)
	}
	if stamp.BlockedDate != "2026-12-19" {
		t.Fatalf("blocked_date=%s", stamp.BlockedDate)
	}
}
