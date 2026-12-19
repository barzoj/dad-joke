package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
)

func TestQuotaStateStore_GetPutListDelete(t *testing.T) {
	t.Parallel()
	st := memory.New()
	ctx := context.Background()
	qs := st.QuotaStates()

	if _, err := qs.Get(ctx, "t", "m", "S-1-5-21-1-2-3-1001"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := qs.Put(ctx, nil); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil put: %v", err)
	}
	if err := qs.Put(ctx, &store.QuotaState{TenantID: "t", MachineID: "m"}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty sid: %v", err)
	}

	at := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	row := &store.QuotaState{
		TenantID: "t", MachineID: "m", SID: "S-1-5-21-1-2-3-1002",
		BlockedDate: "2026-12-19", WarnDate: "2026-12-19", UpdatedAt: at,
	}
	if err := qs.Put(ctx, row); err != nil {
		t.Fatal(err)
	}
	got, err := qs.Get(ctx, "t", "m", "S-1-5-21-1-2-3-1002")
	if err != nil {
		t.Fatal(err)
	}
	if got.BlockedDate != "2026-12-19" || got.WarnDate != "2026-12-19" || !got.UpdatedAt.Equal(at) {
		t.Fatalf("got %+v", got)
	}

	row.BlockedDate = ""
	if err := qs.Put(ctx, row); err != nil {
		t.Fatal(err)
	}
	got, err = qs.Get(ctx, "t", "m", "S-1-5-21-1-2-3-1002")
	if err != nil || got.BlockedDate != "" || got.WarnDate != "2026-12-19" {
		t.Fatalf("upsert %+v %v", got, err)
	}

	other := &store.QuotaState{
		TenantID: "t", MachineID: "m", SID: "S-1-5-21-1-2-3-1001",
		BlockedDate: "2026-12-19", UpdatedAt: at,
	}
	if err := qs.Put(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := qs.Put(ctx, &store.QuotaState{
		TenantID: "other", MachineID: "m", SID: "S-1-5-21-1-2-3-1001",
		BlockedDate: "2026-12-19",
	}); err != nil {
		t.Fatal(err)
	}

	list, err := qs.ListByMachine(ctx, "t", "m")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].SID != "S-1-5-21-1-2-3-1001" || list[1].SID != "S-1-5-21-1-2-3-1002" {
		t.Fatalf("list %+v", list)
	}

	if err := qs.Delete(ctx, "t", "m", "S-1-5-21-1-2-3-1001"); err != nil {
		t.Fatal(err)
	}
	if err := qs.Delete(ctx, "t", "m", "missing"); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
	if _, err := qs.Get(ctx, "t", "m", "S-1-5-21-1-2-3-1001"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted: %v", err)
	}
	if _, err := qs.Get(ctx, "other", "m", "S-1-5-21-1-2-3-1001"); err != nil {
		t.Fatalf("other tenant must remain: %v", err)
	}

	if _, err := qs.ListByMachine(ctx, "", "m"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("list invalid: %v", err)
	}
	if err := qs.Delete(ctx, "t", "m", ""); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("delete invalid: %v", err)
	}

	cas := &store.QuotaState{
		TenantID: "t", MachineID: "m", SID: "S-1-5-21-1-2-3-1003",
		BlockedDate: "2026-12-19", UpdatedAt: at,
	}
	if err := qs.CompareAndSwap(ctx, cas, 0); err != nil {
		t.Fatal(err)
	}
	if cas.Version != 1 {
		t.Fatalf("insert version=%d", cas.Version)
	}
	if err := qs.CompareAndSwap(ctx, cas, 0); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate insert: %v", err)
	}
	cas.BlockedDate = ""
	cas.WarnDate = "2026-12-19"
	if err := qs.CompareAndSwap(ctx, cas, 1); err != nil {
		t.Fatal(err)
	}
	if err := qs.CompareAndSwap(ctx, cas, 1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale cas: %v", err)
	}
	if err := qs.DeleteIfVersion(ctx, "t", "m", "S-1-5-21-1-2-3-1003", 1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := qs.DeleteIfVersion(ctx, "t", "m", "S-1-5-21-1-2-3-1003", 2); err != nil {
		t.Fatal(err)
	}
}
