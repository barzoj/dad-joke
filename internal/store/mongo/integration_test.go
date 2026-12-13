package mongo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/bootstrap"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tokenhash"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestMain(m *testing.M) {
	os.Exit(mongoIntegrationMain(m))
}

func mongoIntegrationMain(m *testing.M) int {
	uri := strings.TrimSpace(os.Getenv("DAD_JOKE_MONGODB_URI"))
	if uri == "" {
		return m.Run()
	}
	if err := WaitReady(uri, 30*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "store/mongo tests: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	db, err := OpenTestingDB(ctx, uri, "dadjoke_it_mongo")
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "store/mongo tests: %v\n", err)
		return 1
	}
	testingDB = db
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_ = db.Close(cctx)
	}()
	return m.Run()
}

var testingDB *TestingDB

func mongoURI(t *testing.T) string {
	t.Helper()
	uri := strings.TrimSpace(os.Getenv("DAD_JOKE_MONGODB_URI"))
	if uri == "" {
		t.Skip("DAD_JOKE_MONGODB_URI not set")
	}
	return uri
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	if strings.TrimSpace(os.Getenv("DAD_JOKE_MONGODB_URI")) == "" {
		t.Skip("DAD_JOKE_MONGODB_URI not set")
	}
	if testingDB == nil {
		t.Fatal("mongo testing db not open")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st, err := testingDB.Checkout(ctx)
	if err != nil {
		t.Fatalf("checkout: %v", err)
	}
	return st
}

func TestIntegration_EnsureIndexesIdempotent(t *testing.T) {
	st := openTestStore(t)
	if err := WithCatalogLock(mongoURI(t), func(ctx context.Context) error {
		return st.EnsureIndexes(ctx)
	}); err != nil {
		t.Fatalf("second EnsureIndexes: %v", err)
	}
}

func TestIntegration_CheckoutStartsEmpty(t *testing.T) {
	st := openTestStore(t)
	if err := st.Tenants().Create(context.Background(), &store.Tenant{Name: "left-behind"}); err != nil {
		t.Fatal(err)
	}
	again := openTestStore(t)
	_, err := again.Tenants().GetByName(context.Background(), "left-behind")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after checkout: %v", err)
	}
}

func TestEnsureIndexes_CancelledContext(t *testing.T) {
	st := openTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := st.EnsureIndexes(ctx); err == nil {
		t.Fatal("EnsureIndexes with a cancelled context succeeded")
	}
}

func TestIntegration_TenantTokenMachineAuditCRUD(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	ten := &store.Tenant{Name: "tenant-a"}
	if err := st.Tenants().Create(ctx, ten); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := st.Tenants().Create(ctx, &store.Tenant{Name: "tenant-a"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate tenant err = %v", err)
	}
	got, err := st.Tenants().GetByName(ctx, "tenant-a")
	if err != nil || got.ID != ten.ID {
		t.Fatalf("GetByName: %v %+v", err, got)
	}

	_, prefix, hash, err := tokenhash.Generate(store.TokenKindPAT)
	if err != nil {
		t.Fatal(err)
	}
	tok := &store.Token{
		TenantID: ten.ID, Kind: store.TokenKindPAT, Name: "k", Prefix: prefix, Hash: hash,
	}
	if err := st.Tokens().Create(ctx, tok); err != nil {
		t.Fatalf("create token: %v", err)
	}
	if err := st.Tokens().Create(ctx, &store.Token{
		TenantID: ten.ID, Kind: store.TokenKindPAT, Name: "k2", Prefix: prefix, Hash: hash,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate hash err = %v", err)
	}
	byHash, err := st.Tokens().GetByHash(ctx, store.TokenKindPAT, hash)
	if err != nil || byHash.ID != tok.ID {
		t.Fatalf("GetByHash: %v %+v", err, byHash)
	}

	mach := &store.Machine{
		ID: uuid.NewString(), TenantID: ten.ID, Hostname: "host",
		OSVersion: "win", AgentVersion: "0.0.1", LastSeenAt: time.Now().UTC(),
	}
	if err := st.Machines().Upsert(ctx, mach); err != nil {
		t.Fatalf("upsert machine: %v", err)
	}
	gotM, err := st.Machines().Get(ctx, ten.ID, mach.ID)
	if err != nil || gotM.Hostname != "host" {
		t.Fatalf("Get machine: %v %+v", err, gotM)
	}

	if err := st.Audits().Append(ctx, &store.AuditEntry{
		TenantID: ten.ID, Action: "token.issue", ActorID: "test", Resource: "token:" + tok.ID,
		Details: map[string]string{"prefix": prefix},
	}); err != nil {
		t.Fatalf("audit: %v", err)
	}
	audits, err := st.Audits().ListByTenant(ctx, ten.ID, 10)
	if err != nil || len(audits) != 1 {
		t.Fatalf("list audits: %v %+v", err, audits)
	}
}

func TestIntegration_BootstrapRawKeyNeverPersisted(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	res, err := bootstrap.Run(ctx, st, "boot-tenant")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if !strings.HasPrefix(res.RawKey, "dj_pat_") {
		t.Fatalf("raw key = %q", res.RawKey)
	}

	names, err := st.db.ListCollectionNames(ctx, bson.D{})
	if err != nil {
		t.Fatalf("ListCollectionNames: %v", err)
	}
	for _, name := range names {
		cur, err := st.db.Collection(name).Find(ctx, bson.D{})
		if err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
		for cur.Next(ctx) {
			rawJSON, err := bson.MarshalExtJSON(cur.Current, false, false)
			if err != nil {
				_ = cur.Close(ctx)
				t.Fatalf("marshal: %v", err)
			}
			if strings.Contains(string(rawJSON), res.RawKey) {
				_ = cur.Close(ctx)
				t.Fatalf("raw key found in collection %s document: %s", name, rawJSON)
			}
		}
		err = cur.Err()
		_ = cur.Close(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}

	tok, err := st.Tokens().GetByID(ctx, res.TenantID, res.TokenID)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Hash != tokenhash.Hash(res.RawKey) {
		t.Fatal("hash mismatch")
	}
}

func TestIntegration_EmptyTenantRejected(t *testing.T) {
	st := openTestStore(t)
	if err := st.Tenants().Create(context.Background(), &store.Tenant{Name: "  "}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestIntegration_MachinesCrossTenantSameIDAndUpsertCount(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	tenA := &store.Tenant{Name: "mach-a-" + uuid.NewString()[:8]}
	tenB := &store.Tenant{Name: "mach-b-" + uuid.NewString()[:8]}
	if err := st.Tenants().Create(ctx, tenA); err != nil {
		t.Fatal(err)
	}
	if err := st.Tenants().Create(ctx, tenB); err != nil {
		t.Fatal(err)
	}

	machineID := uuid.NewString()
	now := time.Now().UTC()
	if err := st.Machines().Upsert(ctx, &store.Machine{
		ID: machineID, TenantID: tenA.ID, Hostname: "a",
		OSVersion: "w", AgentVersion: "1", LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Machines().Upsert(ctx, &store.Machine{
		ID: machineID, TenantID: tenB.ID, Hostname: "b",
		OSVersion: "w", AgentVersion: "2", LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	gotA, err := st.Machines().Get(ctx, tenA.ID, machineID)
	if err != nil || gotA.Hostname != "a" {
		t.Fatalf("tenant A: %v %+v", err, gotA)
	}
	gotB, err := st.Machines().Get(ctx, tenB.ID, machineID)
	if err != nil || gotB.Hostname != "b" {
		t.Fatalf("tenant B: %v %+v", err, gotB)
	}

	for i := 0; i < 5; i++ {
		if err := st.Machines().Upsert(ctx, &store.Machine{
			ID: machineID, TenantID: tenA.ID, Hostname: "a-updated",
			OSVersion: "w", AgentVersion: "1.1", LastSeenAt: now.Add(time.Duration(i) * time.Second),
			AppliedPolicyVersion: int32(i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	n, err := st.coll(collMachines).CountDocuments(ctx, bson.D{
		{Key: "tenant_id", Value: tenA.ID},
		{Key: "machine_id", Value: machineID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("document count for (tenantA, machine) = %d, want 1", n)
	}
	total, err := st.coll(collMachines).CountDocuments(ctx, bson.D{})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("total machine docs = %d, want 2 (one per tenant)", total)
	}

	listedA, err := st.Machines().ListByTenant(ctx, tenA.ID)
	if err != nil || len(listedA) != 1 || listedA[0].Hostname != "a-updated" {
		t.Fatalf("list A: %v %+v", err, listedA)
	}
}
