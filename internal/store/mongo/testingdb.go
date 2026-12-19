package mongo

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// TestingDB is one database for a test process. Indexes are built once under
// the catalog lock. Checkout deletes documents and leaves the indexes in
// place so each test starts empty without another createIndexes.
type TestingDB struct {
	st  *Store
	uri string
}

// WaitReady pings Mongo until it answers or budget elapses. It does not
// retry a failed test assertion: when budget runs out the caller fails.
func WaitReady(uri string, budget time.Duration) error {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return fmt.Errorf("mongo: URI is required")
	}
	if budget <= 0 {
		return fmt.Errorf("mongo: ready budget must be > 0")
	}
	deadline := time.Now().Add(budget)
	var last error
	for {
		remain := time.Until(deadline)
		if remain <= 0 {
			if last == nil {
				last = fmt.Errorf("deadline exceeded")
			}
			return fmt.Errorf("mongo: not ready after %s: %w", budget, last)
		}
		attempt := 2 * time.Second
		if remain < attempt {
			attempt = remain
		}
		ctx, cancel := context.WithTimeout(context.Background(), attempt)
		st, err := Open(ctx, Config{URI: uri, Database: "admin"})
		cancel()
		if err == nil {
			_ = st.Close(context.Background())
			return nil
		}
		last = err
		if time.Until(deadline) <= 0 {
			return fmt.Errorf("mongo: not ready after %s: %w", budget, last)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// OpenTestingDB connects, builds indexes once under the catalog lock, and
// returns a database reused by Checkout. ctx bounds the dial and ping only.
func OpenTestingDB(ctx context.Context, uri, dbName string) (*TestingDB, error) {
	uri = strings.TrimSpace(uri)
	dbName = strings.TrimSpace(dbName)
	if uri == "" {
		return nil, fmt.Errorf("mongo: URI is required")
	}
	if dbName == "" {
		return nil, fmt.Errorf("mongo: database name is required")
	}
	st, err := Open(ctx, Config{URI: uri, Database: dbName})
	if err != nil {
		return nil, err
	}
	if err := WithCatalogLock(uri, func(opCtx context.Context) error {
		return st.EnsureIndexes(opCtx)
	}); err != nil {
		_ = st.Close(context.Background())
		return nil, err
	}
	return &TestingDB{st: st, uri: uri}, nil
}

// Checkout removes every document and returns the shared store.
// The catalog lock is held only for the delete, so a clear does not overlap
// another process's createIndexes. ctx is not the lock-wait deadline.
func (d *TestingDB) Checkout(ctx context.Context) (*Store, error) {
	if d == nil || d.st == nil {
		return nil, fmt.Errorf("mongo: testing db not open")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := acquireCatalogLock(d.uri)
	if err != nil {
		return nil, err
	}
	defer release()
	opCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := d.st.clearDocuments(opCtx); err != nil {
		return nil, err
	}
	return d.st, nil
}

// Close drops the database under the catalog lock and disconnects.
func (d *TestingDB) Close(context.Context) error {
	if d == nil || d.st == nil {
		return nil
	}
	err := WithCatalogLock(d.uri, func(opCtx context.Context) error {
		return d.st.db.Drop(opCtx)
	})
	cerr := d.st.Close(context.Background())
	if err != nil {
		return err
	}
	return cerr
}

func (s *Store) clearDocuments(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("mongo: not connected")
	}
	names := []string{
		collTenants,
		collUsers,
		collUserIdentities,
		collSessions,
		collPasswordResets,
		collOAuthClients,
		collOAuthAuthCodes,
		collOAuthTokens,
		collTokens,
		collMachines,
		collPolicies,
		collAssignments,
		collPolicyDefinitions,
		collProfiles,
		collJobs,
		collEvents,
		collFacts,
		collUsageDaily,
		collQuotaStates,
		collAuditLogs,
	}
	for _, name := range names {
		if _, err := s.coll(name).DeleteMany(ctx, bson.D{}); err != nil {
			return fmt.Errorf("mongo: clear %s: %w", name, err)
		}
	}
	return nil
}
