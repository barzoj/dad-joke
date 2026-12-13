package mongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// catalogLockWait is how long one test process waits while another
	// holds the catalog lock. The holder is doing a single EnsureIndexes
	// or dropDatabase; this bound is queueing, not a retry of a failed op.
	catalogLockWait = 2 * time.Minute

	// ensureIndexesBudget is the deadline for one EnsureIndexes (or one
	// dropDatabase) while this process holds the catalog lock, so no other
	// test process is in createIndexes on the same server. An uncontended
	// build of empty collections finishes in seconds. A stuck server still
	// fails the caller when this elapses.
	ensureIndexesBudget = 30 * time.Second
)

// WithCatalogLock runs fn while this process holds the cross-process catalog
// lock for uri. fn receives a fresh ensureIndexesBudget context; that deadline
// does not include time spent waiting for the lock.
func WithCatalogLock(uri string, fn func(context.Context) error) error {
	release, err := acquireCatalogLock(uri)
	if err != nil {
		return err
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), ensureIndexesBudget)
	defer cancel()
	return fn(ctx)
}

func acquireCatalogLock(uri string) (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), catalogLockWait)
	defer cancel()

	f, err := os.OpenFile(catalogLockPath(uri), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("mongo: catalog lock: %w", err)
	}
	for {
		err := tryLock(f)
		if err == nil {
			return func() {
				_ = unlock(f)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, errLockBusy) {
			_ = f.Close()
			return nil, fmt.Errorf("mongo: catalog lock: %w", err)
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("mongo: catalog lock: %w", ctx.Err())
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			return nil, fmt.Errorf("mongo: catalog lock: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

func catalogLockPath(uri string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(uri)))
	return filepath.Join(os.TempDir(), "dadjoke-mongo-catalog-"+hex.EncodeToString(sum[:8])+".lock")
}
