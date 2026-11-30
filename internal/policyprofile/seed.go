package policyprofile

import (
	"context"
	"errors"
	"fmt"

	"github.com/barzoj/dad-joke/internal/store"
)

// Seed upserts all builtins into the product-global profile store after
// validating each against the catalog. Calling twice with the same
// ImportRev is a no-op (idempotent). Returns profile ids whose stored
// document actually changed (import_rev differed) for assignment fan-out.
func Seed(ctx context.Context, st store.Store) ([]string, error) {
	if st == nil {
		return nil, fmt.Errorf("policyprofile: store is required")
	}
	profiles := Builtins()
	var changed []string
	for i := range profiles {
		p := profiles[i]
		if err := ValidateProfile(&p); err != nil {
			return nil, fmt.Errorf("policyprofile: validate %s: %w", p.ID, err)
		}
		before, err := st.Profiles().Get(ctx, p.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("policyprofile: get %s: %w", p.ID, err)
		}
		if err := st.Profiles().Upsert(ctx, &p); err != nil {
			return nil, fmt.Errorf("policyprofile: seed %s: %w", p.ID, err)
		}
		if before == nil || before.ImportRev != p.ImportRev || before.Version != p.Version {
			changed = append(changed, p.ID)
		}
	}
	return changed, nil
}
