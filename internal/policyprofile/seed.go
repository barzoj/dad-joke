package policyprofile

import (
	"context"
	"fmt"

	"github.com/barzoj/dad-joke/internal/store"
)

// Seed upserts all builtins into the product-global profile store after
// validating each against the catalog. Calling twice with the same
// ImportRev is a no-op (idempotent).
func Seed(ctx context.Context, st store.Store) error {
	if st == nil {
		return fmt.Errorf("policyprofile: store is required")
	}
	profiles := Builtins()
	for i := range profiles {
		p := profiles[i]
		if err := ValidateProfile(&p); err != nil {
			return fmt.Errorf("policyprofile: validate %s: %w", p.ID, err)
		}
		if err := st.Profiles().Upsert(ctx, &p); err != nil {
			return fmt.Errorf("policyprofile: seed %s: %w", p.ID, err)
		}
	}
	return nil
}
