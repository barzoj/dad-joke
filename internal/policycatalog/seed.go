package policycatalog

import (
	"context"
	"fmt"

	"github.com/barzoj/dad-joke/internal/store"
)

// Seed upserts all builtins into the product-global definition store.
// Calling twice with the same ImportRev is a no-op (idempotent).
func Seed(ctx context.Context, st store.Store) error {
	if st == nil {
		return fmt.Errorf("policycatalog: store is required")
	}
	defs := Builtins()
	for i := range defs {
		d := defs[i]
		if err := st.PolicyDefinitions().Upsert(ctx, &d); err != nil {
			return fmt.Errorf("policycatalog: seed %s: %w", d.ID, err)
		}
	}
	return nil
}
