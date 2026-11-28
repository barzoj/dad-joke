//go:build !windows

package fg

import "context"

type stubSource struct{}

// DefaultSource returns a stub that always yields an empty sample.
func DefaultSource() Source { return stubSource{} }

func (stubSource) Foreground(context.Context) (Sample, error) {
	return Empty(0), nil
}
