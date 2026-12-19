package server

import (
	"context"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/policyassign"
)

func (a *AgentAPI) assignService() *policyassign.Service {
	return &policyassign.Service{Store: a.Store, Now: a.Clock}
}

// evaluateDailyQuotas re-evaluates durable quota stamps and recompiles policy
// when stamps change. Never bumps assignment_version.
func (a *AgentAPI) evaluateDailyQuotas(ctx context.Context, tenantID, machineID, timeZone string, now time.Time) error {
	loc := time.UTC
	if tz := strings.TrimSpace(timeZone); tz != "" {
		if loaded, err := time.LoadLocation(tz); err == nil {
			loc = loaded
		}
	} else if m, err := a.Store.Machines().Get(ctx, tenantID, machineID); err == nil && m != nil {
		if loaded, err := time.LoadLocation(strings.TrimSpace(m.TimeZone)); err == nil {
			loc = loaded
		}
	}
	return a.assignService().EvaluateAndRecompile(ctx, tenantID, machineID, loc, now)
}

func (c *ControlAPI) evaluateDailyQuotas(ctx context.Context, tenantID, machineID string, loc *time.Location, now time.Time) error {
	if loc == nil {
		loc = time.UTC
	}
	return c.assignService().EvaluateAndRecompile(ctx, tenantID, machineID, loc, now)
}
