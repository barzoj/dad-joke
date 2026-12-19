package policyassign

import (
	"context"
	"errors"
	"time"

	"github.com/barzoj/dad-joke/internal/appquota"
	"github.com/barzoj/dad-joke/internal/store"
)

// QuotaStatus is one daily-app-quota row for policy-status / MCP.
type QuotaStatus struct {
	SID              string
	LimitMinutes     int
	UsedSeconds      int64
	RemainingSeconds int64
	Days             []string
	WarnMinutes      int
	State            string
	BlockedDate      string
	LocalDate        string
}

// QuotaStatuses evaluates today's quotas for status without writing.
func (s *Service) QuotaStatuses(ctx context.Context, tenantID, machineID string, loc *time.Location, now time.Time) ([]QuotaStatus, error) {
	if s == nil || s.Store == nil {
		return nil, nil
	}
	if loc == nil {
		loc = time.UTC
	}
	if now.IsZero() {
		now = s.now()
	}
	as, err := s.Store.Assignments().Get(ctx, tenantID, machineID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	profiles, err := s.loadProfiles(ctx, as.ProfileIDs)
	if err != nil {
		return nil, err
	}
	cfgs, err := extractQuotaConfigs(as.ProfileIDs, as.Overrides, as.Vars, profiles)
	if err != nil {
		return nil, err
	}
	if len(cfgs) == 0 {
		return nil, nil
	}
	local := now.In(loc)
	localDate := local.Format("2006-01-02")
	weekday := local.Weekday()
	obs, fromFacts, err := s.loadQuotaObservations(ctx, tenantID, machineID, localDate, loc, now)
	if err != nil {
		return nil, err
	}
	prevRows, err := s.Store.QuotaStates().ListByMachine(ctx, tenantID, machineID)
	if err != nil {
		return nil, err
	}
	prevBySID := make(map[string]store.QuotaState, len(prevRows))
	for _, row := range prevRows {
		prevBySID[row.SID] = row
	}
	out := make([]QuotaStatus, 0, len(cfgs))
	for _, cfg := range cfgs {
		used := appquota.UsedSeconds(observationsForSID(obs, cfg.SID, fromFacts), cfg.Rules)
		prev := appquota.Stamp{}
		if row, ok := prevBySID[cfg.SID]; ok {
			prev = appquota.Stamp{BlockedDate: row.BlockedDate, WarnDate: row.WarnDate}
		}
		res := appquota.Evaluate(cfg, used, localDate, weekday, prev)
		out = append(out, QuotaStatus{
			SID:              res.SID,
			LimitMinutes:     res.LimitMinutes,
			UsedSeconds:      res.UsedSeconds,
			RemainingSeconds: res.RemainingSeconds,
			Days:             res.Days,
			WarnMinutes:      res.WarnMinutes,
			State:            res.State,
			BlockedDate:      res.BlockedDate,
			LocalDate:        res.LocalDate,
		})
	}
	return out, nil
}
