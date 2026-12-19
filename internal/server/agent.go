package server

import (
	"context"
	"errors"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/audit"
	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/usage"
	"github.com/google/uuid"
)

// AgentAPI implements agentapi.StrictServerInterface.
type AgentAPI struct {
	Store              store.Store
	Audit              audit.Logger
	Clock              func() time.Time
	FactsRetentionDays int // 1..365; 0 → store.FactRetentionDaysDefault
}

func (a *AgentAPI) now() time.Time {
	if a.Clock != nil {
		return a.Clock().UTC()
	}
	return time.Now().UTC()
}

func (a *AgentAPI) factsRetentionDays() int {
	if a != nil && a.FactsRetentionDays >= store.FactRetentionDaysMin && a.FactsRetentionDays <= store.FactRetentionDaysMax {
		return a.FactsRetentionDays
	}
	return store.FactRetentionDaysDefault
}

func (a *AgentAPI) GetHealthz(context.Context, agentapi.GetHealthzRequestObject) (agentapi.GetHealthzResponseObject, error) {
	return agentapi.GetHealthz200JSONResponse{Status: agentapi.Ok}, nil
}

func (a *AgentAPI) PostHeartbeat(ctx context.Context, req agentapi.PostHeartbeatRequestObject) (agentapi.PostHeartbeatResponseObject, error) {
	tenantID, err := authctx.TenantID(ctx)
	if err != nil {
		return agentapi.PostHeartbeat401JSONResponse{
			Code:      "unauthorized",
			Message:   "missing auth context",
			RequestId: uuid.NewString(),
		}, nil
	}
	if req.Body == nil {
		return agentapi.PostHeartbeat400JSONResponse{
			Code:      "bad_request",
			Message:   "missing body",
			RequestId: uuid.NewString(),
		}, nil
	}
	body := req.Body
	machineID := body.MachineId.String()
	if err := config.ValidateMachineID(machineID); err != nil {
		return agentapi.PostHeartbeat400JSONResponse{
			Code:      "bad_request",
			Message:   "machine_id must be a UUIDv4",
			RequestId: uuid.NewString(),
		}, nil
	}
	if err := validateMachineTimeZone(body.TimeZone, body.UtcOffsetMinutes); err != nil {
		return agentapi.PostHeartbeat400JSONResponse{
			Code:      "bad_request",
			Message:   err.Error(),
			RequestId: uuid.NewString(),
		}, nil
	}
	if err := usage.LoadZone(body.TimeZone); err != nil {
		return agentapi.PostHeartbeat400JSONResponse{
			Code:      "bad_request",
			Message:   err.Error(),
			RequestId: uuid.NewString(),
		}, nil
	}
	now := a.now()

	mach := &store.Machine{
		ID:                   machineID,
		TenantID:             tenantID,
		Hostname:             body.Hostname,
		OSVersion:            body.OsVersion,
		AgentVersion:         body.AgentVersion,
		LastSeenAt:           now,
		AppliedPolicyVersion: body.AppliedPolicyVersion,
		DesiredPolicyVersion: 0,
		TimeZone:             body.TimeZone,
	}
	if err := a.Store.Machines().Upsert(ctx, mach); err != nil {
		return agentapi.PostHeartbeat500JSONResponse{
			Code:      "internal_error",
			Message:   "machine upsert failed",
			RequestId: uuid.NewString(),
		}, nil
	}

	// Date-rollover clear of quota stamps (uses heartbeat time_zone).
	_ = a.evaluateDailyQuotas(ctx, tenantID, machineID, body.TimeZone, now)

	desired := int32(0)
	pol, err := a.Store.Policies().Get(ctx, tenantID, machineID)
	if err == nil {
		desired = pol.Version
		mach.DesiredPolicyVersion = desired
		_ = a.Store.Machines().Upsert(ctx, mach)
	} else if !errors.Is(err, store.ErrNotFound) {
		return agentapi.PostHeartbeat500JSONResponse{
			Code:      "internal_error",
			Message:   "policy lookup failed",
			RequestId: uuid.NewString(),
		}, nil
	}

	pending, err := a.Store.Jobs().ListPendingIDs(ctx, tenantID, machineID, now)
	if err != nil {
		return agentapi.PostHeartbeat500JSONResponse{
			Code:      "internal_error",
			Message:   "pending jobs failed",
			RequestId: uuid.NewString(),
		}, nil
	}
	if pending == nil {
		pending = []string{}
	}

	return agentapi.PostHeartbeat200JSONResponse{
		ServerTime:           now,
		DesiredPolicyVersion: desired,
		PendingJobIds:        pending,
	}, nil
}

var _ agentapi.StrictServerInterface = (*AgentAPI)(nil)
