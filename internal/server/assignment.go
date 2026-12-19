package server

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policyassign"
	"github.com/barzoj/dad-joke/internal/policyresolve"
	"github.com/barzoj/dad-joke/internal/schedule"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

func (c *ControlAPI) assignService() *policyassign.Service {
	return &policyassign.Service{Store: c.Store, Now: c.Clock}
}

func (c *ControlAPI) GetMachineAssignment(ctx context.Context, req controlapi.GetMachineAssignmentRequestObject) (controlapi.GetMachineAssignmentResponseObject, error) {
	tenantID, err := authctx.TenantID(ctx)
	if err != nil {
		return controlapi.GetMachineAssignment401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	machineID := req.MachineId.String()
	as, err := c.Store.Assignments().Get(ctx, tenantID, machineID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return controlapi.GetMachineAssignment404JSONResponse{Code: "not_found", Message: "assignment not found", RequestId: uuid.NewString()}, nil
		}
		return controlapi.GetMachineAssignment500JSONResponse{Code: "internal_error", Message: "assignment lookup failed", RequestId: uuid.NewString()}, nil
	}
	out, err := toAPIAssignment(as)
	if err != nil {
		return controlapi.GetMachineAssignment500JSONResponse{Code: "internal_error", Message: "assignment encode failed", RequestId: uuid.NewString()}, nil
	}
	return controlapi.GetMachineAssignment200JSONResponse(out), nil
}

func (c *ControlAPI) PutMachineAssignment(ctx context.Context, req controlapi.PutMachineAssignmentRequestObject) (controlapi.PutMachineAssignmentResponseObject, error) {
	tenantID, _, errResp := c.requireAuth(ctx)
	if errResp != nil {
		return controlapi.PutMachineAssignment401JSONResponse{Code: errResp.Code, Message: errResp.Message, RequestId: errResp.RequestId}, nil
	}
	if req.Body == nil {
		return controlapi.PutMachineAssignment400JSONResponse{Code: "bad_request", Message: "missing body", RequestId: uuid.NewString()}, nil
	}
	machineID := req.MachineId.String()
	if err := config.ValidateMachineID(machineID); err != nil {
		return controlapi.PutMachineAssignment400JSONResponse{Code: "bad_request", Message: "machine_id must be a UUIDv4", RequestId: uuid.NewString()}, nil
	}

	preview := req.Body.Preview != nil && *req.Body.Preview
	overrides := fromAPISettings(req.Body.Overrides)
	vars := fromAPIVars(req.Body.Vars)
	profileIDs := req.Body.ProfileIds
	if profileIDs == nil {
		profileIDs = []string{}
	}

	res, err := c.assignService().Put(ctx, policyassign.PutInput{
		TenantID:        tenantID,
		MachineID:       machineID,
		ExpectedVersion: req.Body.ExpectedVersion,
		ProfileIDs:      profileIDs,
		Overrides:       overrides,
		Vars:            vars,
		Preview:         preview,
	})
	if err != nil {
		return mapAssignPutErr(err), nil
	}

	assignOut, err := toAPIAssignment(&res.Assignment)
	if err != nil {
		return controlapi.PutMachineAssignment500JSONResponse{Code: "internal_error", Message: "assignment encode failed", RequestId: uuid.NewString()}, nil
	}
	polOut, err := toControlMachinePolicy(&res.Policy)
	if err != nil {
		return controlapi.PutMachineAssignment500JSONResponse{Code: "internal_error", Message: "policy encode failed", RequestId: uuid.NewString()}, nil
	}
	return controlapi.PutMachineAssignment200JSONResponse{
		Assignment: assignOut,
		Policy:     polOut,
		Preview:    res.Preview,
	}, nil
}

func mapAssignPutErr(err error) controlapi.PutMachineAssignmentResponseObject {
	// Client 409 is only for a stale assignment expected_version.
	// Internal policy version conflicts are retried inside policyassign and
	// never surface here as 409; persistent policy failure is 5xx (ErrPolicyWrite).
	if errors.Is(err, policyassign.ErrPolicyWrite) {
		return controlapi.PutMachineAssignment500JSONResponse{Code: "internal_error", Message: "policy write failed after assignment", RequestId: uuid.NewString()}
	}
	if errors.Is(err, store.ErrConflict) {
		return controlapi.PutMachineAssignment409JSONResponse{Code: "conflict", Message: "expected_version mismatch", RequestId: uuid.NewString()}
	}
	var re *policyresolve.Error
	if errors.As(err, &re) {
		return controlapi.PutMachineAssignment400JSONResponse{Code: "bad_request", Message: re.Error(), RequestId: uuid.NewString()}
	}
	return controlapi.PutMachineAssignment500JSONResponse{Code: "internal_error", Message: "assignment write failed", RequestId: uuid.NewString()}
}

func (c *ControlAPI) GetMachinePolicyStatus(ctx context.Context, req controlapi.GetMachinePolicyStatusRequestObject) (controlapi.GetMachinePolicyStatusResponseObject, error) {
	tenantID, err := authctx.TenantID(ctx)
	if err != nil {
		return controlapi.GetMachinePolicyStatus401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	machineID := req.MachineId.String()
	if err := config.ValidateMachineID(machineID); err != nil {
		return controlapi.GetMachinePolicyStatus400JSONResponse{Code: "bad_request", Message: "machine_id must be a UUIDv4", RequestId: uuid.NewString()}, nil
	}

	// Cross-tenant / unknown machine → 404 (require machine row OR assignment/policy).
	m, mErr := c.Store.Machines().Get(ctx, tenantID, machineID)
	as, aErr := c.Store.Assignments().Get(ctx, tenantID, machineID)
	pol, pErr := c.Store.Policies().Get(ctx, tenantID, machineID)
	if errors.Is(mErr, store.ErrNotFound) && errors.Is(aErr, store.ErrNotFound) && errors.Is(pErr, store.ErrNotFound) {
		return controlapi.GetMachinePolicyStatus404JSONResponse{Code: "not_found", Message: "machine not found", RequestId: uuid.NewString()}, nil
	}
	if mErr != nil && !errors.Is(mErr, store.ErrNotFound) {
		return controlapi.GetMachinePolicyStatus500JSONResponse{Code: "internal_error", Message: "machine lookup failed", RequestId: uuid.NewString()}, nil
	}
	if aErr != nil && !errors.Is(aErr, store.ErrNotFound) {
		return controlapi.GetMachinePolicyStatus500JSONResponse{Code: "internal_error", Message: "assignment lookup failed", RequestId: uuid.NewString()}, nil
	}
	if pErr != nil && !errors.Is(pErr, store.ErrNotFound) {
		return controlapi.GetMachinePolicyStatus500JSONResponse{Code: "internal_error", Message: "policy lookup failed", RequestId: uuid.NewString()}, nil
	}

	out := controlapi.PolicyStatus{
		MachineId:      req.MachineId,
		DesiredVersion: 0,
		AppliedVersion: 0,
	}
	if m != nil {
		out.AppliedVersion = m.AppliedPolicyVersion
		if m.DesiredPolicyVersion > 0 {
			out.DesiredVersion = m.DesiredPolicyVersion
		}
	}
	if pol != nil {
		out.DesiredVersion = pol.Version
		if pol.SourceRev != nil {
			rev := controlapi.PolicySourceRev{
				AssignmentVersion: pol.SourceRev.AssignmentVersion,
				ProfileVersions:   pol.SourceRev.ProfileVersions,
			}
			if rev.ProfileVersions == nil {
				rev.ProfileVersions = map[string]int32{}
			}
			out.SourceRev = &rev
		}
	}
	if as != nil {
		v := as.Version
		out.AssignmentVersion = &v
	}

	out.LastResult = c.latestPolicyFact(ctx, tenantID, machineID, "policy.result")
	out.LastDrift = c.latestPolicyFact(ctx, tenantID, machineID, "policy.drift")
	loc := machineZone(m)
	now := c.now()
	// Clear stale quota stamps on date rollover before reporting status.
	_ = c.evaluateDailyQuotas(ctx, tenantID, machineID, loc, now)
	if pol != nil {
		// Re-read policy after possible quota recompile.
		if fresh, err := c.Store.Policies().Get(ctx, tenantID, machineID); err == nil {
			pol = fresh
			out.DesiredVersion = pol.Version
		}
		out.ScheduledBlocks = scheduledBlockStatus(pol.Document, loc, now)
	}
	out.DailyAppQuotas = c.dailyAppQuotaStatus(ctx, tenantID, machineID, loc, now)
	return controlapi.GetMachinePolicyStatus200JSONResponse(out), nil
}

func (c *ControlAPI) dailyAppQuotaStatus(ctx context.Context, tenantID, machineID string, loc *time.Location, now time.Time) *[]controlapi.DailyAppQuotaStatus {
	rows, err := c.assignService().QuotaStatuses(ctx, tenantID, machineID, loc, now)
	if err != nil || len(rows) == 0 {
		return nil
	}
	out := make([]controlapi.DailyAppQuotaStatus, 0, len(rows))
	for _, r := range rows {
		item := controlapi.DailyAppQuotaStatus{
			Sid:              r.SID,
			LimitMinutes:     clampInt32(r.LimitMinutes),
			UsedSeconds:      r.UsedSeconds,
			RemainingSeconds: r.RemainingSeconds,
			WarnMinutes:      clampInt32(r.WarnMinutes),
			State:            controlapi.DailyAppQuotaStatusState(r.State),
			LocalDate:        r.LocalDate,
		}
		if len(r.Days) > 0 {
			days := append([]string(nil), r.Days...)
			item.Days = &days
		}
		if r.BlockedDate != "" {
			bd := r.BlockedDate
			item.BlockedDate = &bd
		}
		out = append(out, item)
	}
	return &out
}

func clampInt32(n int) int32 {
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	if n < math.MinInt32 {
		return math.MinInt32
	}
	return int32(n) // #nosec G115 -- clamped to int32 range above
}

func machineZone(m *store.Machine) *time.Location {
	if m == nil || strings.TrimSpace(m.TimeZone) == "" {
		return time.Local
	}
	loc, err := time.LoadLocation(strings.TrimSpace(m.TimeZone))
	if err != nil {
		return time.UTC
	}
	return loc
}

func scheduledBlockStatus(raw json.RawMessage, loc *time.Location, now time.Time) *[]controlapi.ScheduledBlockStatus {
	if len(raw) == 0 {
		return nil
	}
	doc, err := policy.Decode(raw)
	if err != nil || len(doc.ScheduledAppBlocks) == 0 {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	now = now.In(loc)
	out := make([]controlapi.ScheduledBlockStatus, 0, len(doc.ScheduledAppBlocks))
	for _, b := range doc.ScheduledAppBlocks {
		ev, err := schedule.Evaluate(b.Schedule(), now, b.WarnMinutes)
		if err != nil {
			continue
		}
		item := controlapi.ScheduledBlockStatus{
			Sid:    b.SID,
			Active: ev.Active,
		}
		if !ev.NextTransition.IsZero() {
			t := ev.NextTransition.UTC()
			item.NextTransitionAt = &t
		}
		if !ev.NextStart.IsZero() {
			t := ev.NextStart.UTC()
			item.NextStartAt = &t
		}
		if !ev.WarnAt.IsZero() {
			t := ev.WarnAt.UTC()
			item.WarnAt = &t
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return &out
}

func (c *ControlAPI) latestPolicyFact(ctx context.Context, tenantID, machineID, kind string) *controlapi.PolicyFactSummary {
	to := c.now().Add(time.Minute)
	from := to.Add(-30 * 24 * time.Hour)
	page, err := c.Store.Facts().List(ctx, store.FactQuery{
		TenantID:  tenantID,
		MachineID: machineID,
		Kind:      kind,
		From:      from,
		To:        to,
		Limit:     100,
	})
	if err != nil || len(page.Facts) == 0 {
		return nil
	}
	// List is ascending; take the last matching row.
	f := page.Facts[len(page.Facts)-1]
	sum := &controlapi.PolicyFactSummary{Ts: f.TS}
	if len(f.Data) > 0 {
		var data struct {
			Version *int32  `json:"version"`
			Ok      *bool   `json:"ok"`
			Title   *string `json:"title"`
		}
		if err := json.Unmarshal(f.Data, &data); err == nil {
			sum.Version = data.Version
			sum.Ok = data.Ok
			sum.Title = data.Title
		}
	}
	return sum
}

func toAPIAssignment(as *store.Assignment) (controlapi.Assignment, error) {
	mid, err := uuid.Parse(as.MachineID)
	if err != nil {
		return controlapi.Assignment{}, err
	}
	overrides := make([]controlapi.ProfileSetting, 0, len(as.Overrides))
	for _, s := range as.Overrides {
		params := s.Params
		if params == nil {
			params = map[string]any{}
		}
		overrides = append(overrides, controlapi.ProfileSetting{
			DefinitionId: s.DefinitionID,
			State:        controlapi.DadJokeCommonProfileSettingState(s.State),
			Params:       params,
		})
	}
	ids := as.ProfileIDs
	if ids == nil {
		ids = []string{}
	}
	return controlapi.Assignment{
		MachineId:  mid,
		Version:    as.Version,
		ProfileIds: ids,
		Overrides:  overrides,
		Vars:       toAPIVars(as.Vars),
		UpdatedAt:  as.UpdatedAt,
	}, nil
}

func toAPIVars(v store.AssignmentVars) controlapi.AssignmentVars {
	out := controlapi.AssignmentVars{}
	if strings.TrimSpace(v.ChildSID) != "" {
		s := v.ChildSID
		out.CHILDSID = &s
	}
	if strings.TrimSpace(v.ExeSHA256) != "" {
		s := v.ExeSHA256
		out.EXESHA256 = &s
	}
	return out
}

func fromAPIVars(v *controlapi.AssignmentVars) store.AssignmentVars {
	if v == nil {
		return store.AssignmentVars{}
	}
	out := store.AssignmentVars{}
	if v.CHILDSID != nil {
		out.ChildSID = strings.TrimSpace(*v.CHILDSID)
	}
	if v.EXESHA256 != nil {
		out.ExeSHA256 = strings.TrimSpace(*v.EXESHA256)
	}
	return out
}

func fromAPISettings(in *[]controlapi.ProfileSetting) []store.ProfileSetting {
	if in == nil {
		return []store.ProfileSetting{}
	}
	out := make([]store.ProfileSetting, 0, len(*in))
	for _, s := range *in {
		params := s.Params
		if params == nil {
			params = map[string]any{}
		}
		out = append(out, store.ProfileSetting{
			DefinitionID: s.DefinitionId,
			State:        string(s.State),
			Params:       params,
		})
	}
	return out
}
