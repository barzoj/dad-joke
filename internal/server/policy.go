package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

func (c *ControlAPI) GetMachinePolicy(ctx context.Context, req controlapi.GetMachinePolicyRequestObject) (controlapi.GetMachinePolicyResponseObject, error) {
	tenantID, err := authctx.TenantID(ctx)
	if err != nil {
		return controlapi.GetMachinePolicy401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	machineID := req.MachineId.String()
	// Clear stale blocked_date / warn_date on date rollover before serving.
	loc := time.UTC
	if m, mErr := c.Store.Machines().Get(ctx, tenantID, machineID); mErr == nil && m != nil {
		loc = machineZone(m)
	}
	_ = c.evaluateDailyQuotas(ctx, tenantID, machineID, loc, c.now())
	pol, err := c.Store.Policies().Get(ctx, tenantID, machineID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return controlapi.GetMachinePolicy404JSONResponse{Code: "not_found", Message: "policy not found", RequestId: uuid.NewString()}, nil
		}
		return controlapi.GetMachinePolicy500JSONResponse{Code: "internal_error", Message: "policy lookup failed", RequestId: uuid.NewString()}, nil
	}
	out, err := toControlMachinePolicy(pol)
	if err != nil {
		return controlapi.GetMachinePolicy500JSONResponse{Code: "internal_error", Message: "policy decode failed", RequestId: uuid.NewString()}, nil
	}
	return controlapi.GetMachinePolicy200JSONResponse(out), nil
}

func (a *AgentAPI) GetPolicy(ctx context.Context, req agentapi.GetPolicyRequestObject) (agentapi.GetPolicyResponseObject, error) {
	tenantID, err := authctx.TenantID(ctx)
	if err != nil {
		return agentapi.GetPolicy401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	machineID := req.Params.MachineId.String()
	if err := config.ValidateMachineID(machineID); err != nil {
		return agentapi.GetPolicy400JSONResponse{Code: "bad_request", Message: "machine_id must be a UUIDv4", RequestId: uuid.NewString()}, nil
	}
	// Clear stale blocked_date / warn_date on date rollover before serving.
	tz := ""
	if m, mErr := a.Store.Machines().Get(ctx, tenantID, machineID); mErr == nil && m != nil {
		tz = m.TimeZone
	}
	_ = a.evaluateDailyQuotas(ctx, tenantID, machineID, tz, a.now())
	pol, err := a.Store.Policies().Get(ctx, tenantID, machineID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return agentapi.GetPolicy404JSONResponse{Code: "not_found", Message: "policy not found", RequestId: uuid.NewString()}, nil
		}
		return agentapi.GetPolicy500JSONResponse{Code: "internal_error", Message: "policy lookup failed", RequestId: uuid.NewString()}, nil
	}
	out, err := toAgentMachinePolicy(pol)
	if err != nil {
		return agentapi.GetPolicy500JSONResponse{Code: "internal_error", Message: "policy decode failed", RequestId: uuid.NewString()}, nil
	}
	return agentapi.GetPolicy200JSONResponse(out), nil
}

func toControlMachinePolicy(pol *store.Policy) (controlapi.MachinePolicy, error) {
	doc, err := decodeControlPolicyDocument(pol.Document)
	if err != nil {
		return controlapi.MachinePolicy{}, err
	}
	return controlapi.MachinePolicy{
		Version:   pol.Version,
		Document:  doc,
		UpdatedAt: pol.UpdatedAt,
	}, nil
}

func toAgentMachinePolicy(pol *store.Policy) (agentapi.MachinePolicy, error) {
	doc, err := decodeAgentPolicyDocument(pol.Document)
	if err != nil {
		return agentapi.MachinePolicy{}, err
	}
	return agentapi.MachinePolicy{
		Version:   pol.Version,
		Document:  doc,
		UpdatedAt: pol.UpdatedAt,
	}, nil
}

func decodeControlPolicyDocument(raw json.RawMessage) (controlapi.PolicyDocument, error) {
	var doc controlapi.PolicyDocument
	if len(raw) == 0 {
		return emptyControlDocument(), nil
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return controlapi.PolicyDocument{}, fmt.Errorf("decode policy document: %w", err)
	}
	return normalizeControlDocument(doc), nil
}

func decodeAgentPolicyDocument(raw json.RawMessage) (agentapi.PolicyDocument, error) {
	var doc agentapi.PolicyDocument
	if len(raw) == 0 {
		return emptyAgentDocument(), nil
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return agentapi.PolicyDocument{}, fmt.Errorf("decode policy document: %w", err)
	}
	return normalizeAgentDocument(doc), nil
}

func emptyControlDocument() controlapi.PolicyDocument {
	return controlapi.PolicyDocument{
		Schema:  controlapi.N1,
		Machine: []controlapi.PolicyRegistryEntry{},
		Users:   map[string][]controlapi.PolicyRegistryEntry{},
	}
}

func emptyAgentDocument() agentapi.PolicyDocument {
	return agentapi.PolicyDocument{
		Schema:  agentapi.N1,
		Machine: []agentapi.PolicyRegistryEntry{},
		Users:   map[string][]agentapi.PolicyRegistryEntry{},
	}
}

func normalizeControlDocument(doc controlapi.PolicyDocument) controlapi.PolicyDocument {
	if doc.Machine == nil {
		doc.Machine = []controlapi.PolicyRegistryEntry{}
	}
	if doc.Users == nil {
		doc.Users = map[string][]controlapi.PolicyRegistryEntry{}
	}
	return doc
}

func normalizeAgentDocument(doc agentapi.PolicyDocument) agentapi.PolicyDocument {
	if doc.Machine == nil {
		doc.Machine = []agentapi.PolicyRegistryEntry{}
	}
	if doc.Users == nil {
		doc.Users = map[string][]agentapi.PolicyRegistryEntry{}
	}
	return doc
}
