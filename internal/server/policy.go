package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

type policyPUTRawKey struct{}

// capturePolicyPUTBody stashes the raw PUT body so unknown fields on
// PolicyDocument can be rejected after oapi-codegen bind (which drops them).
func capturePolicyPUTBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/policy") && r.Body != nil {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				writeRequestBindError(w, r, err)
				return
			}
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
			r = r.WithContext(context.WithValue(r.Context(), policyPUTRawKey{}, body))
		}
		next.ServeHTTP(w, r)
	})
}

func (c *ControlAPI) GetMachinePolicy(ctx context.Context, req controlapi.GetMachinePolicyRequestObject) (controlapi.GetMachinePolicyResponseObject, error) {
	tenantID, err := authctx.TenantID(ctx)
	if err != nil {
		return controlapi.GetMachinePolicy401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	machineID := req.MachineId.String()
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

func (c *ControlAPI) PutMachinePolicy(ctx context.Context, req controlapi.PutMachinePolicyRequestObject) (controlapi.PutMachinePolicyResponseObject, error) {
	tenantID, actorID, errResp := c.requireAuth(ctx)
	if errResp != nil {
		return controlapi.PutMachinePolicy401JSONResponse{Code: errResp.Code, Message: errResp.Message, RequestId: errResp.RequestId}, nil
	}
	if req.Body == nil {
		return controlapi.PutMachinePolicy400JSONResponse{Code: "bad_request", Message: "missing body", RequestId: uuid.NewString()}, nil
	}
	machineID := req.MachineId.String()
	if err := config.ValidateMachineID(machineID); err != nil {
		return controlapi.PutMachinePolicy400JSONResponse{Code: "bad_request", Message: "machine_id must be a UUIDv4", RequestId: uuid.NewString()}, nil
	}
	raw, err := documentJSON(ctx, req.Body)
	if err != nil {
		return controlapi.PutMachinePolicy400JSONResponse{Code: policy.Code, Message: err.Error(), RequestId: uuid.NewString()}, nil
	}
	if err := policy.Validate(raw); err != nil {
		return controlapi.PutMachinePolicy400JSONResponse{Code: policy.Code, Message: err.Error(), RequestId: uuid.NewString()}, nil
	}

	pol := &store.Policy{
		TenantID:  tenantID,
		MachineID: machineID,
		Document:  raw,
		UpdatedAt: c.now(),
	}
	if err := c.Store.Policies().Put(ctx, pol, req.Body.ExpectedVersion); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return controlapi.PutMachinePolicy409JSONResponse{Code: "conflict", Message: "expected_version mismatch", RequestId: uuid.NewString()}, nil
		}
		if errors.Is(err, store.ErrInvalid) {
			return controlapi.PutMachinePolicy400JSONResponse{Code: "bad_request", Message: "invalid policy", RequestId: uuid.NewString()}, nil
		}
		return controlapi.PutMachinePolicy500JSONResponse{Code: "internal_error", Message: "policy write failed", RequestId: uuid.NewString()}, nil
	}

	if err := c.Audit.PolicyCreate(ctx, tenantID, actorID, machineID, pol.Version); err != nil {
		return controlapi.PutMachinePolicy500JSONResponse{Code: "internal_error", Message: "audit failed", RequestId: uuid.NewString()}, nil
	}

	// Best-effort: keep machines.desired_policy_version aligned when enrolled.
	c.syncMachineDesiredVersion(ctx, tenantID, machineID, pol.Version)

	out, err := toControlMachinePolicy(pol)
	if err != nil {
		return controlapi.PutMachinePolicy500JSONResponse{Code: "internal_error", Message: "policy decode failed", RequestId: uuid.NewString()}, nil
	}
	return controlapi.PutMachinePolicy200JSONResponse(out), nil
}

func documentJSON(ctx context.Context, body *controlapi.PutMachinePolicyJSONRequestBody) (json.RawMessage, error) {
	if raw, ok := ctx.Value(policyPUTRawKey{}).([]byte); ok {
		var env struct {
			Document json.RawMessage `json:"document"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, fail("document", "invalid JSON")
		}
		doc := bytes.TrimSpace(env.Document)
		if len(doc) == 0 || string(doc) == "null" {
			return nil, fail("document", "document is required")
		}
		return doc, nil
	}
	if body == nil {
		return nil, fail("document", "document is required")
	}
	raw, err := json.Marshal(body.Document)
	if err != nil {
		return nil, fail("document", "invalid document")
	}
	return raw, nil
}

func fail(field, msg string) *policy.Error {
	return &policy.Error{Field: field, Msg: msg}
}

func (c *ControlAPI) syncMachineDesiredVersion(ctx context.Context, tenantID, machineID string, version int32) {
	m, err := c.Store.Machines().Get(ctx, tenantID, machineID)
	if err != nil {
		return
	}
	m.DesiredPolicyVersion = version
	_ = c.Store.Machines().Upsert(ctx, m)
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
