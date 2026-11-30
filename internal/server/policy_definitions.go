package server

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

func (c *ControlAPI) ListPolicyDefinitions(ctx context.Context, req controlapi.ListPolicyDefinitionsRequestObject) (controlapi.ListPolicyDefinitionsResponseObject, error) {
	if _, err := authctx.TenantID(ctx); err != nil {
		return controlapi.ListPolicyDefinitions401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	var (
		defs []store.PolicyDefinition
		err  error
	)
	q := ""
	if req.Params.Q != nil {
		q = *req.Params.Q
	}
	if q != "" {
		defs, err = c.Store.PolicyDefinitions().Search(ctx, q)
	} else {
		defs, err = c.Store.PolicyDefinitions().List(ctx)
	}
	if err != nil {
		return controlapi.ListPolicyDefinitions500JSONResponse{Code: "internal_error", Message: "list failed", RequestId: uuid.NewString()}, nil
	}
	out := make(controlapi.ListPolicyDefinitions200JSONResponse, 0, len(defs))
	for _, d := range defs {
		api, err := toAPIDefinition(d)
		if err != nil {
			return controlapi.ListPolicyDefinitions500JSONResponse{Code: "internal_error", Message: "encode failed", RequestId: uuid.NewString()}, nil
		}
		out = append(out, api)
	}
	return out, nil
}

func (c *ControlAPI) GetPolicyDefinition(ctx context.Context, req controlapi.GetPolicyDefinitionRequestObject) (controlapi.GetPolicyDefinitionResponseObject, error) {
	if _, err := authctx.TenantID(ctx); err != nil {
		return controlapi.GetPolicyDefinition401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	def, err := c.Store.PolicyDefinitions().Get(ctx, req.Id)
	if errors.Is(err, store.ErrNotFound) {
		return controlapi.GetPolicyDefinition404JSONResponse{Code: "not_found", Message: "policy definition not found", RequestId: uuid.NewString()}, nil
	}
	if err != nil {
		return controlapi.GetPolicyDefinition500JSONResponse{Code: "internal_error", Message: "get failed", RequestId: uuid.NewString()}, nil
	}
	api, err := toAPIDefinition(*def)
	if err != nil {
		return controlapi.GetPolicyDefinition500JSONResponse{Code: "internal_error", Message: "encode failed", RequestId: uuid.NewString()}, nil
	}
	return controlapi.GetPolicyDefinition200JSONResponse(api), nil
}

func toAPIDefinition(d store.PolicyDefinition) (controlapi.PolicyDefinition, error) {
	schema := map[string]any{}
	if len(d.ParamsSchema) > 0 {
		if err := json.Unmarshal(d.ParamsSchema, &schema); err != nil {
			return controlapi.PolicyDefinition{}, err
		}
	}
	emits := d.Emits
	if emits == nil {
		emits = []string{}
	}
	return controlapi.PolicyDefinition{
		Id:           d.ID,
		Source:       controlapi.DadJokeCommonPolicyDefinitionSource(d.Source),
		Class:        controlapi.DadJokeCommonPolicyDefinitionClass(d.Class),
		DisplayName:  d.DisplayName,
		Explain:      d.Explain,
		ParamsSchema: schema,
		Emits:        emits,
		ImportRev:    d.ImportRev,
	}, nil
}
