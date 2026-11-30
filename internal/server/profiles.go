package server

import (
	"context"
	"errors"

	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

func (c *ControlAPI) ListProfiles(ctx context.Context, _ controlapi.ListProfilesRequestObject) (controlapi.ListProfilesResponseObject, error) {
	if _, err := authctx.TenantID(ctx); err != nil {
		return controlapi.ListProfiles401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	profiles, err := c.Store.Profiles().List(ctx)
	if err != nil {
		return controlapi.ListProfiles500JSONResponse{Code: "internal_error", Message: "list failed", RequestId: uuid.NewString()}, nil
	}
	out := make(controlapi.ListProfiles200JSONResponse, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, toAPIProfile(p))
	}
	return out, nil
}

func (c *ControlAPI) GetProfile(ctx context.Context, req controlapi.GetProfileRequestObject) (controlapi.GetProfileResponseObject, error) {
	if _, err := authctx.TenantID(ctx); err != nil {
		return controlapi.GetProfile401JSONResponse{Code: "unauthorized", Message: "missing auth context", RequestId: uuid.NewString()}, nil
	}
	prof, err := c.Store.Profiles().Get(ctx, req.Id)
	if errors.Is(err, store.ErrNotFound) {
		return controlapi.GetProfile404JSONResponse{Code: "not_found", Message: "profile not found", RequestId: uuid.NewString()}, nil
	}
	if err != nil {
		return controlapi.GetProfile500JSONResponse{Code: "internal_error", Message: "get failed", RequestId: uuid.NewString()}, nil
	}
	return controlapi.GetProfile200JSONResponse(toAPIProfile(*prof)), nil
}

func toAPIProfile(p store.Profile) controlapi.Profile {
	settings := make([]controlapi.ProfileSetting, 0, len(p.Settings))
	for _, s := range p.Settings {
		params := s.Params
		if params == nil {
			params = map[string]any{}
		}
		settings = append(settings, controlapi.ProfileSetting{
			DefinitionId: s.DefinitionID,
			State:        controlapi.DadJokeCommonProfileSettingState(s.State),
			Params:       params,
		})
	}
	return controlapi.Profile{
		Id:          p.ID,
		Source:      controlapi.DadJokeCommonProfileSource(p.Source),
		Name:        p.Name,
		Description: p.Description,
		Version:     p.Version,
		Settings:    settings,
		ImportRev:   p.ImportRev,
	}
}
