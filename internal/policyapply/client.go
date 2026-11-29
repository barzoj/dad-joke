package policyapply

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/config"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (l *Loop) defaultNewClient(backendURL string) (API, error) {
	if err := config.ValidateBackendURL(backendURL); err != nil {
		return nil, err
	}
	httpClient := l.HTTPClient
	if httpClient == nil {
		httpClient = newHTTPClient()
	}
	return agentapi.NewClientWithResponses(backendURL, agentapi.WithHTTPClient(httpClient))
}

func fetchPolicy(ctx context.Context, api API, cfg config.Config) (json.RawMessage, int32, int, error) {
	var machineID openapi_types.UUID
	if err := machineID.UnmarshalText([]byte(cfg.MachineID)); err != nil {
		return nil, 0, 0, fmt.Errorf("machine_id: %w", err)
	}
	resp, err := api.GetPolicyWithResponse(ctx, &agentapi.GetPolicyParams{MachineId: machineID}, bearerEditor(cfg.Token))
	if err != nil {
		return nil, 0, 0, err
	}
	status := resp.StatusCode()
	if status != http.StatusOK {
		return nil, 0, status, nil
	}
	var env struct {
		Version  int32           `json:"version"`
		Document json.RawMessage `json:"document"`
	}
	if err := json.Unmarshal(resp.Body, &env); err != nil {
		return nil, 0, status, fmt.Errorf("policy body: %w", err)
	}
	if len(env.Document) == 0 {
		return nil, env.Version, status, fmt.Errorf("policy body: missing document")
	}
	return env.Document, env.Version, status, nil
}

func bearerEditor(token string) agentapi.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		if token == "" {
			return fmt.Errorf("agent token is empty")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
}
