// Package enroll verifies an agent token against AgentAPI at install time.
//
// It reuses POST /v1/heartbeat (no new endpoint). Kept separate from
// internal/heartbeat so the installer can call it without an import cycle
// (heartbeat already imports installer for DefaultPaths).
package enroll

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/agenthttp"
	"github.com/barzoj/dad-joke/internal/buildinfo"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/tzmap"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

// Verify posts one AgentAPI heartbeat with cfg.Token. Empty backend_url is a
// no-op. HTTP 401/403 returns a clear rejection error; any other non-200 or
// transport failure also fails closed so install does not leave a silently
// broken service.
//
// appliedPolicyVersion is reported on the heartbeat so a reinstall/token
// rotation does not wipe the server's stored applied version (heartbeat upsert
// replaces that field). Pass the local policy manifest's applied_version, or 0
// on first enroll / when the manifest is missing, corrupt, or negative (same
// as a running agent with no readable manifest).
func Verify(ctx context.Context, cfg config.Config, appliedPolicyVersion int32) error {
	backend := strings.TrimSpace(cfg.BackendURL)
	if backend == "" {
		return nil
	}
	if err := config.ValidateBackendURL(backend); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if err := config.ValidateTokenArg(cfg.Token); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if err := config.ValidateMachineID(cfg.MachineID); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}

	client, err := agentapi.NewClientWithResponses(backend, agentapi.WithHTTPClient(agenthttp.NewClient()))
	if err != nil {
		return fmt.Errorf("enroll: create client: %w", err)
	}

	var machineID openapi_types.UUID
	if err := machineID.UnmarshalText([]byte(cfg.MachineID)); err != nil {
		return fmt.Errorf("enroll: machine_id: %w", err)
	}
	hostname, err := osHostname()
	if err != nil {
		hostname = "unknown"
	}
	zone, offset := tzmap.Resolve(nowUTC())
	body := agentapi.PostHeartbeatJSONRequestBody{
		MachineId:            machineID,
		AgentVersion:         buildinfo.Version,
		Hostname:             hostname,
		OsVersion:            osVersion(),
		AppliedPolicyVersion: appliedPolicyVersion,
		TimeZone:             zone,
		UtcOffsetMinutes:     &offset,
	}
	resp, err := client.PostHeartbeatWithResponse(ctx, body, agenthttp.BearerEditor(cfg.Token))
	if err != nil {
		return fmt.Errorf("enroll: heartbeat failed: %w", err)
	}
	switch resp.StatusCode() {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("enroll: agent token rejected by server (HTTP %d)", resp.StatusCode())
	default:
		return fmt.Errorf("enroll: heartbeat failed (HTTP %d)", resp.StatusCode())
	}
}
