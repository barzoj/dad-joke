package apigen_test

import (
	"context"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/gen/go/controlapi"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func mustUUID(s string) openapi_types.UUID {
	var id openapi_types.UUID
	if err := id.UnmarshalText([]byte(s)); err != nil {
		panic(err)
	}
	return id
}

func ptrInt32(v int32) *int32 { return &v }

// agentStub implements agentapi.StrictServerInterface for contract round-trips.
// Mode switches exercise ErrorResponse shapes (401 / 429) without product logic.
type agentStub struct {
	mode string // "", "unauthorized", "rate_limited"
}

func (s agentStub) GetHealthz(context.Context, agentapi.GetHealthzRequestObject) (agentapi.GetHealthzResponseObject, error) {
	return agentapi.GetHealthz200JSONResponse{Status: agentapi.Ok}, nil
}

func (s agentStub) ClaimJob(_ context.Context, req agentapi.ClaimJobRequestObject) (agentapi.ClaimJobResponseObject, error) {
	if s.mode == "unauthorized" {
		return agentapi.ClaimJob401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid agent token", RequestId: "req-claim-401",
		}, nil
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	machineID := mustUUID("33333333-3333-4333-8333-333333333333")
	if req.Body != nil {
		machineID = req.Body.MachineId
	}
	return agentapi.ClaimJob200JSONResponse{
		Id:             req.Id,
		MachineId:      machineID,
		Status:         agentapi.DadJokeCommonJobStatusRunning,
		Type:           agentapi.Cmd,
		Payload:        "echo hi",
		TimeoutSeconds: nil,
		ExitCode:       nil,
		Stdout:         "",
		Stderr:         "",
		CreatedAt:      now,
		ExpiresAt:      now.Add(time.Hour),
		ClaimedAt:      &now,
	}, nil
}

func (s agentStub) PostJobResult(context.Context, agentapi.PostJobResultRequestObject) (agentapi.PostJobResultResponseObject, error) {
	if s.mode == "conflict" {
		return agentapi.PostJobResult409JSONResponse{
			Code: "conflict", Message: "job not completable", RequestId: "req-result-409",
		}, nil
	}
	return agentapi.PostJobResult204Response{}, nil
}

func (s agentStub) GetPolicy(_ context.Context, _ agentapi.GetPolicyRequestObject) (agentapi.GetPolicyResponseObject, error) {
	switch s.mode {
	case "unauthorized":
		return agentapi.GetPolicy401JSONResponse{
			Code:      "unauthorized",
			Message:   "missing or invalid agent token",
			RequestId: "req-agent-policy-401",
		}, nil
	case "not_found":
		return agentapi.GetPolicy404JSONResponse{
			Code:      "not_found",
			Message:   "policy not found",
			RequestId: "req-agent-policy-404",
		}, nil
	}
	return agentapi.GetPolicy200JSONResponse{
		Version:   1,
		Document:  sampleAgentPolicyDocument(),
		UpdatedAt: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
	}, nil
}

func (s agentStub) PostEvents(context.Context, agentapi.PostEventsRequestObject) (agentapi.PostEventsResponseObject, error) {
	if s.mode == "unauthorized" {
		return agentapi.PostEvents401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid agent token", RequestId: "req-events-401",
		}, nil
	}
	if s.mode == "bad_request" {
		return agentapi.PostEvents400JSONResponse{
			Code: "bad_request", Message: "invalid event batch", RequestId: "req-events-400",
		}, nil
	}
	return agentapi.PostEvents204Response{}, nil
}

func (s agentStub) PostFacts(_ context.Context, req agentapi.PostFactsRequestObject) (agentapi.PostFactsResponseObject, error) {
	switch s.mode {
	case "unauthorized":
		return agentapi.PostFacts401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid agent token", RequestId: "req-facts-401",
		}, nil
	case "rate_limited":
		return agentapi.PostFacts429JSONResponse{
			Body: agentapi.ErrorResponse{
				Code: "rate_limited", Message: "too many fact batches", RequestId: "req-facts-429",
			},
			Headers: agentapi.PostFacts429ResponseHeaders{RetryAfter: "15"},
		}, nil
	case "bad_request":
		return agentapi.PostFacts400JSONResponse{
			Code: "bad_request", Message: "invalid fact batch", RequestId: "req-facts-400",
		}, nil
	}
	seq := int64(1)
	if req.Body != nil {
		seq = req.Body.Seq
	}
	return agentapi.PostFacts200JSONResponse{
		AcceptedSeq: seq,
		Duplicate:   false,
	}, nil
}

func (s agentStub) PostHeartbeat(_ context.Context, req agentapi.PostHeartbeatRequestObject) (agentapi.PostHeartbeatResponseObject, error) {
	switch s.mode {
	case "unauthorized":
		return agentapi.PostHeartbeat401JSONResponse{
			Code:      "unauthorized",
			Message:   "missing or invalid agent token",
			RequestId: "req-agent-401",
		}, nil
	case "rate_limited":
		return agentapi.PostHeartbeat429JSONResponse{
			Body: agentapi.ErrorResponse{
				Code:      "rate_limited",
				Message:   "too many heartbeats",
				RequestId: "req-agent-429",
			},
			Headers: agentapi.PostHeartbeat429ResponseHeaders{RetryAfter: "30"},
		}, nil
	}
	body := req.Body
	if body == nil {
		return agentapi.PostHeartbeat400JSONResponse{
			Code:      "bad_request",
			Message:   "missing body",
			RequestId: "req-agent-400",
		}, nil
	}
	return agentapi.PostHeartbeat200JSONResponse{
		ServerTime:           time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		DesiredPolicyVersion: body.AppliedPolicyVersion,
		PendingJobIds:        []string{"job-1"},
	}, nil
}

// controlStub implements controlapi.StrictServerInterface for contract round-trips.
type controlStub struct {
	mode string // "", "unauthorized", "rate_limited", "not_found"
}

func (s controlStub) GetHealthz(context.Context, controlapi.GetHealthzRequestObject) (controlapi.GetHealthzResponseObject, error) {
	return controlapi.GetHealthz200JSONResponse{Status: controlapi.HealthResponseStatusOk}, nil
}

func (s controlStub) CreateAgentToken(_ context.Context, req controlapi.CreateAgentTokenRequestObject) (controlapi.CreateAgentTokenResponseObject, error) {
	if errResp, ok := s.errCreateAgentToken(); ok {
		return errResp, nil
	}
	name := ""
	if req.Body != nil {
		name = req.Body.Name
	}
	id := mustUUID("11111111-1111-4111-8111-111111111111")
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.CreateAgentToken201JSONResponse{
		Id:         id,
		Name:       name,
		Prefix:     "dj_agt_",
		Token:      "dj_agt_" + strings.Repeat("a", 64),
		CreatedAt:  now,
		LastUsedAt: nil,
		ExpiresAt:  nil,
	}, nil
}

func (s controlStub) errCreateAgentToken() (controlapi.CreateAgentTokenResponseObject, bool) {
	switch s.mode {
	case "unauthorized":
		return controlapi.CreateAgentToken401JSONResponse{
			Code:      "unauthorized",
			Message:   "missing or invalid control token",
			RequestId: "req-ctrl-401",
		}, true
	case "rate_limited":
		return controlapi.CreateAgentToken429JSONResponse{
			Body: controlapi.ErrorResponse{
				Code:      "rate_limited",
				Message:   "too many token creates",
				RequestId: "req-ctrl-429",
			},
			Headers: controlapi.CreateAgentToken429ResponseHeaders{RetryAfter: "60"},
		}, true
	}
	return nil, false
}

func (s controlStub) ListAgentTokens(context.Context, controlapi.ListAgentTokensRequestObject) (controlapi.ListAgentTokensResponseObject, error) {
	id := mustUUID("11111111-1111-4111-8111-111111111111")
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.ListAgentTokens200JSONResponse{
		{
			Id:         id,
			Name:       "default",
			Prefix:     "dj_agt_",
			CreatedAt:  now,
			LastUsedAt: nil,
			RevokedAt:  nil,
			ExpiresAt:  nil,
		},
	}, nil
}

func (s controlStub) DeleteAgentToken(context.Context, controlapi.DeleteAgentTokenRequestObject) (controlapi.DeleteAgentTokenResponseObject, error) {
	return controlapi.DeleteAgentToken204Response{}, nil
}

func (s controlStub) CreateApiKey(_ context.Context, req controlapi.CreateApiKeyRequestObject) (controlapi.CreateApiKeyResponseObject, error) {
	name := ""
	if req.Body != nil {
		name = req.Body.Name
	}
	id := mustUUID("22222222-2222-4222-8222-222222222222")
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.CreateApiKey201JSONResponse{
		Id:         id,
		Name:       name,
		Prefix:     "dj_pat_",
		Token:      "dj_pat_" + strings.Repeat("b", 64),
		CreatedAt:  now,
		LastUsedAt: nil,
		ExpiresAt:  nil,
	}, nil
}

func (s controlStub) ListApiKeys(context.Context, controlapi.ListApiKeysRequestObject) (controlapi.ListApiKeysResponseObject, error) {
	id := mustUUID("22222222-2222-4222-8222-222222222222")
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.ListApiKeys200JSONResponse{
		{
			Id:         id,
			Name:       "mcp",
			Prefix:     "dj_pat_",
			CreatedAt:  now,
			LastUsedAt: nil,
			RevokedAt:  nil,
			ExpiresAt:  nil,
		},
	}, nil
}

func (s controlStub) DeleteApiKey(context.Context, controlapi.DeleteApiKeyRequestObject) (controlapi.DeleteApiKeyResponseObject, error) {
	return controlapi.DeleteApiKey204Response{}, nil
}

func (s controlStub) ListMachines(context.Context, controlapi.ListMachinesRequestObject) (controlapi.ListMachinesResponseObject, error) {
	return controlapi.ListMachines200JSONResponse{sampleMachine()}, nil
}

func (s controlStub) GetMachine(_ context.Context, req controlapi.GetMachineRequestObject) (controlapi.GetMachineResponseObject, error) {
	if s.mode == "not_found" {
		return controlapi.GetMachine404JSONResponse{
			Code:      "not_found",
			Message:   "machine not found",
			RequestId: "req-machine-404",
		}, nil
	}
	m := sampleMachine()
	m.MachineId = req.MachineId
	return controlapi.GetMachine200JSONResponse(m), nil
}

func (s controlStub) GetMachinePolicy(_ context.Context, _ controlapi.GetMachinePolicyRequestObject) (controlapi.GetMachinePolicyResponseObject, error) {
	if s.mode == "not_found" {
		return controlapi.GetMachinePolicy404JSONResponse{
			Code:      "not_found",
			Message:   "policy not found",
			RequestId: "req-policy-404",
		}, nil
	}
	return controlapi.GetMachinePolicy200JSONResponse{
		Version:   2,
		Document:  sampleControlPolicyDocument(),
		UpdatedAt: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
	}, nil
}

func (s controlStub) CreateMachineJob(_ context.Context, req controlapi.CreateMachineJobRequestObject) (controlapi.CreateMachineJobResponseObject, error) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	payload := "echo hi"
	expires := now.Add(time.Hour)
	if req.Body != nil {
		payload = req.Body.Payload
		expires = req.Body.ExpiresAt
	}
	jobType := controlapi.Cmd
	if req.Body != nil {
		jobType = req.Body.Type
	}
	return controlapi.CreateMachineJob201JSONResponse{
		Id:             mustUUID("66666666-6666-4666-8666-666666666666"),
		MachineId:      req.MachineId,
		Status:         controlapi.Pending,
		Type:           jobType,
		Payload:        payload,
		TimeoutSeconds: nil,
		ExitCode:       nil,
		Stdout:         "",
		Stderr:         "",
		CreatedAt:      now,
		ExpiresAt:      expires,
	}, nil
}

func (s controlStub) ListMachineEvents(_ context.Context, req controlapi.ListMachineEventsRequestObject) (controlapi.ListMachineEventsResponseObject, error) {
	if s.mode == "unauthorized" {
		return controlapi.ListMachineEvents401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid control token", RequestId: "req-events-401",
		}, nil
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.ListMachineEvents200JSONResponse{
		Events: []controlapi.MachineEvent{
			{
				EventId: "e-1",
				Ts:      now,
				Type:    "start",
				Payload: map[string]any{"ok": true},
			},
		},
	}, nil
}

func (s controlStub) GetMachineUsage(_ context.Context, req controlapi.GetMachineUsageRequestObject) (controlapi.GetMachineUsageResponseObject, error) {
	switch s.mode {
	case "unauthorized":
		return controlapi.GetMachineUsage401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid control token", RequestId: "req-usage-401",
		}, nil
	case "rate_limited":
		return controlapi.GetMachineUsage429JSONResponse{
			Body: controlapi.ErrorResponse{
				Code: "rate_limited", Message: "too many usage reads", RequestId: "req-usage-429",
			},
			Headers: controlapi.GetMachineUsage429ResponseHeaders{RetryAfter: "20"},
		}, nil
	case "not_found":
		return controlapi.GetMachineUsage404JSONResponse{
			Code: "not_found", Message: "machine not found", RequestId: "req-usage-404",
		}, nil
	}
	return controlapi.GetMachineUsage200JSONResponse{
		Date:     req.Params.Date,
		TimeZone: "UTC",
		Apps: []controlapi.AppUsage{
			{Exe: "notepad.exe", Seconds: 12, FgSeconds: 5},
		},
	}, nil
}

func (s controlStub) ListMachineFacts(_ context.Context, req controlapi.ListMachineFactsRequestObject) (controlapi.ListMachineFactsResponseObject, error) {
	switch s.mode {
	case "unauthorized":
		return controlapi.ListMachineFacts401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid control token", RequestId: "req-facts-401",
		}, nil
	case "rate_limited":
		return controlapi.ListMachineFacts429JSONResponse{
			Body: controlapi.ErrorResponse{
				Code: "rate_limited", Message: "too many fact reads", RequestId: "req-facts-429",
			},
			Headers: controlapi.ListMachineFacts429ResponseHeaders{RetryAfter: "20"},
		}, nil
	case "not_found":
		return controlapi.ListMachineFacts404JSONResponse{
			Code: "not_found", Message: "machine not found", RequestId: "req-facts-404",
		}, nil
	}
	title := "экран 🎮"
	exe := controlapi.DadJokeCommonExeName("msedge.exe")
	idle := int32(0)
	pid := int32(42)
	return controlapi.ListMachineFacts200JSONResponse{
		Facts: []controlapi.MachineFact{
			{
				Ts:     req.Params.From,
				Kind:   controlapi.FgSample,
				Plugin: "sensor",
				DurS:   60,
				Exe:    &exe,
				Pid:    &pid,
				Title:  &title,
				IdleS:  &idle,
			},
		},
	}, nil
}

func (s controlStub) ListMachineJobs(_ context.Context, req controlapi.ListMachineJobsRequestObject) (controlapi.ListMachineJobsResponseObject, error) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.ListMachineJobs200JSONResponse{
		{
			Id:             mustUUID("66666666-6666-4666-8666-666666666666"),
			MachineId:      req.MachineId,
			Status:         controlapi.Pending,
			Type:           controlapi.Cmd,
			Payload:        "echo hi",
			TimeoutSeconds: nil,
			ExitCode:       nil,
			Stdout:         "",
			Stderr:         "",
			CreatedAt:      now,
			ExpiresAt:      now.Add(time.Hour),
		},
	}, nil
}

func (s controlStub) GetJob(_ context.Context, req controlapi.GetJobRequestObject) (controlapi.GetJobResponseObject, error) {
	if s.mode == "not_found" {
		return controlapi.GetJob404JSONResponse{
			Code: "not_found", Message: "job not found", RequestId: "req-job-404",
		}, nil
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.GetJob200JSONResponse{
		Id:             req.Id,
		MachineId:      mustUUID("33333333-3333-4333-8333-333333333333"),
		Status:         controlapi.Pending,
		Type:           controlapi.Cmd,
		Payload:        "echo hi",
		TimeoutSeconds: nil,
		ExitCode:       nil,
		Stdout:         "",
		Stderr:         "",
		CreatedAt:      now,
		ExpiresAt:      now.Add(time.Hour),
	}, nil
}

func (s controlStub) CancelJob(context.Context, controlapi.CancelJobRequestObject) (controlapi.CancelJobResponseObject, error) {
	if s.mode == "conflict" {
		return controlapi.CancelJob409JSONResponse{
			Code: "conflict", Message: "job is not cancelable", RequestId: "req-cancel-409",
		}, nil
	}
	return controlapi.CancelJob204Response{}, nil
}

func (s controlStub) GetMachineAssignment(_ context.Context, req controlapi.GetMachineAssignmentRequestObject) (controlapi.GetMachineAssignmentResponseObject, error) {
	if s.mode == "not_found" {
		return controlapi.GetMachineAssignment404JSONResponse{
			Code: "not_found", Message: "assignment not found", RequestId: "req-asg-404",
		}, nil
	}
	return controlapi.GetMachineAssignment200JSONResponse{
		MachineId:  req.MachineId,
		Version:    1,
		ProfileIds: []string{},
		Overrides:  []controlapi.ProfileSetting{},
		Vars:       controlapi.AssignmentVars{},
		UpdatedAt:  time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
	}, nil
}

func (s controlStub) PutMachineAssignment(_ context.Context, req controlapi.PutMachineAssignmentRequestObject) (controlapi.PutMachineAssignmentResponseObject, error) {
	switch s.mode {
	case "conflict":
		return controlapi.PutMachineAssignment409JSONResponse{
			Code:      "conflict",
			Message:   "expected_version mismatch",
			RequestId: "req-asg-409",
		}, nil
	case "unauthorized":
		return controlapi.PutMachineAssignment401JSONResponse{
			Code:      "unauthorized",
			Message:   "missing or invalid control token",
			RequestId: "req-asg-401",
		}, nil
	}
	ver := int32(1)
	profileIDs := []string{}
	if req.Body != nil {
		if req.Body.ExpectedVersion > 0 {
			ver = req.Body.ExpectedVersion + 1
		}
		if req.Body.ProfileIds != nil {
			profileIDs = req.Body.ProfileIds
		}
	}
	preview := req.Body != nil && req.Body.Preview != nil && *req.Body.Preview
	return controlapi.PutMachineAssignment200JSONResponse{
		Assignment: controlapi.Assignment{
			MachineId:  req.MachineId,
			Version:    ver,
			ProfileIds: profileIDs,
			Overrides:  []controlapi.ProfileSetting{},
			Vars:       controlapi.AssignmentVars{},
			UpdatedAt:  time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		},
		Policy: controlapi.MachinePolicy{
			Version:   ver,
			Document:  sampleControlPolicyDocument(),
			UpdatedAt: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		},
		Preview: preview,
	}, nil
}

func (s controlStub) GetMachinePolicyStatus(_ context.Context, req controlapi.GetMachinePolicyStatusRequestObject) (controlapi.GetMachinePolicyStatusResponseObject, error) {
	if s.mode == "not_found" {
		return controlapi.GetMachinePolicyStatus404JSONResponse{
			Code: "not_found", Message: "machine not found", RequestId: "req-status-404",
		}, nil
	}
	asg := int32(1)
	return controlapi.GetMachinePolicyStatus200JSONResponse{
		MachineId:         req.MachineId,
		DesiredVersion:    1,
		AppliedVersion:    1,
		AssignmentVersion: &asg,
	}, nil
}

func (s controlStub) Register(_ context.Context, req controlapi.RegisterRequestObject) (controlapi.RegisterResponseObject, error) {
	email := openapi_types.Email("parent@example.com")
	if req.Body != nil {
		email = req.Body.Email
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.Register201JSONResponse{
		Body: controlapi.AuthSession{
			AccessToken: "dj_ses_" + strings.Repeat("c", 64),
			TokenType:   controlapi.Bearer,
			ExpiresAt:   now.Add(24 * time.Hour),
			User: controlapi.UserMe{
				Id:       mustUUID("44444444-4444-4444-8444-444444444444"),
				Email:    email,
				TenantId: mustUUID("55555555-5555-4555-8555-555555555555"),
			},
		},
		Headers: controlapi.Register201ResponseHeaders{
			SetCookie: "dj_session=dj_ses_stub; Path=/; HttpOnly; SameSite=Lax; Secure",
		},
	}, nil
}

func (s controlStub) Login(_ context.Context, req controlapi.LoginRequestObject) (controlapi.LoginResponseObject, error) {
	email := openapi_types.Email("parent@example.com")
	if req.Body != nil {
		email = req.Body.Email
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	return controlapi.Login200JSONResponse{
		Body: controlapi.AuthSession{
			AccessToken: "dj_ses_" + strings.Repeat("d", 64),
			TokenType:   controlapi.Bearer,
			ExpiresAt:   now.Add(24 * time.Hour),
			User: controlapi.UserMe{
				Id:       mustUUID("44444444-4444-4444-8444-444444444444"),
				Email:    email,
				TenantId: mustUUID("55555555-5555-4555-8555-555555555555"),
			},
		},
		Headers: controlapi.Login200ResponseHeaders{
			SetCookie: "dj_session=dj_ses_stub; Path=/; HttpOnly; SameSite=Lax; Secure",
		},
	}, nil
}

func (s controlStub) Logout(context.Context, controlapi.LogoutRequestObject) (controlapi.LogoutResponseObject, error) {
	return controlapi.Logout204Response{
		Headers: controlapi.Logout204ResponseHeaders{
			SetCookie: "dj_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure",
		},
	}, nil
}

func (s controlStub) RequestPasswordReset(context.Context, controlapi.RequestPasswordResetRequestObject) (controlapi.RequestPasswordResetResponseObject, error) {
	return controlapi.RequestPasswordReset200JSONResponse{Ok: controlapi.True}, nil
}

func (s controlStub) ConfirmPasswordReset(context.Context, controlapi.ConfirmPasswordResetRequestObject) (controlapi.ConfirmPasswordResetResponseObject, error) {
	return controlapi.ConfirmPasswordReset204Response{}, nil
}

func (s controlStub) GetMe(context.Context, controlapi.GetMeRequestObject) (controlapi.GetMeResponseObject, error) {
	return controlapi.GetMe200JSONResponse{
		Id:       mustUUID("44444444-4444-4444-8444-444444444444"),
		Email:    "parent@example.com",
		TenantId: mustUUID("55555555-5555-4555-8555-555555555555"),
	}, nil
}

func (s controlStub) ListPolicyDefinitions(context.Context, controlapi.ListPolicyDefinitionsRequestObject) (controlapi.ListPolicyDefinitionsResponseObject, error) {
	if s.mode == "unauthorized" {
		return controlapi.ListPolicyDefinitions401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid token", RequestId: "req-catalog-401",
		}, nil
	}
	return controlapi.ListPolicyDefinitions200JSONResponse{samplePolicyDefinition()}, nil
}

func (s controlStub) GetPolicyDefinition(_ context.Context, req controlapi.GetPolicyDefinitionRequestObject) (controlapi.GetPolicyDefinitionResponseObject, error) {
	if s.mode == "not_found" || req.Id == "builtin:nope" {
		return controlapi.GetPolicyDefinition404JSONResponse{
			Code: "not_found", Message: "policy definition not found", RequestId: "req-catalog-404",
		}, nil
	}
	return controlapi.GetPolicyDefinition200JSONResponse(samplePolicyDefinition()), nil
}

func (s controlStub) ListProfiles(context.Context, controlapi.ListProfilesRequestObject) (controlapi.ListProfilesResponseObject, error) {
	if s.mode == "unauthorized" {
		return controlapi.ListProfiles401JSONResponse{
			Code: "unauthorized", Message: "missing or invalid token", RequestId: "req-profile-401",
		}, nil
	}
	return controlapi.ListProfiles200JSONResponse{sampleProfile()}, nil
}

func (s controlStub) GetProfile(_ context.Context, req controlapi.GetProfileRequestObject) (controlapi.GetProfileResponseObject, error) {
	if s.mode == "not_found" || req.Id == "builtin:nope" {
		return controlapi.GetProfile404JSONResponse{
			Code: "not_found", Message: "profile not found", RequestId: "req-profile-404",
		}, nil
	}
	return controlapi.GetProfile200JSONResponse(sampleProfile()), nil
}

func samplePolicyDefinition() controlapi.PolicyDefinition {
	return controlapi.PolicyDefinition{
		Id:           "builtin:disable_taskmgr",
		Source:       controlapi.DadJokeCommonPolicyDefinitionSourceBuiltin,
		Class:        controlapi.DadJokeCommonPolicyDefinitionClassUser,
		DisplayName:  "Remove Task Manager",
		Explain:      "Prevent starting Task Manager",
		ParamsSchema: map[string]any{"type": "object"},
		Emits:        []string{"users"},
		ImportRev:    1,
	}
}

func sampleProfile() controlapi.Profile {
	return controlapi.Profile{
		Id:          "builtin:lockdown_ui",
		Source:      controlapi.DadJokeCommonProfileSourceBuiltin,
		Name:        "Lock down UI",
		Description: "Remove Task Manager and Control Panel",
		Version:     1,
		ImportRev:   1,
		Settings: []controlapi.ProfileSetting{
			{
				DefinitionId: "builtin:disable_taskmgr",
				State:        controlapi.Enabled,
				Params:       map[string]any{"sid": "$CHILD_SID"},
			},
		},
	}
}

func sampleControlPolicyDocument() controlapi.PolicyDocument {
	return controlapi.PolicyDocument{
		Schema:  controlapi.N1,
		Machine: []controlapi.PolicyRegistryEntry{},
		Users:   map[string][]controlapi.PolicyRegistryEntry{},
	}
}

func sampleAgentPolicyDocument() agentapi.PolicyDocument {
	return agentapi.PolicyDocument{
		Schema:  agentapi.N1,
		Machine: []agentapi.PolicyRegistryEntry{},
		Users:   map[string][]agentapi.PolicyRegistryEntry{},
	}
}

func sampleMachine() controlapi.Machine {
	return controlapi.Machine{
		MachineId:            mustUUID("33333333-3333-4333-8333-333333333333"),
		Hostname:             "kid-pc",
		OsVersion:            "Windows 11 Home",
		LastSeenAt:           time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		AgentVersion:         "0.0.1-dev",
		AppliedPolicyVersion: 3,
		DesiredPolicyVersion: 4,
		Status:               controlapi.Online,
	}
}

// Compile-time assertions that stubs satisfy the generated strict-server interfaces.
var (
	_ agentapi.StrictServerInterface   = agentStub{}
	_ controlapi.StrictServerInterface = controlStub{}
)
