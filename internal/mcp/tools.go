package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/google/uuid"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

// ToolSpec is one registered MCP tool's name and annotation hints.
// Used by registerTools and by docs-drift tests against SAFETY.md.
type ToolSpec struct {
	Name            string
	Title           string
	ReadOnlyHint    bool
	DestructiveHint bool
	IdempotentHint  bool
	OpenWorldHint   bool
}

// ToolSpecs returns the exact tool catalog exposed by this server (length 12).
func ToolSpecs() []ToolSpec {
	return []ToolSpec{
		{Name: "list_machines", Title: "List machines", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		{Name: "get_machine", Title: "Get machine", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		{Name: "assign_policy", Title: "Assign policy", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false},
		{Name: "run_script", Title: "Run script", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: true},
		{Name: "get_job", Title: "Get or cancel job", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false},
		{Name: "list_events", Title: "List events", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		{Name: "list_facts", Title: "List facts", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		{Name: "get_usage", Title: "Get usage", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		{Name: "manage_agent_tokens", Title: "Manage agent tokens", ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false},
		{Name: "search_policy_catalog", Title: "Search policy catalog", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		{Name: "manage_profile", Title: "List or get profiles", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		{Name: "get_policy_status", Title: "Get policy status", ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
	}
}

// ToolNames returns the exact tool names exposed by this server.
func ToolNames() []string {
	specs := ToolSpecs()
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.Name
	}
	return names
}

func boolPtr(v bool) *bool { return &v }

func annotationsFor(spec ToolSpec) *mcpsdk.ToolAnnotations {
	return &mcpsdk.ToolAnnotations{
		ReadOnlyHint:    spec.ReadOnlyHint,
		DestructiveHint: boolPtr(spec.DestructiveHint),
		IdempotentHint:  spec.IdempotentHint,
		OpenWorldHint:   boolPtr(spec.OpenWorldHint),
	}
}

func (s *Server) registerTools(srv *mcpsdk.Server) {
	byName := map[string]ToolSpec{}
	for _, spec := range ToolSpecs() {
		byName[spec.Name] = spec
	}
	must := func(name string) ToolSpec {
		spec, ok := byName[name]
		if !ok {
			panic("mcp: missing ToolSpec for " + name)
		}
		return spec
	}

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "list_machines",
		Title:       must("list_machines").Title,
		Description: "List enrolled machines for the authenticated tenant",
		Annotations: annotationsFor(must("list_machines")),
	}, s.listMachines)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "get_machine",
		Title:       must("get_machine").Title,
		Description: "Get one enrolled machine by machine_id",
		Annotations: annotationsFor(must("get_machine")),
	}, s.getMachine)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "assign_policy",
		Title:       must("assign_policy").Title,
		Description: "Assign blueprint profiles (+ overrides) to a machine; preview=true writes nothing",
		Annotations: annotationsFor(must("assign_policy")),
	}, s.assignPolicy)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "run_script",
		Title:       must("run_script").Title,
		Description: "Enqueue a one-shot script/job for a machine",
		Annotations: annotationsFor(must("run_script")),
	}, s.runScript)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "get_job",
		Title:       must("get_job").Title,
		Description: "Get job status/output, or cancel a pending job (action=cancel)",
		Annotations: annotationsFor(must("get_job")),
	}, s.getJob)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "list_events",
		Title:       must("list_events").Title,
		Description: "List telemetry events for a machine",
		Annotations: annotationsFor(must("list_events")),
	}, s.listEvents)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "list_facts",
		Title:       must("list_facts").Title,
		Description: "List raw facts for a machine over a required from/to time range (e.g. fg.sample titles)",
		Annotations: annotationsFor(must("list_facts")),
	}, s.listFacts)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "get_usage",
		Title:       must("get_usage").Title,
		Description: "Get per-app usage for a machine-local calendar day (date YYYY-MM-DD)",
		Annotations: annotationsFor(must("get_usage")),
	}, s.getUsage)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "manage_agent_tokens",
		Title:       must("manage_agent_tokens").Title,
		Description: "Create, list, or revoke agent tokens (action=create|list|revoke)",
		Annotations: annotationsFor(must("manage_agent_tokens")),
	}, s.manageAgentTokens)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "search_policy_catalog",
		Title:       must("search_policy_catalog").Title,
		Description: "Search or list the product-global builtin policy definition catalog",
		Annotations: annotationsFor(must("search_policy_catalog")),
	}, s.searchPolicyCatalog)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "manage_profile",
		Title:       must("manage_profile").Title,
		Description: "List or get product-global builtin policy profiles/blueprints (action=list|get)",
		Annotations: annotationsFor(must("manage_profile")),
	}, s.manageProfile)

	mcpsdk.AddTool(srv, &mcpsdk.Tool{
		Name:        "get_policy_status",
		Title:       must("get_policy_status").Title,
		Description: "Get desired vs applied policy status for a machine, including scheduled app-block active/next-transition when assigned",
		Annotations: annotationsFor(must("get_policy_status")),
	}, s.getPolicyStatus)
}

type emptyArgs struct{}

type getMachineArgs struct {
	MachineID string `json:"machine_id" jsonschema:"Machine id (UUIDv4)"`
}

type assignPolicyArgs struct {
	MachineID       string           `json:"machine_id" jsonschema:"Machine id (UUIDv4)"`
	ExpectedVersion int32            `json:"expected_version" jsonschema:"Expected current assignment version; 0 creates version 1"`
	ProfileIDs      []string         `json:"profile_ids" jsonschema:"Ordered builtin profile ids"`
	Overrides       []map[string]any `json:"overrides,omitempty" jsonschema:"Definition-level overrides (definition_id, state, params)"`
	Vars            map[string]any   `json:"vars,omitempty" jsonschema:"Placeholder bindings CHILD_SID / EXE_SHA256"`
	Preview         bool             `json:"preview,omitempty" jsonschema:"When true, return compiled document and write nothing"`
}

type getPolicyStatusArgs struct {
	MachineID string `json:"machine_id" jsonschema:"Machine id (UUIDv4)"`
}

type searchPolicyCatalogArgs struct {
	Q string `json:"q,omitempty" jsonschema:"Optional substring filter on id, display_name, or explain"`
}

type manageProfileArgs struct {
	Action string `json:"action" jsonschema:"One of list, get"`
	ID     string `json:"id,omitempty" jsonschema:"Profile id (required for get)"`
}

type runScriptArgs struct {
	MachineID      string `json:"machine_id" jsonschema:"Machine id (UUIDv4)"`
	Type           string `json:"type" jsonschema:"Interpreter: powershell or cmd"`
	Payload        string `json:"payload" jsonschema:"Command/script payload (max 64 KiB)"`
	ExpiresAt      string `json:"expires_at" jsonschema:"RFC 3339 UTC expiry for unclaimed jobs"`
	TimeoutSeconds *int32 `json:"timeout_seconds,omitempty" jsonschema:"Optional hard timeout 1..300 seconds"`
}

type getJobArgs struct {
	JobID  string `json:"job_id" jsonschema:"Job id (UUIDv4)"`
	Action string `json:"action,omitempty" jsonschema:"Optional action: omit to read, or cancel"`
}

type listEventsArgs struct {
	MachineID string `json:"machine_id" jsonschema:"Machine id (UUIDv4)"`
	Type      string `json:"type,omitempty" jsonschema:"Optional exact event type filter"`
	From      string `json:"from,omitempty" jsonschema:"Inclusive lower bound RFC 3339"`
	To        string `json:"to,omitempty" jsonschema:"Exclusive upper bound RFC 3339"`
	Limit     *int32 `json:"limit,omitempty" jsonschema:"Page size 1..100 (default 50)"`
	Cursor    string `json:"cursor,omitempty" jsonschema:"Opaque cursor from a previous next_cursor"`
}

type listFactsArgs struct {
	MachineID string `json:"machine_id" jsonschema:"Machine id (UUIDv4)"`
	From      string `json:"from" jsonschema:"Inclusive lower bound RFC 3339 (required)"`
	To        string `json:"to" jsonschema:"Exclusive upper bound RFC 3339 (required)"`
	Kind      string `json:"kind,omitempty" jsonschema:"Optional exact fact kind filter (e.g. fg.sample)"`
	Limit     *int32 `json:"limit,omitempty" jsonschema:"Page size 1..100 (default 50)"`
	Cursor    string `json:"cursor,omitempty" jsonschema:"Opaque cursor from a previous next_cursor"`
}

type getUsageArgs struct {
	MachineID string `json:"machine_id" jsonschema:"Machine id (UUIDv4)"`
	Date      string `json:"date" jsonschema:"Calendar day YYYY-MM-DD (machine-local)"`
}

type manageAgentTokensArgs struct {
	Action string `json:"action" jsonschema:"One of create, list, revoke"`
	Name   string `json:"name,omitempty" jsonschema:"Token label (required for create)"`
	ID     string `json:"id,omitempty" jsonschema:"Token id (required for revoke)"`
}

func (s *Server) listMachines(ctx context.Context, req *mcpsdk.CallToolRequest, _ emptyArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.client.ListMachinesWithResponse(ctx, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	// MCP structuredContent must be a JSON object (never a top-level array).
	machines := *resp.JSON200
	if machines == nil {
		machines = controlapi.ListMachines200JSONResponse{}
	}
	return jsonToolResult(map[string]any{"machines": machines})
}

func (s *Server) getMachine(ctx context.Context, req *mcpsdk.CallToolRequest, in getMachineArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("machine_id", in.MachineID)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.client.GetMachineWithResponse(ctx, id, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	return jsonToolResult(*resp.JSON200)
}

func (s *Server) searchPolicyCatalog(ctx context.Context, req *mcpsdk.CallToolRequest, in searchPolicyCatalogArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	var params *controlapi.ListPolicyDefinitionsParams
	if q := strings.TrimSpace(in.Q); q != "" {
		params = &controlapi.ListPolicyDefinitionsParams{Q: &q}
	}
	resp, err := s.client.ListPolicyDefinitionsWithResponse(ctx, params, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	defs := *resp.JSON200
	if defs == nil {
		defs = []controlapi.PolicyDefinition{}
	}
	return jsonToolResult(map[string]any{"definitions": defs})
}

func (s *Server) manageProfile(ctx context.Context, req *mcpsdk.CallToolRequest, in manageProfileArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "list":
		resp, err := s.client.ListProfilesWithResponse(ctx, editors...)
		if err != nil {
			return nil, nil, mapClientErr(err, secret)
		}
		if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
			return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
		}
		profiles := *resp.JSON200
		if profiles == nil {
			profiles = []controlapi.Profile{}
		}
		return jsonToolResult(map[string]any{"profiles": profiles})
	case "get":
		id := strings.TrimSpace(in.ID)
		if id == "" {
			return nil, nil, validationError("id is required for get")
		}
		resp, err := s.client.GetProfileWithResponse(ctx, id, editors...)
		if err != nil {
			return nil, nil, mapClientErr(err, secret)
		}
		if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
			return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
		}
		return jsonToolResult(*resp.JSON200)
	default:
		return nil, nil, validationError("action must be list or get")
	}
}

func (s *Server) assignPolicy(ctx context.Context, req *mcpsdk.CallToolRequest, in assignPolicyArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("machine_id", in.MachineID)
	if err != nil {
		return nil, nil, err
	}
	profileIDs := in.ProfileIDs
	if profileIDs == nil {
		profileIDs = []string{}
	}
	body := controlapi.PutMachineAssignmentJSONRequestBody{
		ExpectedVersion: in.ExpectedVersion,
		ProfileIds:      profileIDs,
	}
	if in.Preview {
		preview := true
		body.Preview = &preview
	}
	if len(in.Overrides) > 0 {
		raw, err := json.Marshal(in.Overrides)
		if err != nil {
			return nil, nil, validationError("invalid overrides")
		}
		var overrides []controlapi.ProfileSetting
		if err := json.Unmarshal(raw, &overrides); err != nil {
			return nil, nil, validationError("invalid overrides")
		}
		body.Overrides = &overrides
	}
	if len(in.Vars) > 0 {
		vars := controlapi.AssignmentVars{}
		if v, ok := in.Vars["CHILD_SID"].(string); ok && strings.TrimSpace(v) != "" {
			s := strings.TrimSpace(v)
			vars.CHILDSID = &s
		}
		if v, ok := in.Vars["EXE_SHA256"].(string); ok && strings.TrimSpace(v) != "" {
			s := strings.TrimSpace(v)
			vars.EXESHA256 = &s
		}
		body.Vars = &vars
	}
	resp, err := s.client.PutMachineAssignmentWithResponse(ctx, id, body, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	return jsonToolResult(*resp.JSON200)
}

func (s *Server) getPolicyStatus(ctx context.Context, req *mcpsdk.CallToolRequest, in getPolicyStatusArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("machine_id", in.MachineID)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.client.GetMachinePolicyStatusWithResponse(ctx, id, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	return jsonToolResult(*resp.JSON200)
}

func (s *Server) runScript(ctx context.Context, req *mcpsdk.CallToolRequest, in runScriptArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("machine_id", in.MachineID)
	if err != nil {
		return nil, nil, err
	}
	if err := requireNonEmpty("payload", in.Payload); err != nil {
		return nil, nil, err
	}
	jobType, err := parseJobType(in.Type)
	if err != nil {
		return nil, nil, err
	}
	expires, err := parseTime("expires_at", in.ExpiresAt)
	if err != nil {
		return nil, nil, err
	}
	body := controlapi.CreateMachineJobJSONRequestBody{
		Type:           jobType,
		Payload:        in.Payload,
		ExpiresAt:      expires,
		TimeoutSeconds: in.TimeoutSeconds,
	}
	resp, err := s.client.CreateMachineJobWithResponse(ctx, id, body, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusCreated || resp.JSON201 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	return jsonToolResult(*resp.JSON201)
}

func (s *Server) getJob(ctx context.Context, req *mcpsdk.CallToolRequest, in getJobArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("job_id", in.JobID)
	if err != nil {
		return nil, nil, err
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "", "get", "read", "status":
		resp, err := s.client.GetJobWithResponse(ctx, id, editors...)
		if err != nil {
			return nil, nil, mapClientErr(err, secret)
		}
		if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
			return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
		}
		return jsonToolResult(*resp.JSON200)
	case "cancel":
		resp, err := s.client.CancelJobWithResponse(ctx, id, editors...)
		if err != nil {
			return nil, nil, mapClientErr(err, secret)
		}
		if resp.StatusCode() != http.StatusNoContent {
			return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
		}
		return jsonToolResult(map[string]any{"id": id.String(), "canceled": true})
	default:
		return nil, nil, validationError("action must be empty or cancel")
	}
}

func (s *Server) listEvents(ctx context.Context, req *mcpsdk.CallToolRequest, in listEventsArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("machine_id", in.MachineID)
	if err != nil {
		return nil, nil, err
	}
	params := &controlapi.ListMachineEventsParams{}
	if strings.TrimSpace(in.Type) != "" {
		t := strings.TrimSpace(in.Type)
		params.Type = &t
	}
	if strings.TrimSpace(in.From) != "" {
		t, err := parseTime("from", in.From)
		if err != nil {
			return nil, nil, err
		}
		params.From = &t
	}
	if strings.TrimSpace(in.To) != "" {
		t, err := parseTime("to", in.To)
		if err != nil {
			return nil, nil, err
		}
		params.To = &t
	}
	if in.Limit != nil {
		params.Limit = in.Limit
	}
	if strings.TrimSpace(in.Cursor) != "" {
		c := strings.TrimSpace(in.Cursor)
		params.Cursor = &c
	}
	resp, err := s.client.ListMachineEventsWithResponse(ctx, id, params, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	page := *resp.JSON200
	if page.Events == nil {
		page.Events = []controlapi.MachineEvent{}
	}
	return jsonToolResult(page)
}

func (s *Server) listFacts(ctx context.Context, req *mcpsdk.CallToolRequest, in listFactsArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("machine_id", in.MachineID)
	if err != nil {
		return nil, nil, err
	}
	from, err := parseTime("from", in.From)
	if err != nil {
		return nil, nil, err
	}
	to, err := parseTime("to", in.To)
	if err != nil {
		return nil, nil, err
	}
	params := &controlapi.ListMachineFactsParams{
		From: from,
		To:   to,
	}
	if strings.TrimSpace(in.Kind) != "" {
		k := strings.TrimSpace(in.Kind)
		params.Kind = &k
	}
	if in.Limit != nil {
		params.Limit = in.Limit
	}
	if strings.TrimSpace(in.Cursor) != "" {
		c := strings.TrimSpace(in.Cursor)
		params.Cursor = &c
	}
	resp, err := s.client.ListMachineFactsWithResponse(ctx, id, params, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	page := *resp.JSON200
	if page.Facts == nil {
		page.Facts = []controlapi.MachineFact{}
	}
	return jsonToolResult(page)
}

func (s *Server) getUsage(ctx context.Context, req *mcpsdk.CallToolRequest, in getUsageArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	id, err := parseUUID("machine_id", in.MachineID)
	if err != nil {
		return nil, nil, err
	}
	dateStr := strings.TrimSpace(in.Date)
	if dateStr == "" {
		return nil, nil, validationError("date is required")
	}
	parsed, err := time.Parse("2006-01-02", dateStr)
	if err != nil {
		return nil, nil, validationError("date must be YYYY-MM-DD")
	}
	params := &controlapi.GetMachineUsageParams{
		Date: openapi_types.Date{Time: parsed.UTC()},
	}
	resp, err := s.client.GetMachineUsageWithResponse(ctx, id, params, editors...)
	if err != nil {
		return nil, nil, mapClientErr(err, secret)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
	}
	body := *resp.JSON200
	if body.Apps == nil {
		body.Apps = []controlapi.AppUsage{}
	}
	return jsonToolResult(body)
}

func (s *Server) manageAgentTokens(ctx context.Context, req *mcpsdk.CallToolRequest, in manageAgentTokensArgs) (*mcpsdk.CallToolResult, any, error) {
	editors, secret, err := s.toolEditors(req)
	if err != nil {
		return nil, nil, err
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "list":
		resp, err := s.client.ListAgentTokensWithResponse(ctx, editors...)
		if err != nil {
			return nil, nil, mapClientErr(err, secret)
		}
		if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
			return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
		}
		// MCP structuredContent must be a JSON object (never a top-level array).
		tokens := *resp.JSON200
		if tokens == nil {
			tokens = controlapi.ListAgentTokens200JSONResponse{}
		}
		return jsonToolResult(map[string]any{"tokens": tokens})
	case "create":
		if err := requireNonEmpty("name", in.Name); err != nil {
			return nil, nil, err
		}
		body := controlapi.CreateAgentTokenJSONRequestBody{Name: strings.TrimSpace(in.Name)}
		resp, err := s.client.CreateAgentTokenWithResponse(ctx, body, editors...)
		if err != nil {
			return nil, nil, mapClientErr(err, secret)
		}
		if resp.StatusCode() != http.StatusCreated || resp.JSON201 == nil {
			return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
		}
		return jsonToolResult(*resp.JSON201)
	case "revoke":
		id, err := parseUUID("id", in.ID)
		if err != nil {
			return nil, nil, err
		}
		resp, err := s.client.DeleteAgentTokenWithResponse(ctx, id, editors...)
		if err != nil {
			return nil, nil, mapClientErr(err, secret)
		}
		if resp.StatusCode() != http.StatusNoContent {
			return nil, nil, mapResponseStatus(resp.StatusCode(), resp.Body, resp.HTTPResponse, secret)
		}
		return jsonToolResult(map[string]any{"id": id.String(), "revoked": true})
	default:
		return nil, nil, validationError("action must be create, list, or revoke")
	}
}

func jsonToolResult(v any) (*mcpsdk.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, nil, &ToolError{Code: "internal_error", Message: "encode failed"}
	}
	// CallToolResult.structuredContent MUST be a JSON object (MCP spec / SEP-1860).
	if !jsonObjectPayload(b) {
		return nil, nil, &ToolError{Code: "internal_error", Message: "structured content must be a JSON object"}
	}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: string(b)}},
	}, v, nil
}

// jsonObjectPayload reports whether raw is a JSON object (leading '{'),
// skipping insignificant whitespace. Arrays/primitives/null are rejected.
func jsonObjectPayload(raw []byte) bool {
	for _, c := range raw {
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		case '{':
			return true
		default:
			return false
		}
	}
	return false
}

func mapResponseStatus(status int, body []byte, httpResp *http.Response, knownSecrets ...string) error {
	var hdr http.Header
	if httpResp != nil {
		hdr = httpResp.Header
	}
	return mapHTTPStatus(status, body, hdr, knownSecrets...)
}

func parseUUID(field, raw string) (openapi_types.UUID, error) {
	var zero openapi_types.UUID
	if err := requireNonEmpty(field, raw); err != nil {
		return zero, err
	}
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil {
		return zero, validationError(field + " must be a UUID")
	}
	return id, nil
}

func parseTime(field, raw string) (time.Time, error) {
	if err := requireNonEmpty(field, raw); err != nil {
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
	}
	if err != nil {
		return time.Time{}, validationError(field + " must be RFC 3339")
	}
	return t.UTC(), nil
}

func parseJobType(raw string) (controlapi.DadJokeCommonJobType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "powershell":
		return controlapi.Powershell, nil
	case "cmd":
		return controlapi.Cmd, nil
	case "":
		return "", validationError("type is required (powershell or cmd)")
	default:
		return "", validationError("type must be powershell or cmd")
	}
}
