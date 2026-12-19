//go:build e2e && linux

package linux_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/server"
	mongostore "github.com/barzoj/dad-joke/internal/store/mongo"
	"github.com/google/uuid"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func mongoURI(t *testing.T) string {
	t.Helper()
	uri := strings.TrimSpace(os.Getenv("DAD_JOKE_MONGODB_URI"))
	if uri == "" {
		t.Skip("DAD_JOKE_MONGODB_URI not set")
	}
	return uri
}

func openStore(t *testing.T) *mongostore.Store {
	t.Helper()
	uri := mongoURI(t)
	if err := mongostore.WaitReady(uri, 30*time.Second); err != nil {
		t.Fatalf("mongo ready: %v", err)
	}
	dbName := "dadjoke_e2e_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st, err := mongostore.Open(ctx, mongostore.Config{URI: uri, Database: dbName})
	if err != nil {
		t.Fatalf("mongo Open: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		_ = st.Close(dropCtx)
	})
	if err := mongostore.WithCatalogLock(uri, func(idxCtx context.Context) error {
		return st.EnsureIndexes(idxCtx)
	}); err != nil {
		t.Fatalf("EnsureIndexes: %v", err)
	}
	seedCtx, seedCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer seedCancel()
	if err := policycatalog.Seed(seedCtx, st); err != nil {
		t.Fatalf("Seed policy catalog: %v", err)
	}
	if _, err := policyprofile.Seed(seedCtx, st); err != nil {
		t.Fatalf("Seed policy profiles: %v", err)
	}
	return st
}

func startLiveServer(t *testing.T, st *mongostore.Store) string {
	t.Helper()
	return startLiveServerWithClock(t, st, nil)
}

func startLiveServerWithClock(t *testing.T, st *mongostore.Store, clock func() time.Time) string {
	t.Helper()
	secure := false
	allow := true
	cfg := server.Config{
		Addr:         "127.0.0.1:0",
		Store:        st,
		CookieSecure: &secure,
		AllowSignup:  &allow,
		Clock:        clock,
	}
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return "http://" + ln.Addr().String()
}

type roundTripAuth struct {
	bearer string
}

func (r roundTripAuth) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	if r.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+r.bearer)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func mcpConnect(t *testing.T, base, bearer string) *mcpsdk.ClientSession {
	t.Helper()
	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "e2e-linux", Version: "0.0.1"}, nil)
	session, err := client.Connect(context.Background(), &mcpsdk.StreamableClientTransport{
		Endpoint:   strings.TrimRight(base, "/") + "/mcp",
		HTTPClient: &http.Client{Transport: roundTripAuth{bearer: bearer}},
	}, nil)
	if err != nil {
		t.Fatalf("mcp connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callTool(t *testing.T, session *mcpsdk.ClientSession, name string, args map[string]any) *mcpsdk.CallToolResult {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	res, err := session.CallTool(context.Background(), &mcpsdk.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool %s: %v", name, err)
	}
	return res
}

func toolText(t *testing.T, res *mcpsdk.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatal("empty tool content")
	}
	tc, ok := res.Content[0].(*mcpsdk.TextContent)
	if !ok {
		t.Fatalf("content type %T", res.Content[0])
	}
	return tc.Text
}

func decodeToolJSON(t *testing.T, res *mcpsdk.CallToolResult) any {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool error: %s", toolText(t, res))
	}
	assertStructuredContentObject(t, res)
	var v any
	if err := json.Unmarshal([]byte(toolText(t, res)), &v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return v
}

// assertStructuredContentObject enforces MCP CallToolResult.structuredContent
// is a JSON object (Record<string, unknown>), never an array or primitive.
// Successful calls must include a non-nil object; error calls may omit it.
func assertStructuredContentObject(t *testing.T, res *mcpsdk.CallToolResult) {
	t.Helper()
	if res == nil {
		t.Fatal("nil CallToolResult")
	}
	if res.IsError {
		if res.StructuredContent == nil {
			return
		}
	} else if res.StructuredContent == nil {
		t.Fatal("successful tool call missing StructuredContent object")
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("StructuredContent must be a JSON object, got %s", raw)
	}
	if res.IsError {
		return
	}
	text := toolText(t, res)
	var textMap map[string]any
	if err := json.Unmarshal([]byte(text), &textMap); err != nil {
		t.Fatalf("content text must be a JSON object matching structuredContent; text=%s sc=%s", text, raw)
	}
}

func assertErrorJSON(t *testing.T, raw []byte) {
	t.Helper()
	var er struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(raw, &er); err != nil {
		t.Fatalf("ErrorResponse decode: %v body=%s", err, raw)
	}
	if er.Code == "" || er.Message == "" || er.RequestID == "" {
		t.Fatalf("incomplete ErrorResponse: %+v", er)
	}
}

func postJSON(t *testing.T, method, url, bearer string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, raw
}

func registerLogin(t *testing.T, base, email, password, tenant string) string {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/auth/register", "", map[string]any{
		"email": email, "password": password, "tenant_name": tenant,
	})
	if code != http.StatusCreated {
		t.Fatalf("register: %d %s", code, raw)
	}
	var sess struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(raw, &sess); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sess.AccessToken, "dj_ses_") {
		t.Fatalf("session prefix: %q", sess.AccessToken)
	}
	return sess.AccessToken
}

func issuePAT(t *testing.T, base, session string) string {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/api-keys", session, map[string]any{
		"name": "e2e-pat",
	})
	if code != http.StatusCreated {
		t.Fatalf("create api-key: %d %s", code, raw)
	}
	var created struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "dj_pat_") {
		t.Fatalf("pat prefix: %q", created.Token)
	}
	return created.Token
}

func heartbeat(t *testing.T, base, agentTok, machineID string, applied int) (int, map[string]any) {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/heartbeat", agentTok, map[string]any{
		"machine_id":             machineID,
		"agent_version":          "0.0.1-e2e",
		"hostname":               "e2e-linux",
		"os_version":             "linux",
		"applied_policy_version": applied,
		"time_zone":              "UTC",
		"utc_offset_minutes":     0,
	})
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	return code, body
}

func claimAndComplete(t *testing.T, base, agentTok, machineID, jobID, stdout string, exitCode int32) {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/jobs/"+jobID+"/claim", agentTok, map[string]any{
		"machine_id": machineID,
	})
	if code != http.StatusOK {
		t.Fatalf("claim: %d %s", code, raw)
	}
	code, raw = postJSON(t, http.MethodPost, base+"/v1/jobs/"+jobID+"/result", agentTok, map[string]any{
		"machine_id":  machineID,
		"status":      "succeeded",
		"exit_code":   exitCode,
		"stdout":      stdout,
		"stderr":      "",
		"duration_ms": 12,
	})
	if code != http.StatusNoContent {
		t.Fatalf("result: %d %s", code, raw)
	}
	// Best-effort event ingest matching the Windows agent.
	_, _ = postJSON(t, http.MethodPost, base+"/v1/events", agentTok, map[string]any{
		"machine_id": machineID,
		"events": []map[string]any{{
			"event_id": uuid.NewString(),
			"ts":       time.Now().UTC().Format(time.RFC3339Nano),
			"type":     "job.result",
			"payload":  map[string]any{"job_id": jobID, "status": "succeeded", "exit_code": exitCode},
		}},
	})
}

// TestTC16_FullStackAccountTokenAgentMCPScript covers Issue #16 Linux E2E chain.
func TestTC16_FullStackAccountTokenAgentMCPScript(t *testing.T) {
	st := openStore(t)
	base := startLiveServer(t, st)

	emailA := "a-" + uuid.NewString()[:8] + "@example.com"
	pass := "E2e!pass-" + uuid.NewString()[:8]
	sessionA := registerLogin(t, base, emailA, pass, "tenant-a-"+uuid.NewString()[:8])
	patA := issuePAT(t, base, sessionA)

	mcpA := mcpConnect(t, base, patA)

	// Empty-list contract: structuredContent is an object with machines:[] / tokens:[].
	emptyMachines := decodeToolJSON(t, callTool(t, mcpA, "list_machines", nil)).(map[string]any)
	if arr, _ := emptyMachines["machines"].([]any); arr == nil || len(arr) != 0 {
		t.Fatalf("empty list_machines = %v (want machines:[])", emptyMachines)
	}
	emptyTokens := decodeToolJSON(t, callTool(t, mcpA, "manage_agent_tokens", map[string]any{
		"action": "list",
	})).(map[string]any)
	if arr, _ := emptyTokens["tokens"].([]any); arr == nil || len(arr) != 0 {
		t.Fatalf("empty manage_agent_tokens list = %v (want tokens:[])", emptyTokens)
	}

	created := decodeToolJSON(t, callTool(t, mcpA, "manage_agent_tokens", map[string]any{
		"action": "create", "name": "agent-a",
	})).(map[string]any)
	agentTok, _ := created["token"].(string)
	agentTokID, _ := created["id"].(string)
	if !strings.HasPrefix(agentTok, "dj_agt_") {
		t.Fatalf("agent token: %v", created)
	}

	machineID := uuid.NewString()
	code, hb := heartbeat(t, base, agentTok, machineID, 0)
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d %v", code, hb)
	}

	// Facts ingest + usage aggregate (T-19).
	sentAt := time.Now().UTC().Truncate(time.Second)
	streamID := uuid.NewString()
	factsBody := map[string]any{
		"machine_id":         machineID,
		"stream_id":          streamID,
		"seq":                1,
		"sent_at":            sentAt.Format(time.RFC3339),
		"time_zone":          "UTC",
		"utc_offset_minutes": 0,
		"facts": []any{
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "proc.sample", "plugin": "e2e", "dur_s": 60,
				"data": map[string]any{"exes": []any{"notepad.exe"}},
			},
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "fg.sample", "plugin": "e2e", "dur_s": 60,
				"data": map[string]any{"exe": "notepad.exe", "pid": 1, "title": "n", "idle_s": 0},
			},
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "session.state", "plugin": "e2e", "dur_s": 1,
				"data": map[string]any{"session_id": "1", "username": "kid", "state": "active"},
			},
		},
	}
	code, raw := postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, factsBody)
	if code != http.StatusOK {
		t.Fatalf("POST /v1/facts want 200, got %d %s", code, raw)
	}
	var ack map[string]any
	if err := json.Unmarshal(raw, &ack); err != nil {
		t.Fatal(err)
	}
	if ack["duplicate"] != false {
		t.Fatalf("ack=%v", ack)
	}
	code, raw = postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, factsBody)
	if code != http.StatusOK {
		t.Fatalf("POST /v1/facts replay want 200, got %d %s", code, raw)
	}
	_ = json.Unmarshal(raw, &ack)
	if ack["duplicate"] != true {
		t.Fatalf("replay ack=%v", ack)
	}
	code, raw = postJSON(t, http.MethodPost, base+"/v1/facts", "", factsBody)
	if code != http.StatusUnauthorized {
		t.Fatalf("POST /v1/facts unauthenticated want 401, got %d %s", code, raw)
	}
	usageDate := sentAt.UTC().Format("2006-01-02")
	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/usage?date="+usageDate, patA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET usage want 200, got %d %s", code, raw)
	}
	var usage map[string]any
	if err := json.Unmarshal(raw, &usage); err != nil {
		t.Fatal(err)
	}
	apps, _ := usage["apps"].([]any)
	if len(apps) != 1 {
		t.Fatalf("usage apps=%v", usage)
	}
	app := apps[0].(map[string]any)
	if app["exe"] != "notepad.exe" || int(app["seconds"].(float64)) != 60 || int(app["fg_seconds"].(float64)) != 60 {
		t.Fatalf("app=%v", app)
	}
	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/usage?date="+usageDate, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("GET usage unauthenticated want 401, got %d %s", code, raw)
	}

	// MCP get_usage
	usageTool := decodeToolJSON(t, callTool(t, mcpA, "get_usage", map[string]any{
		"machine_id": machineID, "date": usageDate,
	})).(map[string]any)
	toolApps, _ := usageTool["apps"].([]any)
	if len(toolApps) != 1 {
		t.Fatalf("get_usage=%v", usageTool)
	}
	emptyUsage := decodeToolJSON(t, callTool(t, mcpA, "get_usage", map[string]any{
		"machine_id": machineID, "date": "2000-01-01",
	})).(map[string]any)
	emptyApps, ok := emptyUsage["apps"].([]any)
	if !ok || emptyApps == nil || len(emptyApps) != 0 {
		t.Fatalf("empty-day get_usage=%v", emptyUsage)
	}
	badUsage := callTool(t, mcpA, "get_usage", map[string]any{
		"machine_id": uuid.NewString(), "date": usageDate,
	})
	if !badUsage.IsError {
		t.Fatal("unknown machine get_usage should error")
	}

	// ControlAPI + MCP list_facts (raw fg.sample titles).
	fromQ := sentAt.Add(-time.Minute).UTC().Format(time.RFC3339)
	toQ := sentAt.Add(time.Minute).UTC().Format(time.RFC3339)
	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/facts?from="+url.QueryEscape(fromQ)+"&to="+url.QueryEscape(toQ)+"&kind=fg.sample", patA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET facts want 200, got %d %s", code, raw)
	}
	var factPage map[string]any
	if err := json.Unmarshal(raw, &factPage); err != nil {
		t.Fatal(err)
	}
	factRows, _ := factPage["facts"].([]any)
	if len(factRows) != 1 {
		t.Fatalf("facts page=%v", factPage)
	}
	fgRow := factRows[0].(map[string]any)
	if fgRow["kind"] != "fg.sample" || fgRow["title"] != "n" || fgRow["exe"] != "notepad.exe" {
		t.Fatalf("fg fact=%v", fgRow)
	}
	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/facts?from="+url.QueryEscape(fromQ)+"&to="+url.QueryEscape(toQ), "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("GET facts unauthenticated want 401, got %d %s", code, raw)
	}
	factsTool := decodeToolJSON(t, callTool(t, mcpA, "list_facts", map[string]any{
		"machine_id": machineID, "from": fromQ, "to": toQ, "kind": "fg.sample",
	})).(map[string]any)
	toolFacts, _ := factsTool["facts"].([]any)
	if len(toolFacts) != 1 {
		t.Fatalf("list_facts=%v", factsTool)
	}
	toolFg := toolFacts[0].(map[string]any)
	if toolFg["title"] != "n" {
		t.Fatalf("list_facts title=%v", toolFg)
	}
	badFactsList := callTool(t, mcpA, "list_facts", map[string]any{
		"machine_id": uuid.NewString(), "from": fromQ, "to": toQ,
	})
	if !badFactsList.IsError {
		t.Fatal("unknown machine list_facts should error")
	}

	// Production-path contract validation.
	code, raw = postJSON(t, http.MethodPost, base+"/v1/heartbeat", agentTok, map[string]any{
		"machine_id": machineID, "agent_version": "0.0.1-e2e", "hostname": "e2e-linux",
		"os_version": "linux", "applied_policy_version": 0,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("heartbeat missing time_zone want 400, got %d %s", code, raw)
	}
	assertErrorJSON(t, raw)
	badFacts := map[string]any{
		"machine_id": machineID, "stream_id": uuid.NewString(), "seq": 0,
		"sent_at": time.Now().UTC().Format(time.RFC3339), "time_zone": "UTC",
		"utc_offset_minutes": 0, "facts": []any{},
	}
	code, raw = postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, badFacts)
	if code != http.StatusBadRequest {
		t.Fatalf("facts seq=0 want 400, got %d %s", code, raw)
	}
	assertErrorJSON(t, raw)
	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/usage?date=", patA, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("usage empty date want 400, got %d %s", code, raw)
	}
	assertErrorJSON(t, raw)

	machinesObj := decodeToolJSON(t, callTool(t, mcpA, "list_machines", nil)).(map[string]any)
	machines, _ := machinesObj["machines"].([]any)
	if len(machines) != 1 {
		t.Fatalf("list_machines = %v", machinesObj)
	}

	catalogObj := decodeToolJSON(t, callTool(t, mcpA, "search_policy_catalog", map[string]any{
		"q": "Task Manager",
	})).(map[string]any)
	catalogDefs, _ := catalogObj["definitions"].([]any)
	if len(catalogDefs) != 1 {
		t.Fatalf("search_policy_catalog = %v", catalogObj)
	}
	def0, _ := catalogDefs[0].(map[string]any)
	if def0["id"] != policycatalog.IDDisableTaskMgr {
		t.Fatalf("catalog id=%v", def0["id"])
	}
	allCatalog := decodeToolJSON(t, callTool(t, mcpA, "search_policy_catalog", map[string]any{})).(map[string]any)
	allDefs, _ := allCatalog["definitions"].([]any)
	assertExactCatalogIDs(t, allDefs)
	// AC7: session token (not only PAT) can search the catalog over MCP.
	mcpSession := mcpConnect(t, base, sessionA)
	sessionCatalog := decodeToolJSON(t, callTool(t, mcpSession, "search_policy_catalog", map[string]any{
		"q": "logon",
	})).(map[string]any)
	sessionDefs, _ := sessionCatalog["definitions"].([]any)
	if len(sessionDefs) != 1 {
		t.Fatalf("session search_policy_catalog = %v", sessionCatalog)
	}
	if sid, _ := sessionDefs[0].(map[string]any)["id"].(string); sid != policycatalog.IDLogonHours {
		t.Fatalf("session catalog id=%v", sessionDefs[0])
	}
	code, raw = postJSON(t, http.MethodGet, base+"/v1/policy-definitions", patA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET policy-definitions: %d %s", code, raw)
	}
	var httpDefs []map[string]any
	if err := json.Unmarshal(raw, &httpDefs); err != nil {
		t.Fatal(err)
	}
	httpAny := make([]any, len(httpDefs))
	for i := range httpDefs {
		httpAny[i] = httpDefs[i]
	}
	assertExactCatalogIDs(t, httpAny)
	code, raw = postJSON(t, http.MethodGet, base+"/v1/policy-definitions/builtin%3Anope", patA, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown definition want 404, got %d %s", code, raw)
	}

	// T-31: builtin profiles list/get (ControlAPI + MCP manage_profile).
	code, raw = postJSON(t, http.MethodGet, base+"/v1/profiles", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauth profiles want 401, got %d %s", code, raw)
	}
	code, raw = postJSON(t, http.MethodGet, base+"/v1/profiles", patA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET profiles: %d %s", code, raw)
	}
	var httpProfiles []map[string]any
	if err := json.Unmarshal(raw, &httpProfiles); err != nil {
		t.Fatal(err)
	}
	httpProfAny := make([]any, len(httpProfiles))
	for i := range httpProfiles {
		httpProfAny[i] = httpProfiles[i]
	}
	assertExactProfileIDs(t, httpProfAny)
	code, raw = postJSON(t, http.MethodGet, base+"/v1/profiles/builtin%3Anope", patA, nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown profile want 404, got %d %s", code, raw)
	}
	profilesObj := decodeToolJSON(t, callTool(t, mcpA, "manage_profile", map[string]any{
		"action": "list",
	})).(map[string]any)
	mcpProfiles, _ := profilesObj["profiles"].([]any)
	assertExactProfileIDs(t, mcpProfiles)
	gotProf := decodeToolJSON(t, callTool(t, mcpA, "manage_profile", map[string]any{
		"action": "get",
		"id":     policyprofile.IDSchoolHours,
	})).(map[string]any)
	if gotProf["id"] != policyprofile.IDSchoolHours {
		t.Fatalf("manage_profile get = %v", gotProf)
	}

	pol := decodeToolJSON(t, callTool(t, mcpA, "assign_policy", map[string]any{
		"machine_id":       machineID,
		"expected_version": 0,
		"profile_ids":      []string{},
	})).(map[string]any)
	assign, _ := pol["assignment"].(map[string]any)
	policy, _ := pol["policy"].(map[string]any)
	if int(assign["version"].(float64)) != 1 || int(policy["version"].(float64)) != 1 {
		t.Fatalf("assign_policy versions = %v", pol)
	}

	gotMachine := decodeToolJSON(t, callTool(t, mcpA, "get_machine", map[string]any{
		"machine_id": machineID,
	})).(map[string]any)
	if int(gotMachine["desired_policy_version"].(float64)) != 1 {
		t.Fatalf("get_machine desired_policy_version=%v", gotMachine)
	}

	badPol := callTool(t, mcpA, "assign_policy", map[string]any{
		"machine_id":       machineID,
		"expected_version": 1,
		"profile_ids":      []string{"builtin:does_not_exist"},
	})
	if !badPol.IsError {
		t.Fatal("invalid assign_policy should error")
	}

	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/policy", patA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET policy: %d %s", code, raw)
	}
	var gotPol map[string]any
	if err := json.Unmarshal(raw, &gotPol); err != nil {
		t.Fatal(err)
	}
	if int(gotPol["version"].(float64)) != 1 {
		t.Fatalf("invalid assign_policy changed version: %v", gotPol)
	}

	status := decodeToolJSON(t, callTool(t, mcpA, "get_policy_status", map[string]any{
		"machine_id": machineID,
	})).(map[string]any)
	if int(status["desired_version"].(float64)) != 1 {
		t.Fatalf("get_policy_status desired=%v", status)
	}

	policyFacts := map[string]any{
		"machine_id": machineID, "stream_id": streamID, "seq": 2,
		"sent_at": sentAt.Format(time.RFC3339), "time_zone": "UTC", "utc_offset_minutes": 0,
		"facts": []any{
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "policy.result", "plugin": "e2e", "dur_s": 0,
				"data": map[string]any{"version": 1, "ok": true},
			},
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "policy.drift", "plugin": "e2e", "dur_s": 0,
				"data": map[string]any{"version": 1},
			},
		},
	}
	code, raw = postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, policyFacts)
	if code != http.StatusOK {
		t.Fatalf("POST policy facts: %d %s", code, raw)
	}
	for _, kind := range []string{"policy.result", "policy.drift"} {
		listed := decodeToolJSON(t, callTool(t, mcpA, "list_facts", map[string]any{
			"machine_id": machineID, "from": fromQ, "to": toQ, "kind": kind,
		})).(map[string]any)
		rows, _ := listed["facts"].([]any)
		if len(rows) != 1 {
			t.Fatalf("list_facts kind=%s: %v", kind, listed)
		}
	}

	code, hb = heartbeat(t, base, agentTok, machineID, 0)
	if code != http.StatusOK {
		t.Fatalf("heartbeat after policy: %d", code)
	}
	if int(hb["desired_policy_version"].(float64)) != 1 {
		t.Fatalf("desired_policy_version = %v, want 1", hb["desired_policy_version"])
	}

	stdoutMarker := "hello-from-linux-e2e-" + uuid.NewString()[:8]
	job := decodeToolJSON(t, callTool(t, mcpA, "run_script", map[string]any{
		"machine_id": machineID,
		"type":       "cmd",
		"payload":    "echo " + stdoutMarker,
		"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})).(map[string]any)
	jobID, _ := job["id"].(string)
	if jobID == "" {
		t.Fatalf("missing job id: %v", job)
	}

	code, hb = heartbeat(t, base, agentTok, machineID, 1)
	if code != http.StatusOK {
		t.Fatalf("heartbeat pending: %d", code)
	}
	pending, _ := hb["pending_job_ids"].([]any)
	found := false
	for _, id := range pending {
		if id == jobID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("pending_job_ids missing %s: %v", jobID, pending)
	}

	// Agent client claims and posts real stdout/exit_code (simulates Windows agent).
	out, err := exec.Command("sh", "-c", "echo "+stdoutMarker).CombinedOutput()
	if err != nil {
		t.Fatalf("local echo: %v", err)
	}
	claimAndComplete(t, base, agentTok, machineID, jobID, string(out), 0)

	got := decodeToolJSON(t, callTool(t, mcpA, "get_job", map[string]any{"job_id": jobID})).(map[string]any)
	if got["status"] != "succeeded" {
		t.Fatalf("job status = %v", got["status"])
	}
	stdout, _ := got["stdout"].(string)
	if !strings.Contains(stdout, stdoutMarker) {
		t.Fatalf("stdout missing marker: %q", stdout)
	}
	if int(got["exit_code"].(float64)) != 0 {
		t.Fatalf("exit_code = %v", got["exit_code"])
	}

	events := decodeToolJSON(t, callTool(t, mcpA, "list_events", map[string]any{
		"machine_id": machineID,
	})).(map[string]any)
	evts, _ := events["events"].([]any)
	if len(evts) == 0 {
		t.Fatalf("expected events, got %v", events)
	}

	// Cross-tenant isolation: Tenant B cannot see/control Tenant A's assets.
	emailB := "b-" + uuid.NewString()[:8] + "@example.com"
	sessionB := registerLogin(t, base, emailB, pass+"B", "tenant-b-"+uuid.NewString()[:8])
	patB := issuePAT(t, base, sessionB)
	mcpB := mcpConnect(t, base, patB)

	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/usage?date="+usageDate, patB, nil)
	if code != http.StatusNotFound {
		t.Fatalf("GET usage cross-tenant want 404, got %d %s", code, raw)
	}
	resUsageB := callTool(t, mcpB, "get_usage", map[string]any{"machine_id": machineID, "date": usageDate})
	if !resUsageB.IsError {
		t.Fatal("tenant B get_usage should fail")
	}
	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/facts?from="+url.QueryEscape(fromQ)+"&to="+url.QueryEscape(toQ), patB, nil)
	if code != http.StatusNotFound {
		t.Fatalf("GET facts cross-tenant want 404, got %d %s", code, raw)
	}
	resFactsB := callTool(t, mcpB, "list_facts", map[string]any{"machine_id": machineID, "from": fromQ, "to": toQ})
	if !resFactsB.IsError {
		t.Fatal("tenant B list_facts should fail")
	}

	listBObj := decodeToolJSON(t, callTool(t, mcpB, "list_machines", nil)).(map[string]any)
	listB, _ := listBObj["machines"].([]any)
	if len(listB) != 0 {
		t.Fatalf("tenant B saw machines: %v", listBObj)
	}
	res := callTool(t, mcpB, "get_job", map[string]any{"job_id": jobID})
	if !res.IsError {
		t.Fatal("tenant B get_job should fail")
	}
	assertStructuredContentObject(t, res)
	res = callTool(t, mcpB, "list_events", map[string]any{"machine_id": machineID})
	if res.IsError {
		// error is fine
	} else {
		page := decodeToolJSON(t, res).(map[string]any)
		if ev, _ := page["events"].([]any); len(ev) != 0 {
			t.Fatalf("tenant B saw events: %v", page)
		}
	}
	res = callTool(t, mcpB, "manage_agent_tokens", map[string]any{
		"action": "revoke", "id": agentTokID,
	})
	if !res.IsError {
		t.Fatal("cross-tenant revoke should fail")
	}

	// Token revocation → subsequent agent use is 401.
	_ = decodeToolJSON(t, callTool(t, mcpA, "manage_agent_tokens", map[string]any{
		"action": "revoke", "id": agentTokID,
	}))
	code, _ = heartbeat(t, base, agentTok, machineID, 1)
	if code != http.StatusUnauthorized {
		t.Fatalf("revoked agent heartbeat status=%d, want 401", code)
	}

	// Revoked PAT also yields HTTP 401 at the MCP transport.
	req, err := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+patA)
	// Revoke the PAT via ControlAPI session.
	keysCode, keysRaw := postJSON(t, http.MethodGet, base+"/v1/api-keys", sessionA, nil)
	if keysCode != http.StatusOK {
		t.Fatalf("list api-keys: %d %s", keysCode, keysRaw)
	}
	var keys []map[string]any
	if err := json.Unmarshal(keysRaw, &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 {
		t.Fatal("expected at least one api key")
	}
	patID, _ := keys[0]["id"].(string)
	delCode, delRaw := postJSON(t, http.MethodDelete, base+"/v1/api-keys/"+patID, sessionA, nil)
	if delCode != http.StatusNoContent {
		t.Fatalf("delete api-key: %d %s", delCode, delRaw)
	}
	mcpRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mcpRes.Body.Close() }()
	if mcpRes.StatusCode != http.StatusUnauthorized {
		body, _ := io.ReadAll(mcpRes.Body)
		t.Fatalf("revoked PAT mcp status=%d body=%s", mcpRes.StatusCode, body)
	}
}

// TestTC16_FailClosedMongoHung covers a Mongo that accepts TCP and never
// speaks. Startup must exit inside the open budget instead of listening.
func TestTC16_FailClosedMongoHung(t *testing.T) {
	mongoURI(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				time.Sleep(time.Minute)
			}()
		}
	}()

	serverBin := buildServer(t)
	// runServe bounds Open+indexes+seed at 15s. 25s leaves room for process
	// start and fails the test if that budget is ignored.
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, serverBin)
	cmd.Env = append(os.Environ(),
		"DAD_JOKE_MONGODB_URI=mongodb://"+ln.Addr().String(),
		"DAD_JOKE_HTTP_ADDR=127.0.0.1:0",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	_ = ln.Close()
	<-acceptDone
	out := stdout.String() + stderr.String()
	if ctx.Err() != nil {
		t.Fatalf("server did not fail closed within the open budget: %v\n%s", ctx.Err(), out)
	}
	if err == nil {
		t.Fatal("server started against a hung mongo; want non-zero exit")
	}
	if strings.Contains(out, "listening on") {
		t.Fatalf("server listened: %s", out)
	}
	if !strings.Contains(out, "open store") && !strings.Contains(out, "mongo") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// TestTC16_FailClosedMongoUnavailable covers Issue #16 AC #5.
func TestTC16_FailClosedMongoUnavailable(t *testing.T) {
	mongoURI(t) // require the suite's mongo env so this job is intentional

	// 1) Startup must fail cleanly when MongoDB is unreachable (no listener).
	serverBin := buildServer(t)
	badURI := "mongodb://127.0.0.1:1"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, serverBin)
	cmd.Env = append(os.Environ(),
		"DAD_JOKE_MONGODB_URI="+badURI,
		"DAD_JOKE_HTTP_ADDR=127.0.0.1:0",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("server started with unreachable mongo; want non-zero exit")
	}
	if !strings.Contains(stderr.String(), "open store") && !strings.Contains(stderr.String(), "mongo") {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}

	// 2) /healthz returns 503 when the store Ping fails after start.
	st := openStore(t)
	base := startLiveServer(t, st)
	code, raw := postJSON(t, http.MethodGet, base+"/healthz", "", nil)
	if code != http.StatusOK {
		t.Fatalf("healthz before close: %d %s", code, raw)
	}
	if err := st.Close(context.Background()); err != nil {
		t.Fatalf("close store: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, raw = postJSON(t, http.MethodGet, base+"/healthz", "", nil)
		if code == http.StatusServiceUnavailable {
			var body map[string]string
			_ = json.Unmarshal(raw, &body)
			if body["status"] != "unavailable" {
				t.Fatalf("body = %s", raw)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("healthz never went unavailable; last=%d %s", code, raw)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func buildServer(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "server")
	cmd := exec.Command("go", "build", "-o", out, "./cmd/server")
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build server: %v\n%s", err, raw)
	}
	return out
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// e2e/linux → repo root
	root := filepath.Clean(filepath.Join(wd, "../.."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root from %s: %v", wd, err)
	}
	return root
}

func assertExactCatalogIDs(t *testing.T, defs []any) {
	t.Helper()
	got := make([]string, 0, len(defs))
	for _, d := range defs {
		m, _ := d.(map[string]any)
		id, _ := m["id"].(string)
		got = append(got, id)
	}
	sort.Strings(got)
	want := append([]string(nil), policycatalog.ExpectedBuiltinIDs...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("catalog ids=%v want %v", got, want)
	}
}

func assertExactProfileIDs(t *testing.T, profiles []any) {
	t.Helper()
	got := make([]string, 0, len(profiles))
	for _, p := range profiles {
		m, _ := p.(map[string]any)
		id, _ := m["id"].(string)
		got = append(got, id)
	}
	sort.Strings(got)
	want := append([]string(nil), policyprofile.ExpectedBuiltinIDs...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("profile ids=%v want %v", got, want)
	}
}

func TestTC16_HealthzOK(t *testing.T) {
	st := openStore(t)
	base := startLiveServer(t, st)
	code, raw := postJSON(t, http.MethodGet, base+"/healthz", "", nil)
	if code != http.StatusOK {
		t.Fatalf("healthz: %d %s", code, raw)
	}
	if !strings.Contains(string(raw), `"ok"`) {
		t.Fatalf("body=%s", raw)
	}
}

// TestUsageBinaryMetadata_Issue139 covers enriched fg.sample metadata through
// usage/facts HTTP+MCP and AppLocker binary_name assign_policy validation.
func TestUsageBinaryMetadata_Issue139(t *testing.T) {
	st := openStore(t)
	base := startLiveServer(t, st)

	emailA := "meta-a-" + uuid.NewString()[:8] + "@example.com"
	pass := "E2e!pass-" + uuid.NewString()[:8]
	sessionA := registerLogin(t, base, emailA, pass, "tenant-meta-a-"+uuid.NewString()[:8])
	patA := issuePAT(t, base, sessionA)
	mcpA := mcpConnect(t, base, patA)
	created := decodeToolJSON(t, callTool(t, mcpA, "manage_agent_tokens", map[string]any{
		"action": "create", "name": "agent-meta",
	})).(map[string]any)
	agentTok, _ := created["token"].(string)
	if !strings.HasPrefix(agentTok, "dj_agt_") {
		t.Fatalf("agent token: %v", created)
	}

	emailB := "meta-b-" + uuid.NewString()[:8] + "@example.com"
	sessionB := registerLogin(t, base, emailB, pass, "tenant-meta-b-"+uuid.NewString()[:8])
	patB := issuePAT(t, base, sessionB)
	mcpB := mcpConnect(t, base, patB)

	machineID := uuid.NewString()
	code, _ := heartbeat(t, base, agentTok, machineID, 0)
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d", code)
	}

	sentAt := time.Now().UTC().Truncate(time.Second)
	streamID := uuid.NewString()
	hash1 := "0x" + strings.Repeat("11", 32)
	hash2 := "0x" + strings.Repeat("22", 32)
	path := `C:\Program Files\Games\game.exe`
	pub := "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US"
	usageDate := sentAt.UTC().Format("2006-01-02")
	fromQ := sentAt.Add(-time.Minute).UTC().Format(time.RFC3339)
	toQ := sentAt.Add(time.Minute).UTC().Format(time.RFC3339)

	// Signed binary with path/publisher/sha256 + unsigned + mid-day hash change + legacy.
	factsBody := map[string]any{
		"machine_id": machineID, "stream_id": streamID, "seq": 1,
		"sent_at": sentAt.Format(time.RFC3339), "time_zone": "UTC", "utc_offset_minutes": 0,
		"facts": []any{
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "proc.sample", "plugin": "e2e", "dur_s": 60,
				"data": map[string]any{"exes": []any{"game.exe", "chat.exe"}},
			},
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "fg.sample", "plugin": "e2e", "dur_s": 30,
				"data": map[string]any{
					"exe": "game.exe", "path": path, "publisher": pub, "sha256": hash1,
					"pid": 1, "title": "Game", "idle_s": 0,
				},
			},
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "fg.sample", "plugin": "e2e", "dur_s": 40,
				"data": map[string]any{
					"exe": "game.exe", "path": path, "publisher": pub, "sha256": hash2,
					"pid": 1, "title": "Game", "idle_s": 0,
				},
			},
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "fg.sample", "plugin": "e2e", "dur_s": 15,
				"data": map[string]any{
					"exe": "chat.exe", "path": `C:\Apps\chat.exe`, "publisher": "", "sha256": "0x" + strings.Repeat("33", 32),
					"pid": 2, "title": "Chat", "idle_s": 0,
				},
			},
			map[string]any{
				"ts": sentAt.Format(time.RFC3339), "kind": "fg.sample", "plugin": "e2e", "dur_s": 10,
				"data": map[string]any{"exe": "legacy.exe", "pid": 3, "title": "L", "idle_s": 0},
			},
		},
	}
	code, raw := postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, factsBody)
	if code != http.StatusOK {
		t.Fatalf("POST facts: %d %s", code, raw)
	}
	var ack map[string]any
	_ = json.Unmarshal(raw, &ack)
	if ack["duplicate"] != false {
		t.Fatalf("ack=%v", ack)
	}
	code, raw = postJSON(t, http.MethodPost, base+"/v1/facts", agentTok, factsBody)
	if code != http.StatusOK {
		t.Fatalf("POST facts replay: %d %s", code, raw)
	}
	_ = json.Unmarshal(raw, &ack)
	if ack["duplicate"] != true {
		t.Fatalf("replay must be idempotent: %v", ack)
	}

	unsignedPath := `C:\Apps\chat.exe`
	unsignedHash := "0x" + strings.Repeat("33", 32)

	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/usage?date="+usageDate, patA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET usage: %d %s", code, raw)
	}
	var usage map[string]any
	if err := json.Unmarshal(raw, &usage); err != nil {
		t.Fatal(err)
	}
	assertIssue139Usage(t, usage, path, pub, hash1, hash2, unsignedPath, unsignedHash)

	usageTool := decodeToolJSON(t, callTool(t, mcpA, "get_usage", map[string]any{
		"machine_id": machineID, "date": usageDate,
	})).(map[string]any)
	assertIssue139Usage(t, usageTool, path, pub, hash1, hash2, unsignedPath, unsignedHash)

	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/facts?from="+url.QueryEscape(fromQ)+"&to="+url.QueryEscape(toQ)+"&kind=fg.sample", patA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET facts: %d %s", code, raw)
	}
	var factPage map[string]any
	_ = json.Unmarshal(raw, &factPage)
	assertIssue139Facts(t, factPage, path, pub, hash1, hash2, unsignedPath, unsignedHash)

	factsTool := decodeToolJSON(t, callTool(t, mcpA, "list_facts", map[string]any{
		"machine_id": machineID, "from": fromQ, "to": toQ, "kind": "fg.sample",
	})).(map[string]any)
	assertIssue139Facts(t, factsTool, path, pub, hash1, hash2, unsignedPath, unsignedHash)

	// Cross-tenant isolation.
	code, raw = postJSON(t, http.MethodGet, base+"/v1/machines/"+machineID+"/usage?date="+usageDate, patB, nil)
	if code != http.StatusNotFound {
		t.Fatalf("cross-tenant usage want 404, got %d %s", code, raw)
	}
	if res := callTool(t, mcpB, "get_usage", map[string]any{"machine_id": machineID, "date": usageDate}); !res.IsError {
		t.Fatal("tenant B get_usage should fail")
	}

	childSID := "S-1-5-21-1-2-3-1001"
	pubOnly := callTool(t, mcpA, "assign_policy", map[string]any{
		"machine_id": machineID, "expected_version": 0, "profile_ids": []string{},
		"preview": true,
		"overrides": []any{
			map[string]any{
				"definition_id": "builtin:applocker.block_exe",
				"state":         "enabled",
				"params": map[string]any{
					"sid": childSID, "mode": "enforce", "publisher": pub,
				},
			},
		},
	})
	if pubOnly.IsError {
		t.Fatalf("publisher-only preview: %s", toolText(t, pubOnly))
	}
	pubGame := callTool(t, mcpA, "assign_policy", map[string]any{
		"machine_id": machineID, "expected_version": 0, "profile_ids": []string{},
		"preview": true,
		"overrides": []any{
			map[string]any{
				"definition_id": "builtin:applocker.block_exe",
				"state":         "enabled",
				"params": map[string]any{
					"sid": childSID, "mode": "enforce", "publisher": pub, "binary_name": "game.exe",
				},
			},
		},
	})
	if pubGame.IsError {
		t.Fatalf("publisher+binary preview: %s", toolText(t, pubGame))
	}

	negatives := []map[string]any{
		{"sid": childSID, "mode": "enforce", "sha256": "0x" + strings.Repeat("ab", 32), "binary_name": "game.exe"},
		{"sid": childSID, "mode": "enforce", "publisher": pub, "binary_name": `dir\game.exe`},
		{"sid": childSID, "mode": "enforce", "publisher": pub, "binary_name": "foo/bar.exe"},
		{"sid": childSID, "mode": "enforce", "publisher": pub, "binary_name": "..exe"},
		{"sid": childSID, "mode": "enforce", "publisher": pub, "binary_name": "bad<.exe"},
		{"sid": childSID, "mode": "enforce", "publisher": pub, "binary_name": ""},
		{"sid": childSID, "mode": "enforce", "publisher": pub, "binary_name": "game exe"},
	}
	for _, preview := range []bool{true, false} {
		for i, params := range negatives {
			res := callTool(t, mcpA, "assign_policy", map[string]any{
				"machine_id": machineID, "expected_version": 0, "profile_ids": []string{},
				"preview": preview,
				"overrides": []any{
					map[string]any{
						"definition_id": "builtin:applocker.block_exe",
						"state":         "enabled",
						"params":        params,
					},
				},
			})
			if !res.IsError {
				t.Fatalf("MCP negative[%d] preview=%v should error", i, preview)
			}
			body := map[string]any{
				"expected_version": 0,
				"profile_ids":      []string{},
				"preview":          preview,
				"overrides": []any{
					map[string]any{
						"definition_id": "builtin:applocker.block_exe",
						"state":         "enabled",
						"params":        params,
					},
				},
			}
			code, raw = postJSON(t, http.MethodPut, base+"/v1/machines/"+machineID+"/assignment", patA, body)
			if code != http.StatusBadRequest {
				t.Fatalf("HTTP negative[%d] preview=%v want 400, got %d %s", i, preview, code, raw)
			}
		}
	}
}

func jsonInt(t *testing.T, v any) int {
	t.Helper()
	n, ok := v.(float64)
	if !ok {
		t.Fatalf("want JSON number, got %T %v", v, v)
	}
	return int(n)
}

// assertIssue139Usage checks HTTP and MCP usage payloads for signed hashes,
// unsigned identity, and legacy basename-only rows.
func assertIssue139Usage(t *testing.T, usage map[string]any, path, pub, hash1, hash2, unsignedPath, unsignedHash string) {
	t.Helper()
	apps, _ := usage["apps"].([]any)
	if len(apps) != 3 {
		t.Fatalf("usage apps=%v", usage)
	}
	byExe := map[string]map[string]any{}
	for _, a := range apps {
		m := a.(map[string]any)
		byExe[m["exe"].(string)] = m
	}
	game := byExe["game.exe"]
	if game == nil || jsonInt(t, game["seconds"]) != 60 || jsonInt(t, game["fg_seconds"]) != 70 {
		t.Fatalf("game usage=%v", game)
	}
	obs, _ := game["observations"].([]any)
	if len(obs) != 2 {
		t.Fatalf("game observations=%v", game["observations"])
	}
	obsHashes := map[string]int{}
	for _, o := range obs {
		om := o.(map[string]any)
		if om["path"] != path || om["publisher"] != pub {
			t.Fatalf("obs=%v", om)
		}
		sha, _ := om["sha256"].(string)
		if sha == "" {
			t.Fatalf("obs missing sha256: %v", om)
		}
		obsHashes[sha] = jsonInt(t, om["fg_seconds"])
	}
	if obsHashes[hash1] != 30 || obsHashes[hash2] != 40 {
		t.Fatalf("obsHashes=%v", obsHashes)
	}
	chat := byExe["chat.exe"]
	if chat == nil || jsonInt(t, chat["fg_seconds"]) != 15 {
		t.Fatalf("chat=%v", chat)
	}
	chatObs, _ := chat["observations"].([]any)
	if len(chatObs) != 1 {
		t.Fatalf("chat obs=%v", chat["observations"])
	}
	chatID := chatObs[0].(map[string]any)
	if chatID["path"] != unsignedPath || chatID["publisher"] != "" || chatID["sha256"] != unsignedHash {
		t.Fatalf("unsigned observation identity=%v", chatID)
	}
	legacy := byExe["legacy.exe"]
	if legacy == nil || jsonInt(t, legacy["fg_seconds"]) != 10 {
		t.Fatalf("legacy=%v", legacy)
	}
	if _, hasObs := legacy["observations"]; hasObs {
		if arr, _ := legacy["observations"].([]any); len(arr) != 0 {
			t.Fatalf("legacy must not invent observations: %v", legacy)
		}
	}
	// proc.sample must not inflate fg_seconds beyond the fg.sample totals above.
	if jsonInt(t, game["seconds"]) != 60 {
		t.Fatalf("proc seconds leaked into wrong field: %v", game)
	}
}

// assertIssue139Facts checks HTTP and MCP fact listings for path/publisher/sha256.
func assertIssue139Facts(t *testing.T, factPage map[string]any, path, pub, hash1, hash2, unsignedPath, unsignedHash string) {
	t.Helper()
	factRows, _ := factPage["facts"].([]any)
	if len(factRows) != 4 {
		t.Fatalf("fg facts=%v", factPage)
	}
	seenHash := map[string]bool{}
	var sawUnsigned, sawLegacy bool
	for _, row := range factRows {
		m := row.(map[string]any)
		exe, _ := m["exe"].(string)
		switch exe {
		case "game.exe":
			if m["path"] != path || m["publisher"] != pub {
				t.Fatalf("signed fact=%v", m)
			}
			sha, _ := m["sha256"].(string)
			if sha != hash1 && sha != hash2 {
				t.Fatalf("signed fact sha256=%v want %s or %s: %v", m["sha256"], hash1, hash2, m)
			}
			seenHash[sha] = true
		case "chat.exe":
			if m["path"] != unsignedPath || m["publisher"] != "" || m["sha256"] != unsignedHash {
				t.Fatalf("unsigned fact identity=%v", m)
			}
			sawUnsigned = true
		case "legacy.exe":
			if _, ok := m["path"]; ok {
				t.Fatalf("legacy fact should omit path: %v", m)
			}
			if _, ok := m["sha256"]; ok {
				t.Fatalf("legacy fact should omit sha256: %v", m)
			}
			sawLegacy = true
		}
	}
	if !seenHash[hash1] || !seenHash[hash2] || !sawUnsigned || !sawLegacy {
		t.Fatalf("missing fact kinds hash1=%v hash2=%v unsigned=%v legacy=%v", seenHash[hash1], seenHash[hash2], sawUnsigned, sawLegacy)
	}
}
