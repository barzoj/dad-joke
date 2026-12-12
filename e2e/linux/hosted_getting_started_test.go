//go:build e2e && linux

package linux_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/google/uuid"
)

// Exercises the hosted getting-started server-side path
// (docs/HOSTED_GETTING_STARTED.md) on a deployment with signup + OAuth enabled:
// OAuth signup → authorize continue → MCP manage_agent_tokens (create) →
// AgentAPI heartbeat → MCP list_machines. Reuses #88/#90/#108/#109/#94 coverage
// for metadata, connect, signup landings, and PAT-on-heartbeat 401; this test
// only fills the gap where an OAuth MCP session creates the agent token.
func TestE2E_HostedGettingStarted_SignupOAuthAgentTokenListMachines(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	redir := "http://127.0.0.1:39120/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	state := "hosted-gs-" + uuid.NewString()[:8]
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), state)

	c := cookieClient()
	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	if !strings.Contains(loginBody, "Dad Joke") || !strings.Contains(loginBody, "Allow access") {
		t.Fatalf("authorize page missing brand/Allow access: %s", loginBody)
	}
	signupHref := hrefFor(loginBody, "No account? Sign up")
	if signupHref == "" || !strings.Contains(signupHref, "/oauth/signup?") {
		t.Fatalf("missing signup link: %q body=%s", signupHref, loginBody)
	}

	signupURL := signupHref
	if strings.HasPrefix(signupHref, "/") {
		signupURL = base + signupHref
	}
	s1, err := c.Get(signupURL)
	if err != nil {
		t.Fatal(err)
	}
	sBody := readBody(t, s1)
	if s1.StatusCode != 200 {
		t.Fatalf("signup get status=%d body=%s", s1.StatusCode, sBody)
	}
	assertHTMLNotJSONError(t, s1.StatusCode, sBody)
	if !strings.Contains(sBody, "Create parent account") || !strings.Contains(sBody, "Create account") {
		t.Fatalf("signup page missing Create parent account / Create account: %s", sBody)
	}
	if htmlFormValue(sBody, "client_id") != clientID || htmlFormValue(sBody, "state") != state {
		t.Fatalf("signup form dropped OAuth params: %s", sBody)
	}
	csrf := htmlFormValue(sBody, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf on signup form")
	}

	email := "hosted-gs-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	s2, err := c.PostForm(base+"/oauth/signup", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {email},
		"password": {pass}, "password_confirm": {pass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	s2Body := readBody(t, s2)
	if s2.StatusCode != http.StatusFound {
		t.Fatalf("signup post status=%d body=%s", s2.StatusCode, s2Body)
	}
	loc := s2.Header.Get("Location")
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(loc, redir) {
		t.Fatalf("signup continue Location=%s want prefix %s", loc, redir)
	}
	code := lu.Query().Get("code")
	if code == "" || lu.Query().Get("state") != state {
		t.Fatalf("signup continue loc=%s", loc)
	}

	tokens := exchangeCodeE2E(t, base, clientID, redir, code, verifier)
	mcpSession := mcpConnect(t, base, tokens.AccessToken)

	// Negative: create without name is a tool error (hosted path requires a label).
	badCreate := callTool(t, mcpSession, "manage_agent_tokens", map[string]any{
		"action": "create",
	})
	if badCreate == nil || !badCreate.IsError {
		t.Fatalf("manage_agent_tokens create without name want tool error, got %#v", badCreate)
	}

	created := decodeToolJSON(t, callTool(t, mcpSession, "manage_agent_tokens", map[string]any{
		"action": "create", "name": "living-room-pc",
	})).(map[string]any)
	agentTok, _ := created["token"].(string)
	if !strings.HasPrefix(agentTok, "dj_agt_") {
		t.Fatalf("want dj_agt_ agent token from MCP, got %#v", created)
	}
	if name, _ := created["name"].(string); name != "living-room-pc" {
		t.Fatalf("created name=%q want living-room-pc full=%#v", name, created)
	}

	// Same failure mode as docs: PAT/session must not work on AgentAPI heartbeat.
	assertPATRejectedOnHeartbeat(t, base, tokens.AccessToken)

	machineID := uuid.NewString()
	hbCode, _ := heartbeat(t, base, agentTok, machineID, 0)
	if hbCode != http.StatusOK {
		t.Fatalf("heartbeat status=%d", hbCode)
	}

	listed := decodeToolJSON(t, callTool(t, mcpSession, "list_machines", map[string]any{}))
	assertMachineListed(t, listed, machineID)
}
