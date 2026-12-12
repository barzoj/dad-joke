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
// standalone GET|POST /oauth/signup (Account created) → OAuth authorize login →
// MCP manage_agent_tokens (create) → AgentAPI heartbeat → MCP list_machines.
// Reuses #88/#90/#108/#109/#94 helpers and coverage for metadata, mid-authorize
// signup, and PAT-on-heartbeat 401; this test matches the parent doc's primary
// order (account first, then connect) and asserts every UI label the doc quotes.
func TestE2E_HostedGettingStarted_SignupOAuthAgentTokenListMachines(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "hosted-gs-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"

	c := cookieClient()
	g1, err := c.Get(base + "/oauth/signup")
	if err != nil {
		t.Fatal(err)
	}
	sBody := readBody(t, g1)
	if g1.StatusCode != 200 {
		t.Fatalf("standalone signup get status=%d body=%s", g1.StatusCode, sBody)
	}
	assertHTMLNotJSONError(t, g1.StatusCode, sBody)
	assertContainsAll(t, sBody, "standalone signup page",
		"Dad Joke",
		"Create parent account",
		">Email<",
		">Password<",
		">Confirm password<",
		"Create account",
		`action="/oauth/signup"`,
	)
	if htmlFormValue(sBody, "client_id") != "" || htmlFormValue(sBody, "redirect_uri") != "" {
		t.Fatalf("standalone signup must not carry authorize params: %s", sBody)
	}
	csrf := htmlFormValue(sBody, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf on standalone signup form")
	}

	s2, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {csrf}, "email": {email},
		"password": {pass}, "password_confirm": {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	success := readBody(t, s2)
	if s2.StatusCode != http.StatusOK {
		t.Fatalf("standalone signup post status=%d body=%s", s2.StatusCode, success)
	}
	assertHTMLNotJSONError(t, s2.StatusCode, success)
	assertContainsAll(t, success, "standalone signup success",
		"Account created",
		"You are signed in. You can close this window.",
	)
	if hasBareOAuthAuthorizeTarget(success) || strings.Contains(success, "/oauth/authorize") {
		t.Fatalf("standalone signup success must not link to authorize: %s", success)
	}
	if hasMetaRefresh(success) {
		t.Fatalf("standalone signup success must not meta-refresh: %s", success)
	}

	// Separate OAuth connect after standalone account creation (doc steps 2–3).
	// Inline authorize GET so we assert Allow access + form action (not only brand).
	redir := "http://127.0.0.1:39120/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	state := "hosted-gs-" + uuid.NewString()[:8]
	authQ := authorizeQueryValues(clientID, redir, challenge, e2eResource(base), state)

	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	assertHTMLNotJSONError(t, loginResp.StatusCode, loginBody)
	assertContainsAll(t, loginBody, "authorize page",
		"Dad Joke",
		"Authorize",
		">Email<",
		">Password<",
		"Allow access",
		`action="/oauth/authorize"`,
		"No account? Sign up",
	)
	signupHref := hrefFor(loginBody, "No account? Sign up")
	if signupHref == "" || !strings.Contains(signupHref, "/oauth/signup?") {
		t.Fatalf("authorize signup link missing/bad: %q body=%s", signupHref, loginBody)
	}
	loginCSRF := htmlFormValue(loginBody, "csrf")
	if loginCSRF == "" {
		t.Fatal("missing csrf on authorize form")
	}

	post, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {loginCSRF}, "email": {email}, "password": {pass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	postBody := readBody(t, post)
	if post.StatusCode != http.StatusFound {
		t.Fatalf("authorize post status=%d body=%s", post.StatusCode, postBody)
	}
	loc := post.Header.Get("Location")
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	code := lu.Query().Get("code")
	if !strings.HasPrefix(loc, redir) || code == "" || lu.Query().Get("state") != state {
		t.Fatalf("authorize continue loc=%s", loc)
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

	// Server still rejects wrong-kind credentials on AgentAPI. Windows install
	// fail-closed for PAT / enroll-401 is covered by e2e/enroll_token_test.go.
	assertPATRejectedOnHeartbeat(t, base, tokens.AccessToken)

	machineID := uuid.NewString()
	hbCode, _ := heartbeat(t, base, agentTok, machineID, 0)
	if hbCode != http.StatusOK {
		t.Fatalf("heartbeat status=%d", hbCode)
	}

	listed := decodeToolJSON(t, callTool(t, mcpSession, "list_machines", map[string]any{}))
	assertMachineListed(t, listed, machineID)
}

func assertContainsAll(t *testing.T, body, where string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(body, n) {
			t.Fatalf("%s missing %q: %s", where, n, body)
		}
	}
}
