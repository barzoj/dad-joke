package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/oauth"
	"github.com/barzoj/dad-joke/internal/ratelimit"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/barzoj/dad-joke/internal/tokenhash"
	"github.com/google/uuid"
)

func startOAuthServer(t *testing.T, st store.Store, publicBase string) (baseURL string, clock *time.Time) {
	t.Helper()
	return startOAuthServerCfg(t, st, server.Config{PublicBaseURL: publicBase})
}

func startOAuthServerCfg(t *testing.T, st store.Store, cfg server.Config) (baseURL string, clock *time.Time) {
	t.Helper()
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	clock = &now
	secure := false
	cfg.Store = st
	if cfg.CookieSecure == nil {
		cfg.CookieSecure = &secure
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return clock.UTC() }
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
	baseURL = "http://" + ln.Addr().String()
	return baseURL, clock
}

func pkcePair(t *testing.T) (verifier, challenge string) {
	t.Helper()
	verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	if len(verifier) < 43 {
		t.Fatal("verifier too short")
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func registerClient(t *testing.T, base, redirect string) string {
	t.Helper()
	body := `{"redirect_uris":[` + jsonString(redirect) + `],"client_name":"test-client","token_endpoint_auth_method":"none"}`
	resp, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("register status=%d body=%s", resp.StatusCode, b)
	}
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.ClientID == "" {
		t.Fatal("empty client_id")
	}
	return out.ClientID
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func seedUser(t *testing.T, st store.Store, email, pass string) string {
	t.Helper()
	// Tenant name defaults to email so parallel tenants never collide.
	res, err := createuser.Run(context.Background(), st, email, pass, "")
	if err != nil {
		t.Fatal(err)
	}
	return res.TenantID
}

func TestOAuth_MetadataAndDisabledWithoutBaseURL(t *testing.T) {
	t.Parallel()
	st := memory.New()
	base, _ := startOAuthServer(t, st, "")
	resp, err := http.Get(base + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status=%d want 404 when OAuth disabled", resp.StatusCode)
	}

	st2 := memory.New()
	base2, _ := startOAuthServer(t, st2, "http://127.0.0.1:9")
	// Metadata must use configured public base, not listen address.
	resp2, err := http.Get(base2 + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp2.Body.Close() }()
	if resp2.StatusCode != 200 {
		t.Fatalf("status=%d", resp2.StatusCode)
	}
	var meta map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta["issuer"] != "http://127.0.0.1:9" {
		t.Fatalf("issuer=%v", meta["issuer"])
	}
	if meta["authorization_endpoint"] != "http://127.0.0.1:9/oauth/authorize" {
		t.Fatalf("authorize=%v", meta["authorization_endpoint"])
	}
	methods, _ := meta["code_challenge_methods_supported"].([]any)
	if len(methods) != 1 || methods[0] != "S256" {
		t.Fatalf("pkce methods=%v", methods)
	}
	issFlag, ok := meta["authorization_response_iss_parameter_supported"].(bool)
	if !ok || !issFlag {
		t.Fatalf("authorization_response_iss_parameter_supported=%v want true", meta["authorization_response_iss_parameter_supported"])
	}
	cimdFlag, ok := meta["client_id_metadata_document_supported"].(bool)
	if !ok || !cimdFlag {
		t.Fatalf("client_id_metadata_document_supported=%v want true", meta["client_id_metadata_document_supported"])
	}

	prm, err := http.Get(base2 + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prm.Body.Close() }()
	var pr map[string]any
	if err := json.NewDecoder(prm.Body).Decode(&pr); err != nil {
		t.Fatal(err)
	}
	if pr["resource"] != "http://127.0.0.1:9/mcp" {
		t.Fatalf("resource=%v", pr["resource"])
	}
}

func TestOAuth_HappyPathAndMCPWithPATStillWorks(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedUser(t, st, "parent@example.com", "password123")
	public := "http://oauth.test.invalid"
	base, _ := startOAuthServer(t, st, public)

	redir := "http://127.0.0.1:39999/callback"
	clientID := registerClient(t, base, redir)
	verifier, challenge := pkcePair(t)

	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	authURL := base + "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redir},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {public + "/mcp"},
		"scope":                 {"mcp"},
	}.Encode()
	resp, err := httpClient.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Dad Joke") {
		t.Fatalf("login page status=%d", resp.StatusCode)
	}
	csrf := formValue(string(body), "csrf")
	if csrf == "" {
		t.Fatal("missing csrf")
	}

	form := url.Values{
		"csrf":                  {csrf},
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redir},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {public + "/mcp"},
		"scope":                 {"mcp"},
		"email":                 {"parent@example.com"},
		"password":              {"password123"},
	}
	resp2, err := httpClient.PostForm(base+"/oauth/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp2.Body.Close() }()
	if resp2.StatusCode != http.StatusFound {
		b, _ := io.ReadAll(resp2.Body)
		t.Fatalf("authorize post status=%d body=%s", resp2.StatusCode, b)
	}
	loc := resp2.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" || u.Query().Get("state") != "xyz" {
		t.Fatalf("redirect loc=%s", loc)
	}
	if u.Query().Get("iss") != public {
		t.Fatalf("success iss=%q want %q loc=%s", u.Query().Get("iss"), public, loc)
	}
	if len(u.Query()["iss"]) != 1 {
		t.Fatalf("duplicate iss on success Location: %s", loc)
	}

	tokResp, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redir},
		"client_id":     {clientID},
		"code_verifier": {verifier},
		"resource":      {public + "/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tokResp.Body.Close() }()
	if tokResp.StatusCode != 200 {
		b, _ := io.ReadAll(tokResp.Body)
		t.Fatalf("token status=%d body=%s", tokResp.StatusCode, b)
	}
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tokens); err != nil {
		t.Fatal(err)
	}
	if !tokenhash.IsOAuthAccess(tokens.AccessToken) || !tokenhash.IsOAuthRefresh(tokens.RefreshToken) {
		t.Fatalf("unexpected token prefixes: %q %q", tokens.AccessToken, tokens.RefreshToken)
	}

	// MCP accepts OAuth access token.
	req, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`,
	))
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	mcpResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mcpResp.Body.Close() }()
	if mcpResp.StatusCode < 200 || mcpResp.StatusCode >= 300 {
		b, _ := io.ReadAll(mcpResp.Body)
		t.Fatalf("mcp oauth status=%d body=%s", mcpResp.StatusCode, b)
	}

	// Bearer PAT path unchanged: issue PAT via session-equivalent ControlAPI login then MCP.
	loginBody := `{"email":"parent@example.com","password":"password123"}`
	loginResp, err := http.Post(base+"/v1/auth/login", "application/json", strings.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loginResp.Body.Close() }()
	var sess struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&sess); err != nil {
		t.Fatal(err)
	}
	patReq, _ := http.NewRequest(http.MethodPost, base+"/v1/api-keys", strings.NewReader(`{"name":"mcp-pat"}`))
	patReq.Header.Set("Authorization", "Bearer "+sess.AccessToken)
	patReq.Header.Set("Content-Type", "application/json")
	patResp, err := http.DefaultClient.Do(patReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = patResp.Body.Close() }()
	var pat struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(patResp.Body).Decode(&pat); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pat.Token, "dj_pat_") {
		t.Fatalf("pat=%q", pat.Token)
	}
	patMCP, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`,
	))
	patMCP.Header.Set("Authorization", "Bearer "+pat.Token)
	patMCP.Header.Set("Content-Type", "application/json")
	patMCP.Header.Set("Accept", "application/json, text/event-stream")
	patMCPResp, err := http.DefaultClient.Do(patMCP)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = patMCPResp.Body.Close() }()
	if patMCPResp.StatusCode < 200 || patMCPResp.StatusCode >= 300 {
		b, _ := io.ReadAll(patMCPResp.Body)
		t.Fatalf("mcp pat status=%d body=%s", patMCPResp.StatusCode, b)
	}

	// WWW-Authenticate present on missing auth when OAuth is enabled.
	unauth, err := http.Post(base+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unauth.Body.Close() }()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401 got %d", unauth.StatusCode)
	}
	wa := unauth.Header.Get("WWW-Authenticate")
	if !strings.Contains(wa, "resource_metadata=") {
		t.Fatalf("WWW-Authenticate=%q", wa)
	}
}

func TestOAuth_FailureModes(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedUser(t, st, "parent@example.com", "password123")
	public := "http://oauth.test.invalid"
	base, clock := startOAuthServer(t, st, public)
	redir := "http://127.0.0.1:39998/cb"
	clientID := registerClient(t, base, redir)
	verifier, challenge := pkcePair(t)

	// Wrong password on consent page.
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	authURL := base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}.Encode()
	r1, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	csrf := formValue(string(b1), "csrf")
	r2, err := c.PostForm(base+"/oauth/authorize", url.Values{
		"csrf": {csrf}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"}, "email": {"parent@example.com"}, "password": {"wrong-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != 200 || !strings.Contains(string(b2), "invalid email or password") {
		t.Fatalf("want login error page, status=%d", r2.StatusCode)
	}

	// Happy path to get a code for further failure tests.
	code := completeAuthCode(t, base, public, clientID, redir, challenge, "parent@example.com", "password123")

	// PKCE mismatch
	badPKCE, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badPKCE.Body.Close() }()
	if badPKCE.StatusCode != http.StatusBadRequest {
		t.Fatalf("pkce status=%d", badPKCE.StatusCode)
	}

	// Fresh code for redirect_uri mismatch / success / replay
	code2 := completeAuthCode(t, base, public, clientID, redir, challenge, "parent@example.com", "password123")
	badRedir, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code2}, "redirect_uri": {"http://127.0.0.1:1/other"},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badRedir.Body.Close() }()
	if badRedir.StatusCode != http.StatusBadRequest {
		t.Fatalf("redirect mismatch status=%d", badRedir.StatusCode)
	}

	code3 := completeAuthCode(t, base, public, clientID, redir, challenge, "parent@example.com", "password123")
	okTok, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code3}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = okTok.Body.Close() }()
	if okTok.StatusCode != 200 {
		b, _ := io.ReadAll(okTok.Body)
		t.Fatalf("token ok status=%d %s", okTok.StatusCode, b)
	}
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(okTok.Body).Decode(&tokens)

	// Replay code
	replay, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code3}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replay.Body.Close() }()
	if replay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replay status=%d", replay.StatusCode)
	}

	// Expired code
	code4 := completeAuthCode(t, base, public, clientID, redir, challenge, "parent@example.com", "password123")
	*clock = clock.Add(10 * time.Minute)
	expired, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code4}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = expired.Body.Close() }()
	if expired.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired status=%d", expired.StatusCode)
	}

	// Expired access token rejected by MCP
	*clock = clock.Add(2 * time.Hour)
	req, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	req.Header.Set("Accept", "application/json")
	expMCP, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = expMCP.Body.Close() }()
	if expMCP.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired oat mcp status=%d", expMCP.StatusCode)
	}

	// Redirect URI mismatch at authorize
	*clock = time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	badAuth, err := http.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"http://127.0.0.1:1/evil"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badAuth.Body.Close() }()
	if badAuth.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad redirect authorize status=%d", badAuth.StatusCode)
	}
}

func TestOAuth_CrossTenantIsolation(t *testing.T) {
	t.Parallel()
	st := memory.New()
	_ = seedUser(t, st, "a@example.com", "password123")
	tenantB := seedUser(t, st, "b@example.com", "password123")
	machineBID := uuid.NewString()
	if err := st.Machines().Upsert(context.Background(), &store.Machine{
		ID: machineBID, TenantID: tenantB, Hostname: "b-host",
	}); err != nil {
		t.Fatal(err)
	}

	public := "http://oauth.test.invalid"
	base, _ := startOAuthServer(t, st, public)
	redir := "http://127.0.0.1:39997/cb"
	clientID := registerClient(t, base, redir)
	verifier, challenge := pkcePair(t)

	codeA := completeAuthCode(t, base, public, clientID, redir, challenge, "a@example.com", "password123")
	tokA := exchangeCode(t, base, clientID, redir, codeA, verifier)
	codeB := completeAuthCode(t, base, public, clientID, redir, challenge, "b@example.com", "password123")
	tokB := exchangeCode(t, base, clientID, redir, codeB, verifier)

	meA := getMe(t, base, tokA)
	meB := getMe(t, base, tokB)
	if meA["email"] == meB["email"] || meA["tenant_id"] == meB["tenant_id"] {
		t.Fatalf("expected distinct tenants: %#v %#v", meA, meB)
	}

	machinesA := getMachines(t, base, tokA)
	machinesB := getMachines(t, base, tokB)
	if len(machinesA) != 0 {
		t.Fatalf("tenant A OAuth token must not see tenant B machines, got %#v", machinesA)
	}
	if len(machinesB) != 1 {
		t.Fatalf("tenant B should see its seeded machine, got %#v", machinesB)
	}
	row, _ := machinesB[0].(map[string]any)
	if row["machine_id"] != machineBID {
		t.Fatalf("tenant B machine_id=%v want %q", row["machine_id"], machineBID)
	}
}

func TestOAuth_RefreshReuseRevokesRotatedGrant(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedUser(t, st, "parent@example.com", "password123")
	public := "http://oauth.test.invalid"
	base, _ := startOAuthServer(t, st, public)
	redir := "http://127.0.0.1:39996/cb"
	clientID := registerClient(t, base, redir)
	verifier, challenge := pkcePair(t)
	code := completeAuthCode(t, base, public, clientID, redir, challenge, "parent@example.com", "password123")
	first := exchangeFull(t, base, clientID, redir, code, verifier)

	// Rotate once.
	rotResp, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}, "client_id": {clientID},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rotResp.Body.Close() }()
	if rotResp.StatusCode != 200 {
		b, _ := io.ReadAll(rotResp.Body)
		t.Fatalf("rotate status=%d %s", rotResp.StatusCode, b)
	}
	var second struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(rotResp.Body).Decode(&second); err != nil {
		t.Fatal(err)
	}

	// Revoked parent must be retained until the new refresh expiry (TTL-safe reuse detection).
	parent, err := st.OAuthTokens().GetByHash(context.Background(), store.OAuthTokenKindRefresh, tokenhash.Hash(first.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	child, err := st.OAuthTokens().GetByHash(context.Background(), store.OAuthTokenKindRefresh, tokenhash.Hash(second.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if parent.RevokedAt == nil {
		t.Fatal("parent refresh should be revoked after rotation")
	}
	if !parent.ExpiresAt.Equal(child.ExpiresAt) {
		t.Fatalf("parent expires_at=%v want child expires_at=%v (retain for TTL reuse detection)", parent.ExpiresAt, child.ExpiresAt)
	}

	// Replaying the old refresh token must fail and kill the rotated grant.
	reuse, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}, "client_id": {clientID},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reuse.Body.Close() }()
	if reuse.StatusCode != http.StatusBadRequest {
		t.Fatalf("reuse status=%d", reuse.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+second.AccessToken)
	me, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = me.Body.Close() }()
	if me.StatusCode != http.StatusUnauthorized {
		t.Fatalf("rotated access should be revoked after refresh reuse, got %d", me.StatusCode)
	}
}

func TestOAuth_CodeReplayRevokesIssuedTokens(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedUser(t, st, "parent@example.com", "password123")
	public := "http://oauth.test.invalid"
	base, _ := startOAuthServer(t, st, public)
	redir := "http://127.0.0.1:39995/cb"
	clientID := registerClient(t, base, redir)
	verifier, challenge := pkcePair(t)
	code := completeAuthCode(t, base, public, clientID, redir, challenge, "parent@example.com", "password123")
	first := exchangeFull(t, base, clientID, redir, code, verifier)

	replay, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replay.Body.Close() }()
	if replay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replay status=%d", replay.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+first.AccessToken)
	me, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = me.Body.Close() }()
	if me.StatusCode != http.StatusUnauthorized {
		t.Fatalf("access should be revoked after code replay, got %d", me.StatusCode)
	}
}

func TestOAuth_LogoutRevokesOAuthAccess(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedUser(t, st, "parent@example.com", "password123")
	public := "http://oauth.test.invalid"
	base, _ := startOAuthServer(t, st, public)
	redir := "http://127.0.0.1:39994/cb"
	clientID := registerClient(t, base, redir)
	verifier, challenge := pkcePair(t)
	code := completeAuthCode(t, base, public, clientID, redir, challenge, "parent@example.com", "password123")
	tok := exchangeFull(t, base, clientID, redir, code, verifier)

	logoutReq, _ := http.NewRequest(http.MethodPost, base+"/v1/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	logoutResp, err := http.DefaultClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logoutResp.Body.Close() }()
	if logoutResp.StatusCode != http.StatusNoContent && logoutResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(logoutResp.Body)
		t.Fatalf("logout status=%d %s", logoutResp.StatusCode, b)
	}
	meReq, _ := http.NewRequest(http.MethodGet, base+"/v1/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	me, err := http.DefaultClient.Do(meReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = me.Body.Close() }()
	if me.StatusCode != http.StatusUnauthorized {
		t.Fatalf("oauth access should be dead after logout, got %d", me.StatusCode)
	}
}

func TestNormalizePublicBaseURL(t *testing.T) {
	t.Parallel()
	got, err := oauth.NormalizePublicBaseURL(" https://Example.COM:8443/ ")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://Example.COM:8443" {
		t.Fatalf("got %q", got)
	}
	if _, err := oauth.NormalizePublicBaseURL("https://Example.COM/base"); err == nil {
		t.Fatal("expected path rejection")
	}
	if _, err := oauth.NormalizePublicBaseURL("ftp://x"); err == nil {
		t.Fatal("expected scheme error")
	}
}

func TestOAuth_PKCEPlainAndMissingChallengeRejected(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedUser(t, st, "parent@example.com", "password123")
	public := "http://oauth.test.invalid"
	base, _ := startOAuthServer(t, st, public)
	redir := "http://127.0.0.1:39996/cb"
	clientID := registerClient(t, base, redir)
	_, challenge := pkcePair(t)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	plain, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"plain"},
		"resource": {public + "/mcp"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Body.Close() }()
	if plain.StatusCode != http.StatusFound {
		t.Fatalf("plain PKCE status=%d", plain.StatusCode)
	}
	if loc := plain.Header.Get("Location"); !strings.Contains(loc, "error=") {
		t.Fatalf("plain PKCE redirect missing error: %s", loc)
	}
	if pu, err := url.Parse(plain.Header.Get("Location")); err != nil || pu.Query().Get("iss") != public {
		t.Fatalf("plain PKCE iss missing: %s", plain.Header.Get("Location"))
	}

	missing, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge_method": {"S256"}, "resource": {public + "/mcp"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = missing.Body.Close() }()
	if missing.StatusCode != http.StatusFound {
		t.Fatalf("missing challenge status=%d", missing.StatusCode)
	}
	if loc := missing.Header.Get("Location"); !strings.Contains(loc, "error=") {
		t.Fatalf("missing challenge redirect missing error: %s", loc)
	}
	if mu, err := url.Parse(missing.Header.Get("Location")); err != nil || mu.Query().Get("iss") != public {
		t.Fatalf("missing challenge iss missing: %s", missing.Header.Get("Location"))
	}
}

func TestOAuth_DenyAndInvalidScopeCarryIss(t *testing.T) {
	t.Parallel()
	st := memory.New()
	seedUser(t, st, "parent@example.com", "password123")
	public := "http://oauth.test.invalid"
	base, _ := startOAuthServer(t, st, public)
	redir := "http://127.0.0.1:39989/cb-iss"
	clientID := registerClient(t, base, redir)
	_, challenge := pkcePair(t)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	scope, err := c.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"}, "scope": {"mcp other"}, "state": {"scope-st"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scope.Body.Close() }()
	if scope.StatusCode != http.StatusFound {
		t.Fatalf("invalid_scope status=%d", scope.StatusCode)
	}
	su, err := url.Parse(scope.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if su.Query().Get("error") != "invalid_scope" || su.Query().Get("iss") != public || su.Query().Get("state") != "scope-st" {
		t.Fatalf("invalid_scope Location=%s", scope.Header.Get("Location"))
	}

	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login, err := hc.Get(base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"}, "state": {"deny-st"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	lb, _ := io.ReadAll(login.Body)
	_ = login.Body.Close()
	csrf := formValue(string(lb), "csrf")
	if csrf == "" || !strings.Contains(string(lb), `value="deny"`) {
		t.Fatalf("login missing csrf/deny: %s", lb)
	}
	deny, err := hc.PostForm(base+"/oauth/authorize", url.Values{
		"csrf": {csrf}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"}, "state": {"deny-st"}, "decision": {"deny"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = deny.Body.Close() }()
	if deny.StatusCode != http.StatusFound {
		t.Fatalf("deny status=%d", deny.StatusCode)
	}
	du, err := url.Parse(deny.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if du.Query().Get("error") != "access_denied" || du.Query().Get("iss") != public || du.Query().Get("state") != "deny-st" {
		t.Fatalf("deny Location=%s", deny.Header.Get("Location"))
	}
	if du.Query().Get("code") != "" {
		t.Fatalf("deny must not issue code: %s", deny.Header.Get("Location"))
	}
}

func TestOAuth_DCRRateLimitAndClientNameBound(t *testing.T) {
	t.Parallel()
	st := memory.New()
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	clock := &now
	secure := false
	lim := ratelimit.New(ratelimit.Config{Window: time.Minute, MaxHits: 2, Clock: func() time.Time { return clock.UTC() }})
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: "http://oauth.test.invalid",
		CookieSecure:  &secure,
		DCRLimiter:    lim,
		Clock:         func() time.Time { return clock.UTC() },
	})
	redir := "http://127.0.0.1:39995/cb"
	bodyOK := `{"redirect_uris":[` + jsonString(redir) + `],"client_name":"ok","token_endpoint_auth_method":"none"}`
	for i := 0; i < 2; i++ {
		resp, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(bodyOK))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register[%d] status=%d", i, resp.StatusCode)
		}
	}
	limited, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(bodyOK))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = limited.Body.Close() }()
	if limited.StatusCode != http.StatusTooManyRequests {
		b, _ := io.ReadAll(limited.Body)
		t.Fatalf("want 429 got %d body=%s", limited.StatusCode, b)
	}
	if limited.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}

	// Fresh limiter for oversize name (avoid shared IP budget).
	st2 := memory.New()
	base2, _ := startOAuthServer(t, st2, "http://oauth.test.invalid")
	longName := strings.Repeat("n", 200)
	over, err := http.Post(base2+"/oauth/register", "application/json", strings.NewReader(
		`{"redirect_uris":[`+jsonString(redir)+`],"client_name":`+jsonString(longName)+`,"token_endpoint_auth_method":"none"}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = over.Body.Close() }()
	if over.StatusCode != http.StatusBadRequest {
		b, _ := io.ReadAll(over.Body)
		t.Fatalf("oversize name status=%d body=%s", over.StatusCode, b)
	}
}

type tokenPair struct {
	AccessToken  string
	RefreshToken string
}

func exchangeFull(t *testing.T, base, clientID, redir, code, verifier string) tokenPair {
	t.Helper()
	resp, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status=%d %s", resp.StatusCode, b)
	}
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
		t.Fatal(err)
	}
	return tokenPair{AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken}
}

func completeAuthCode(t *testing.T, base, public, clientID, redir, challenge, email, pass string) string {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	authURL := base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}.Encode()
	r1, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	csrf := formValue(string(b1), "csrf")
	r2, err := c.PostForm(base+"/oauth/authorize", url.Values{
		"csrf": {csrf}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"}, "email": {email}, "password": {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r2.Body.Close() }()
	if r2.StatusCode != http.StatusFound {
		b, _ := io.ReadAll(r2.Body)
		t.Fatalf("authorize status=%d body=%s", r2.StatusCode, b)
	}
	u, err := url.Parse(r2.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("missing code")
	}
	if u.Query().Get("iss") != public {
		t.Fatalf("code redirect iss=%q want %q loc=%s", u.Query().Get("iss"), public, r2.Header.Get("Location"))
	}
	return code
}

func exchangeCode(t *testing.T, base, clientID, redir, code, verifier string) string {
	t.Helper()
	resp, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status=%d %s", resp.StatusCode, b)
	}
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
		t.Fatal(err)
	}
	return tokens.AccessToken
}

func getMe(t *testing.T, base, bearer string) map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("me status=%d %s", resp.StatusCode, b)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func getMachines(t *testing.T, base, bearer string) []any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/machines", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("machines status=%d", resp.StatusCode)
	}
	var out []any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func formValue(html, name string) string {
	marker := `name="` + name + `"`
	i := strings.Index(html, marker)
	if i < 0 {
		return ""
	}
	rest := html[i:]
	vMarker := `value="`
	j := strings.Index(rest, vMarker)
	if j < 0 || j > 80 {
		return ""
	}
	rest = rest[j+len(vMarker):]
	k := strings.Index(rest, `"`)
	if k < 0 {
		return ""
	}
	return rest[:k]
}
