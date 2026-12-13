//go:build e2e && linux

package linux_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/server"
	"github.com/google/uuid"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Exercises the documented parent PAT page path (/account/tokens):
// unauthenticated → login → create (raw once) → MCP list_machines →
// reload prefix-only → revoke → 401; plus CSRF / cross-tenant / label / agent-token negatives.
func TestE2E_AccountPAT_PageJourney(t *testing.T) {
	st := openStore(t)
	base := startLiveServerOAuth(t, st, nil, nil)

	email := "pat-e2e-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"

	code, body := postJSON(t, http.MethodPost, base+"/v1/auth/register", "", map[string]any{
		"email": email, "password": pass, "tenant_name": "pat-e2e-" + uuid.NewString()[:8],
	})
	if code != http.StatusCreated {
		t.Fatalf("register: %d %s", code, body)
	}

	c := cookieClient()

	unauth, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	unauthBody := readBody(t, unauth)
	if unauth.StatusCode != http.StatusFound {
		t.Fatalf("unauth tokens status=%d body=%s", unauth.StatusCode, unauthBody)
	}
	loc := unauth.Header.Get("Location")
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if lu.Path != "/account/login" {
		t.Fatalf("Location path=%q want /account/login (full=%q)", lu.Path, loc)
	}
	if lu.Query().Get("next") != "/account/tokens" {
		t.Fatalf("next=%q loc=%s", lu.Query().Get("next"), loc)
	}

	loginGet, err := c.Get(base + loc)
	if err != nil {
		t.Fatal(err)
	}
	loginHTML := readBody(t, loginGet)
	assertHTMLNotJSONError(t, loginGet.StatusCode, loginHTML)
	assertContainsAll(t, loginHTML, "account login page",
		"Dad Joke",
		"Sign in",
		`action="/account/login"`,
		">Email<",
		">Password<",
	)
	csrf := htmlFormValue(loginHTML, "csrf")
	next := htmlFormValue(loginHTML, "next")
	if csrf == "" || next != "/account/tokens" {
		t.Fatalf("csrf=%q next=%q", csrf, next)
	}

	loginPost, err := c.PostForm(base+"/account/login", url.Values{
		"csrf": {csrf}, "next": {next}, "email": {email}, "password": {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	loginPostBody := readBody(t, loginPost)
	if loginPost.StatusCode != http.StatusFound {
		t.Fatalf("login post status=%d body=%s", loginPost.StatusCode, loginPostBody)
	}
	if loginPost.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("after login Location=%q (want /account/tokens)", loginPost.Header.Get("Location"))
	}

	tokGet, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	tokHTML := readBody(t, tokGet)
	assertHTMLNotJSONError(t, tokGet.StatusCode, tokHTML)
	assertContainsAll(t, tokHTML, "tokens page",
		"Dad Joke",
		"Personal access tokens",
		`action="/account/tokens"`,
		"Create token",
		"Your tokens",
	)
	if hasMetaRefresh(tokHTML) {
		t.Fatalf("tokens page must not meta-refresh: %s", tokHTML)
	}
	csrf2 := htmlFormValue(tokHTML, "csrf")
	if csrf2 == "" {
		t.Fatal("missing csrf")
	}

	empty, err := c.PostForm(base+"/account/tokens", url.Values{"csrf": {csrf2}, "label": {""}})
	if err != nil {
		t.Fatal(err)
	}
	emptyBody := readBody(t, empty)
	assertHTMLNotJSONError(t, empty.StatusCode, emptyBody)
	if empty.StatusCode != 200 || !strings.Contains(emptyBody, "name is required") {
		t.Fatalf("empty label: %d %s", empty.StatusCode, emptyBody)
	}
	if !strings.Contains(emptyBody, `action="/account/tokens"`) {
		t.Fatalf("empty-label response must re-render tokens form: %s", emptyBody)
	}
	csrf3 := htmlFormValue(emptyBody, "csrf")

	over := strings.Repeat("y", server.ApiKeyNameMaxLen+1)
	long, err := c.PostForm(base+"/account/tokens", url.Values{"csrf": {csrf3}, "label": {over}})
	if err != nil {
		t.Fatal(err)
	}
	longBody := readBody(t, long)
	if long.StatusCode != 200 || !strings.Contains(longBody, "name is too long") {
		t.Fatalf("overlong: %d %s", long.StatusCode, longBody)
	}
	csrf4 := htmlFormValue(longBody, "csrf")

	noCSRF, err := c.PostForm(base+"/account/tokens", url.Values{"label": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	noCSRFBody := readBody(t, noCSRF)
	if noCSRF.StatusCode != http.StatusBadRequest || !strings.Contains(noCSRFBody, "csrf") {
		t.Fatalf("csrf missing create: %d %s", noCSRF.StatusCode, noCSRFBody)
	}
	if noCSRF.Header.Get("Location") != "" {
		t.Fatalf("csrf reject Location=%q", noCSRF.Header.Get("Location"))
	}
	badCSRF, err := c.PostForm(base+"/account/tokens", url.Values{
		"csrf": {"00000000000000000000000000000000"}, "label": {"x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	badCSRFBody := readBody(t, badCSRF)
	if badCSRF.StatusCode != http.StatusBadRequest || !strings.Contains(badCSRFBody, "csrf") {
		t.Fatalf("csrf mismatch create: %d %s", badCSRF.StatusCode, badCSRFBody)
	}
	if badCSRF.Header.Get("Location") != "" {
		t.Fatalf("csrf mismatch Location=%q", badCSRF.Header.Get("Location"))
	}

	code, agtBody := postJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"email": email, "password": pass,
	})
	if code != 200 {
		t.Fatalf("json login: %d %s", code, agtBody)
	}
	var sess struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(agtBody, &sess); err != nil {
		t.Fatal(err)
	}
	code, agtBody = postJSON(t, http.MethodPost, base+"/v1/agent-tokens", sess.AccessToken, map[string]any{
		"name": "should-not-list",
	})
	if code != http.StatusCreated {
		t.Fatalf("agent create: %d %s", code, agtBody)
	}
	var agt struct {
		Token  string `json:"token"`
		Prefix string `json:"prefix"`
	}
	if err := json.Unmarshal(agtBody, &agt); err != nil {
		t.Fatal(err)
	}

	created, err := c.PostForm(base+"/account/tokens", url.Values{"csrf": {csrf4}, "label": {"e2e-mcp"}})
	if err != nil {
		t.Fatal(err)
	}
	createdHTML := readBody(t, created)
	assertHTMLNotJSONError(t, created.StatusCode, createdHTML)
	if created.StatusCode != 200 {
		t.Fatalf("create status=%d body=%s", created.StatusCode, createdHTML)
	}
	assertContainsAll(t, createdHTML, "create success page",
		"Copy now",
		"will not be shown again",
		"e2e-mcp",
		`id="created-token"`,
		`action="/account/tokens"`,
	)
	raw := extractCreatedPAT(t, createdHTML)
	if strings.Contains(createdHTML, agt.Token) || strings.Contains(createdHTML, agt.Prefix) || strings.Contains(createdHTML, "should-not-list") {
		t.Fatalf("agent token appeared on create render: %s", createdHTML)
	}

	mcpSession := mcpConnect(t, base, raw)
	listed := decodeToolJSON(t, callTool(t, mcpSession, "list_machines", map[string]any{}))
	m, ok := listed.(map[string]any)
	if !ok {
		t.Fatalf("list_machines want object, got %T", listed)
	}
	if _, ok := m["machines"].([]any); !ok {
		t.Fatalf("list_machines machines missing: %#v", m)
	}

	reload, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	reloadHTML := readBody(t, reload)
	assertHTMLNotJSONError(t, reload.StatusCode, reloadHTML)
	if strings.Contains(reloadHTML, raw) {
		t.Fatal("raw PAT leaked on reload HTML")
	}
	if strings.Contains(reload.Request.URL.String(), raw) || strings.Contains(reload.Header.Get("Location"), raw) {
		t.Fatal("raw PAT leaked in URL")
	}
	assertContainsAll(t, reloadHTML, "reload list",
		"e2e-mcp",
		"dj_pat_",
		`action="/account/tokens/revoke"`,
	)
	if strings.Contains(reloadHTML, `id="created-token"`) {
		t.Fatal("created-token must not appear on GET")
	}
	if strings.Contains(reloadHTML, agt.Token) || strings.Contains(reloadHTML, agt.Prefix) || strings.Contains(reloadHTML, "should-not-list") {
		t.Fatalf("agent token listed on PAT page: %s", reloadHTML)
	}
	csrf5 := htmlFormValue(reloadHTML, "csrf")
	id := htmlFormValue(reloadHTML, "id")
	if id == "" {
		t.Fatalf("missing revoke id: %s", reloadHTML)
	}

	revNo, err := c.PostForm(base+"/account/tokens/revoke", url.Values{"id": {id}})
	if err != nil {
		t.Fatal(err)
	}
	revNoBody := readBody(t, revNo)
	if revNo.StatusCode != http.StatusBadRequest || !strings.Contains(revNoBody, "csrf") {
		t.Fatalf("csrf missing revoke: %d %s", revNo.StatusCode, revNoBody)
	}
	if revNo.Header.Get("Location") != "" {
		t.Fatalf("csrf revoke Location=%q", revNo.Header.Get("Location"))
	}

	emailB := "pat-b-" + uuid.NewString()[:8] + "@example.com"
	code, body = postJSON(t, http.MethodPost, base+"/v1/auth/register", "", map[string]any{
		"email": emailB, "password": pass, "tenant_name": "pat-b-" + uuid.NewString()[:8],
	})
	if code != http.StatusCreated {
		t.Fatalf("register B: %d %s", code, body)
	}
	cB := cookieClient()
	if got := e2eAccountLogin(t, cB, base, emailB, pass); got != "/account/tokens" {
		t.Fatalf("B login Location=%q", got)
	}
	bPage, err := cB.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	bHTML := readBody(t, bPage)
	if strings.Contains(bHTML, "e2e-mcp") || strings.Contains(bHTML, id) {
		t.Fatalf("tenant B saw A token: %s", bHTML)
	}
	csrfB := htmlFormValue(bHTML, "csrf")
	cross, err := cB.PostForm(base+"/account/tokens/revoke", url.Values{"csrf": {csrfB}, "id": {id}})
	if err != nil {
		t.Fatal(err)
	}
	crossBody := readBody(t, cross)
	if cross.StatusCode != http.StatusSeeOther || cross.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("cross-tenant revoke: %d loc=%q body=%s", cross.StatusCode, cross.Header.Get("Location"), crossBody)
	}
	if strings.Contains(strings.ToLower(crossBody), "tenant") || strings.Contains(crossBody, "e2e-mcp") {
		t.Fatalf("cross-tenant revoke leaked: %s", crossBody)
	}

	_ = decodeToolJSON(t, callTool(t, mcpConnect(t, base, raw), "list_machines", map[string]any{}))

	rev, err := c.PostForm(base+"/account/tokens/revoke", url.Values{"csrf": {csrf5}, "id": {id}})
	if err != nil {
		t.Fatal(err)
	}
	revBody := readBody(t, rev)
	if rev.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke status=%d body=%s", rev.StatusCode, revBody)
	}
	if rev.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("revoke Location=%q", rev.Header.Get("Location"))
	}

	req, err := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+raw)
	mcpRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mcpRes.Body.Close() }()
	if mcpRes.StatusCode != http.StatusUnauthorized {
		b, _ := io.ReadAll(mcpRes.Body)
		t.Fatalf("revoked PAT mcp status=%d body=%s", mcpRes.StatusCode, b)
	}

	code, probe := postJSON(t, http.MethodGet, base+"/v1/machines", raw, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("revoked PAT ControlAPI want 401, got %d %s", code, probe)
	}

	after, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	afterHTML := readBody(t, after)
	if strings.Contains(afterHTML, raw) {
		t.Fatal("raw PAT on post-revoke page")
	}
	csrf6 := htmlFormValue(afterHTML, "csrf")
	again, err := c.PostForm(base+"/account/tokens/revoke", url.Values{"csrf": {csrf6}, "id": {id}})
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, again)
	if again.StatusCode != http.StatusSeeOther || again.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("re-revoke: %d loc=%q", again.StatusCode, again.Header.Get("Location"))
	}

	fresh, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	freshHTML := readBody(t, fresh)
	csrf7 := htmlFormValue(freshHTML, "csrf")
	unk, err := c.PostForm(base+"/account/tokens/revoke", url.Values{"csrf": {csrf7}, "id": {uuid.NewString()}})
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, unk)
	if unk.StatusCode != http.StatusSeeOther || unk.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("unknown revoke: %d loc=%q", unk.StatusCode, unk.Header.Get("Location"))
	}

	// Ensure MCP SDK connect with revoked PAT fails (transport 401).
	_, err = mcpConnectExpectErr(t, base, raw)
	if err == nil {
		t.Fatal("revoked PAT should fail MCP connect")
	}
}

func extractCreatedPAT(t *testing.T, html string) string {
	t.Helper()
	const marker = `id="created-token">`
	i := strings.Index(html, marker)
	if i < 0 {
		t.Fatalf("missing created-token in %s", html)
	}
	rest := html[i+len(marker):]
	j := strings.Index(rest, "<")
	if j < 0 {
		t.Fatal("unclosed created-token")
	}
	raw := strings.TrimSpace(rest[:j])
	if !strings.HasPrefix(raw, "dj_pat_") {
		t.Fatalf("created token=%q", raw)
	}
	return raw
}

func e2eAccountLogin(t *testing.T, c *http.Client, base, email, pass string) string {
	t.Helper()
	g, err := c.Get(base + "/account/login?next=/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	html := readBody(t, g)
	csrf := htmlFormValue(html, "csrf")
	post, err := c.PostForm(base+"/account/login", url.Values{
		"csrf": {csrf}, "next": {"/account/tokens"}, "email": {email}, "password": {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, post)
	if post.StatusCode != http.StatusFound {
		t.Fatalf("login status=%d", post.StatusCode)
	}
	return post.Header.Get("Location")
}

func mcpConnectExpectErr(t *testing.T, base, bearer string) (*mcpsdk.ClientSession, error) {
	t.Helper()
	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "e2e-linux-pat-neg", Version: "0.0.1"}, nil)
	session, err := client.Connect(context.Background(), &mcpsdk.StreamableClientTransport{
		Endpoint:   strings.TrimRight(base, "/") + "/mcp",
		HTTPClient: &http.Client{Transport: roundTripAuth{bearer: bearer}},
	}, nil)
	if err == nil && session != nil {
		t.Cleanup(func() { _ = session.Close() })
	}
	return session, err
}
