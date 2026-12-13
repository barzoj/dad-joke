package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

func accountCookieClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func accountHTMLFormValue(html, name string) string {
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

func readAccountBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func registerAccountParent(t *testing.T, base, email, pass string) {
	t.Helper()
	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/register", "", map[string]any{
		"email": email, "password": pass, "tenant_name": "acct-" + uuid.NewString()[:8],
	})
	if code != http.StatusCreated {
		t.Fatalf("register: %d %s", code, body)
	}
}

func TestAccountTokens_UnauthenticatedRedirectsToLogin(t *testing.T) {
	t.Parallel()
	st := memory.New()
	secure := false
	base := startTestServer(t, st, server.Config{CookieSecure: &secure})
	c := accountCookieClient()

	resp, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	body := readAccountBody(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/account/login?") {
		t.Fatalf("Location=%q", loc)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("next") != "/account/tokens" {
		t.Fatalf("next=%q loc=%s", u.Query().Get("next"), loc)
	}
}

func TestAccountLogin_NextPathTraversalIgnored(t *testing.T) {
	t.Parallel()
	st := memory.New()
	secure := false
	base := startTestServer(t, st, server.Config{CookieSecure: &secure})
	email := "next-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	registerAccountParent(t, base, email, pass)

	c := accountCookieClient()
	g, err := c.Get(base + "/account/login?next=" + url.QueryEscape("/account/../v1/auth/me"))
	if err != nil {
		t.Fatal(err)
	}
	html := readAccountBody(t, g)
	csrf := accountHTMLFormValue(html, "csrf")
	nextField := accountHTMLFormValue(html, "next")
	if nextField != "/account/tokens" {
		t.Fatalf("form next=%q want /account/tokens", nextField)
	}
	post, err := c.PostForm(base+"/account/login", url.Values{
		"csrf": {csrf}, "next": {"/account/../v1/auth/me"}, "email": {email}, "password": {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = readAccountBody(t, post)
	if post.StatusCode != http.StatusFound || post.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("login Location=%q status=%d", post.Header.Get("Location"), post.StatusCode)
	}
}

func TestAccountTokens_LoginReturnsToTokensThenCreateListRevoke(t *testing.T) {
	t.Parallel()
	st := memory.New()
	secure := false
	base := startTestServer(t, st, server.Config{CookieSecure: &secure})
	email := "pat-page-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	registerAccountParent(t, base, email, pass)

	c := accountCookieClient()
	g, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	_ = readAccountBody(t, g)
	loginLoc := g.Header.Get("Location")
	loginGet, err := c.Get(base + loginLoc)
	if err != nil {
		t.Fatal(err)
	}
	loginHTML := readAccountBody(t, loginGet)
	if loginGet.StatusCode != 200 {
		t.Fatalf("login get %d %s", loginGet.StatusCode, loginHTML)
	}
	if !strings.Contains(loginHTML, "Dad Joke") || !strings.Contains(loginHTML, "Sign in") {
		t.Fatalf("login page missing brand/title: %s", loginHTML)
	}
	if !strings.Contains(loginHTML, `action="/account/login"`) {
		t.Fatalf("login form action missing: %s", loginHTML)
	}
	csrf := accountHTMLFormValue(loginHTML, "csrf")
	next := accountHTMLFormValue(loginHTML, "next")
	if csrf == "" || next != "/account/tokens" {
		t.Fatalf("csrf=%q next=%q", csrf, next)
	}

	post, err := c.PostForm(base+"/account/login", url.Values{
		"csrf": {csrf}, "next": {next}, "email": {email}, "password": {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	postBody := readAccountBody(t, post)
	if post.StatusCode != http.StatusFound {
		t.Fatalf("login post %d %s", post.StatusCode, postBody)
	}
	if post.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("after login Location=%q", post.Header.Get("Location"))
	}

	tokGet, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	tokHTML := readAccountBody(t, tokGet)
	if tokGet.StatusCode != 200 {
		t.Fatalf("tokens get %d %s", tokGet.StatusCode, tokHTML)
	}
	assertAccountContains(t, tokHTML, "Personal access tokens", `action="/account/tokens"`, "Create token")
	csrf2 := accountHTMLFormValue(tokHTML, "csrf")
	if csrf2 == "" {
		t.Fatal("missing csrf on tokens page")
	}

	// Empty label
	empty, err := c.PostForm(base+"/account/tokens", url.Values{"csrf": {csrf2}, "label": {"   "}})
	if err != nil {
		t.Fatal(err)
	}
	emptyBody := readAccountBody(t, empty)
	if empty.StatusCode != 200 || !strings.Contains(emptyBody, "name is required") {
		t.Fatalf("empty label: %d %s", empty.StatusCode, emptyBody)
	}
	csrf3 := accountHTMLFormValue(emptyBody, "csrf")

	// Overlong label
	over := strings.Repeat("x", server.ApiKeyNameMaxLen+1)
	long, err := c.PostForm(base+"/account/tokens", url.Values{"csrf": {csrf3}, "label": {over}})
	if err != nil {
		t.Fatal(err)
	}
	longBody := readAccountBody(t, long)
	if long.StatusCode != 200 || !strings.Contains(longBody, "name is too long") {
		t.Fatalf("overlong label: %d %s", long.StatusCode, longBody)
	}
	csrf4 := accountHTMLFormValue(longBody, "csrf")

	created, err := c.PostForm(base+"/account/tokens", url.Values{"csrf": {csrf4}, "label": {"laptop-mcp"}})
	if err != nil {
		t.Fatal(err)
	}
	createdBody := readAccountBody(t, created)
	if created.StatusCode != 200 {
		t.Fatalf("create %d %s", created.StatusCode, createdBody)
	}
	if !strings.Contains(createdBody, "Copy now") || !strings.Contains(createdBody, "will not be shown again") {
		t.Fatalf("missing once notice: %s", createdBody)
	}
	rawStart := strings.Index(createdBody, `id="created-token">`)
	if rawStart < 0 {
		t.Fatalf("missing created-token: %s", createdBody)
	}
	rest := createdBody[rawStart+len(`id="created-token">`):]
	end := strings.Index(rest, "<")
	raw := rest[:end]
	if !strings.HasPrefix(raw, "dj_pat_") || len(raw) < 20 {
		t.Fatalf("raw token missing: %q", raw)
	}
	if !strings.Contains(createdBody, "laptop-mcp") {
		t.Fatalf("label missing on create page: %s", createdBody)
	}

	reload, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	reloadBody := readAccountBody(t, reload)
	if strings.Contains(reloadBody, raw) {
		t.Fatal("raw token leaked on reload")
	}
	if !strings.Contains(reloadBody, "laptop-mcp") || !strings.Contains(reloadBody, "dj_pat_") {
		t.Fatalf("prefix/label missing on reload: %s", reloadBody)
	}
	if strings.Contains(reloadBody, `id="created-token"`) {
		t.Fatal("created-token block must not appear on GET")
	}

	// CSRF missing on create
	badCSRF, err := c.PostForm(base+"/account/tokens", url.Values{"label": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	badBody := readAccountBody(t, badCSRF)
	if badCSRF.StatusCode != http.StatusBadRequest || !strings.Contains(badBody, "csrf") {
		t.Fatalf("csrf missing create: %d %s", badCSRF.StatusCode, badBody)
	}
	if loc := badCSRF.Header.Get("Location"); loc != "" {
		t.Fatalf("csrf reject must not redirect, Location=%q", loc)
	}

	csrf5 := accountHTMLFormValue(reloadBody, "csrf")
	id := accountHTMLFormValue(reloadBody, "id")
	if id == "" {
		t.Fatalf("missing revoke id: %s", reloadBody)
	}
	if !strings.Contains(reloadBody, `action="/account/tokens/revoke"`) {
		t.Fatalf("revoke form missing: %s", reloadBody)
	}

	// CSRF mismatch on revoke
	mis, err := c.PostForm(base+"/account/tokens/revoke", url.Values{
		"csrf": {"deadbeefdeadbeefdeadbeefdeadbeef"}, "id": {id},
	})
	if err != nil {
		t.Fatal(err)
	}
	misBody := readAccountBody(t, mis)
	if mis.StatusCode != http.StatusBadRequest || !strings.Contains(misBody, "csrf") {
		t.Fatalf("csrf mismatch revoke: %d %s", mis.StatusCode, misBody)
	}

	rev, err := c.PostForm(base+"/account/tokens/revoke", url.Values{"csrf": {csrf5}, "id": {id}})
	if err != nil {
		t.Fatal(err)
	}
	revBody := readAccountBody(t, rev)
	if rev.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke status=%d body=%s", rev.StatusCode, revBody)
	}
	if rev.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("revoke Location=%q", rev.Header.Get("Location"))
	}

	code, _, _ := doJSON(t, http.MethodGet, base+"/v1/machines", raw, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("revoked PAT still works: %d", code)
	}

	// Revoke unknown id is safe (See Other, no leak).
	after, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	afterBody := readAccountBody(t, after)
	csrf6 := accountHTMLFormValue(afterBody, "csrf")
	unk, err := c.PostForm(base+"/account/tokens/revoke", url.Values{
		"csrf": {csrf6}, "id": {uuid.NewString()},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = readAccountBody(t, unk)
	if unk.StatusCode != http.StatusSeeOther || unk.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("unknown revoke: %d loc=%q", unk.StatusCode, unk.Header.Get("Location"))
	}
}

func TestAccountTokens_CrossTenantRevokeNoLeak(t *testing.T) {
	t.Parallel()
	st := memory.New()
	secure := false
	base := startTestServer(t, st, server.Config{CookieSecure: &secure})

	emailA := "a-" + uuid.NewString()[:8] + "@example.com"
	emailB := "b-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	registerAccountParent(t, base, emailA, pass)
	registerAccountParent(t, base, emailB, pass)

	cA := accountCookieClient()
	loginAccount(t, cA, base, emailA, pass)
	tokHTML := getTokensHTML(t, cA, base)
	csrf := accountHTMLFormValue(tokHTML, "csrf")
	created, err := cA.PostForm(base+"/account/tokens", url.Values{"csrf": {csrf}, "label": {"a-only"}})
	if err != nil {
		t.Fatal(err)
	}
	createdBody := readAccountBody(t, created)
	listHTML := getTokensHTML(t, cA, base)
	idA := accountHTMLFormValue(listHTML, "id")
	if idA == "" {
		t.Fatalf("missing id after create: %s / %s", createdBody, listHTML)
	}

	cB := accountCookieClient()
	loginAccount(t, cB, base, emailB, pass)
	bHTML := getTokensHTML(t, cB, base)
	if strings.Contains(bHTML, "a-only") || strings.Contains(bHTML, idA) {
		t.Fatalf("tenant B saw tenant A token: %s", bHTML)
	}
	csrfB := accountHTMLFormValue(bHTML, "csrf")
	rev, err := cB.PostForm(base+"/account/tokens/revoke", url.Values{"csrf": {csrfB}, "id": {idA}})
	if err != nil {
		t.Fatal(err)
	}
	revBody := readAccountBody(t, rev)
	if rev.StatusCode != http.StatusSeeOther {
		t.Fatalf("cross-tenant revoke status=%d body=%s", rev.StatusCode, revBody)
	}
	if strings.Contains(revBody, "a-only") || strings.Contains(strings.ToLower(revBody), "tenant") {
		t.Fatalf("cross-tenant revoke leaked existence: %s", revBody)
	}
	if rev.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("Location=%q", rev.Header.Get("Location"))
	}
}

func TestAccountTokens_AgentTokensNotListed(t *testing.T) {
	t.Parallel()
	st := memory.New()
	secure := false
	base := startTestServer(t, st, server.Config{CookieSecure: &secure})
	email := "agt-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	registerAccountParent(t, base, email, pass)

	// Issue session via JSON login, create agent token via API.
	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"email": email, "password": pass,
	})
	if code != 200 {
		t.Fatalf("login: %d %s", code, body)
	}
	var sess struct {
		AccessToken string `json:"access_token"`
	}
	if err := jsonUnmarshal(body, &sess); err != nil {
		t.Fatal(err)
	}
	code, _, body = doJSON(t, http.MethodPost, base+"/v1/agent-tokens", sess.AccessToken, map[string]any{
		"name": "windows-pc",
	})
	if code != http.StatusCreated {
		t.Fatalf("agent token: %d %s", code, body)
	}
	var agt struct {
		Token  string `json:"token"`
		Prefix string `json:"prefix"`
	}
	if err := jsonUnmarshal(body, &agt); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(agt.Token, "dj_agt_") {
		t.Fatalf("want dj_agt_, got %q", agt.Token)
	}

	c := accountCookieClient()
	loginAccount(t, c, base, email, pass)
	html := getTokensHTML(t, c, base)
	if strings.Contains(html, agt.Token) || strings.Contains(html, agt.Prefix) || strings.Contains(html, "windows-pc") {
		t.Fatalf("agent token leaked onto PAT page: %s", html)
	}
	if !strings.Contains(html, "Agent tokens") {
		t.Fatalf("page should mention agent tokens are separate: %s", html)
	}
}

func TestApiKey_OverlongName400(t *testing.T) {
	t.Parallel()
	st := memory.New()
	_, pat := seedTenantPAT(t, st, "overlong-"+uuid.NewString()[:8])
	base := startTestServer(t, st, server.Config{})
	code, _, body := doJSON(t, http.MethodPost, base+"/v1/api-keys", pat, map[string]any{
		"name": strings.Repeat("n", server.ApiKeyNameMaxLen+1),
	})
	if code != http.StatusBadRequest || !strings.Contains(string(body), "too long") {
		t.Fatalf("overlong name: %d %s", code, body)
	}
}

func loginAccount(t *testing.T, c *http.Client, base, email, pass string) {
	t.Helper()
	g, err := c.Get(base + "/account/login?next=/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	html := readAccountBody(t, g)
	csrf := accountHTMLFormValue(html, "csrf")
	post, err := c.PostForm(base+"/account/login", url.Values{
		"csrf": {csrf}, "next": {"/account/tokens"}, "email": {email}, "password": {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = readAccountBody(t, post)
	if post.StatusCode != http.StatusFound || post.Header.Get("Location") != "/account/tokens" {
		t.Fatalf("login failed: %d loc=%q", post.StatusCode, post.Header.Get("Location"))
	}
}

func getTokensHTML(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	resp, err := c.Get(base + "/account/tokens")
	if err != nil {
		t.Fatal(err)
	}
	body := readAccountBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("tokens get %d %s", resp.StatusCode, body)
	}
	return body
}

func assertAccountContains(t *testing.T, body string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(body, n) {
			t.Fatalf("missing %q in %s", n, body)
		}
	}
}

func jsonUnmarshal(body []byte, v any) error {
	return json.Unmarshal(body, v)
}
