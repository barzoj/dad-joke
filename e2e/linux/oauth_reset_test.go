//go:build e2e && linux

package linux_test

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

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/ratelimit"
	"github.com/barzoj/dad-joke/internal/server"
	mongostore "github.com/barzoj/dad-joke/internal/store/mongo"
	"github.com/google/uuid"
)

// e2eGenerousLimiters returns process-local limiters with a high ceiling so the
// linux-e2e suite does not flake on product defaults (DCR/login/auth). Product
// rate-limit code is unchanged; this only configures the live test server.
func e2eGenerousLimiters(clock func() time.Time) (
	authFail, mutations, loginFail, dcr, pwReset *ratelimit.Limiter,
) {
	cfg := ratelimit.Config{Window: time.Minute, MaxHits: 100_000, Clock: clock}
	return ratelimit.New(cfg), ratelimit.New(cfg), ratelimit.New(cfg), ratelimit.New(cfg), ratelimit.New(cfg)
}

// startLiveServerOAuth listens first so PublicBaseURL matches the real origin,
// then serves with OAuth + password-reset (RecordingMailer) enabled.
func startLiveServerOAuth(t *testing.T, st *mongostore.Store, rec *mailer.RecordingMailer, clock *time.Time) string {
	t.Helper()
	return startLiveServerOAuthCfg(t, st, rec, clock, nil)
}

// startLiveServerOAuthCfg is like startLiveServerOAuth but merges optional
// overrides (e.g. AllowSignup=false). PublicBaseURL always matches the listener.
func startLiveServerOAuthCfg(t *testing.T, st *mongostore.Store, rec *mailer.RecordingMailer, clock *time.Time, override *server.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	secure := false
	allow := true
	clockFn := time.Now
	if clock != nil {
		clockFn = func() time.Time { return clock.UTC() }
	}
	authFail, mutations, loginFail, dcr, pwReset := e2eGenerousLimiters(clockFn)
	// Assign through mailer.Mailer so a nil *RecordingMailer stays a nil
	// interface (typed nil would keep password reset wrongly enabled).
	var mail mailer.Mailer
	if rec != nil {
		mail = rec
	}
	cfg := server.Config{
		Addr:                   ln.Addr().String(),
		Store:                  st,
		CookieSecure:           &secure,
		AllowSignup:            &allow,
		PublicBaseURL:          base,
		Mailer:                 mail,
		PasswordResetTokenTTL:  30 * time.Minute,
		Clock:                  clockFn,
		AuthFailureLimiter:     authFail,
		MutationLimiter:        mutations,
		LoginFailureLimiter:    loginFail,
		DCRLimiter:             dcr,
		PasswordResetLimiter:   pwReset,
	}
	if override != nil {
		if override.AllowSignup != nil {
			cfg.AllowSignup = override.AllowSignup
		}
		if override.Mailer != nil {
			cfg.Mailer = override.Mailer
		}
		if override.PasswordResetTokenTTL > 0 {
			cfg.PasswordResetTokenTTL = override.PasswordResetTokenTTL
		}
		if override.CookieSecure != nil {
			cfg.CookieSecure = override.CookieSecure
		}
		// CIMD zero value is fine; tests that need a local fixture set AllowLoopback.
		cfg.CIMD = override.CIMD
		// Callers may inject tighter limiters when explicitly testing limits
		// (out of scope for #109); empty override keeps generous defaults.
		if override.AuthFailureLimiter != nil {
			cfg.AuthFailureLimiter = override.AuthFailureLimiter
		}
		if override.MutationLimiter != nil {
			cfg.MutationLimiter = override.MutationLimiter
		}
		if override.LoginFailureLimiter != nil {
			cfg.LoginFailureLimiter = override.LoginFailureLimiter
		}
		if override.DCRLimiter != nil {
			cfg.DCRLimiter = override.DCRLimiter
		}
		if override.PasswordResetLimiter != nil {
			cfg.PasswordResetLimiter = override.PasswordResetLimiter
		}
	}
	srv, err := server.New(cfg)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return base
}

func e2ePKCE(t *testing.T) (verifier, challenge string) {
	t.Helper()
	verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func e2eRegisterClient(t *testing.T, base, redirect string) string {
	t.Helper()
	body := `{"redirect_uris":[` + jsonQuote(redirect) + `],"client_name":"e2e-client","token_endpoint_auth_method":"none"}`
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

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func htmlFormValue(html, name string) string {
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

func hrefFor(html, linkText string) string {
	// Find <a ...>linkText</a> and return its href attribute value (HTML-unescaped).
	lower := strings.ToLower(html)
	needle := ">" + strings.ToLower(linkText) + "</a>"
	idx := strings.Index(lower, needle)
	if idx < 0 {
		return ""
	}
	frag := html[:idx]
	aStart := strings.LastIndex(strings.ToLower(frag), "<a ")
	if aStart < 0 {
		aStart = strings.LastIndex(strings.ToLower(frag), "<a\n")
	}
	if aStart < 0 {
		return ""
	}
	tag := frag[aStart:idx]
	const hrefQ = `href="`
	h := strings.Index(tag, hrefQ)
	if h < 0 {
		return ""
	}
	rest := tag[h+len(hrefQ):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		return ""
	}
	return htmlUnescape(rest[:end])
}

func htmlUnescape(s string) string {
	r := strings.NewReplacer(
		"&amp;", "&",
		"&lt;", "<",
		"&gt;", ">",
		"&quot;", `"`,
		"&#39;", "'",
	)
	return r.Replace(s)
}

func hasBareOAuthAuthorizeTarget(body string) bool {
	for _, needle := range []string{
		`href="/oauth/authorize"`,
		`href='/oauth/authorize'`,
		`url=/oauth/authorize"`,
		`url='/oauth/authorize'`,
		`content="0;url=/oauth/authorize"`,
		`content='0;url=/oauth/authorize'`,
	} {
		if strings.Contains(body, needle) {
			return true
		}
	}
	return false
}

func hasMetaRefresh(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, `http-equiv="refresh"`) ||
		strings.Contains(lower, `http-equiv='refresh'`) ||
		strings.Contains(lower, "http-equiv=refresh")
}

func extractResetLink(t *testing.T, mailBody string) string {
	t.Helper()
	const marker = "/oauth/reset-password?"
	i := strings.Index(mailBody, "http")
	if i < 0 {
		t.Fatalf("no http URL in mail body: %q", mailBody)
	}
	rest := mailBody[i:]
	end := strings.IndexAny(rest, " \r\n\t\"'")
	if end < 0 {
		return rest
	}
	link := rest[:end]
	if !strings.Contains(link, marker) {
		t.Fatalf("reset link missing path: %q", link)
	}
	return link
}

func extractResetToken(t *testing.T, mailBody string) string {
	t.Helper()
	link := extractResetLink(t, mailBody)
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	tok := u.Query().Get("token")
	if tok == "" {
		t.Fatalf("missing token in %q", link)
	}
	return tok
}

func cookieClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func authorizeQueryValues(clientID, redir, challenge, resource, state string) url.Values {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redir},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {resource},
		"scope":                 {"mcp"},
	}
	if state != "" {
		q.Set("state", state)
	}
	return q
}

func assertHTMLNotJSONError(t *testing.T, status int, body string) {
	t.Helper()
	if status == http.StatusInternalServerError {
		t.Fatalf("unexpected 500: %s", body)
	}
	trim := strings.TrimSpace(body)
	if strings.HasPrefix(trim, "{") && strings.Contains(trim, `"error"`) {
		t.Fatalf("got JSON error body (want HTML form error): %s", body)
	}
	if !strings.Contains(strings.ToLower(body), "<html") && !strings.Contains(strings.ToLower(body), "<!doctype") {
		t.Fatalf("expected HTML body, got: %s", body)
	}
}

func loginAPI(t *testing.T, base, email, password string) (int, string) {
	t.Helper()
	code, raw := postJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"email": email, "password": password,
	})
	return code, string(raw)
}

// TestE2E_PasswordReset_StandaloneSuccessLanding covers forgot → email → reset →
// stable success page (no meta-refresh, no bare /oauth/authorize), and that the
// new password works while the old one fails.
func TestE2E_PasswordReset_StandaloneSuccessLanding(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "reset-standalone-" + uuid.NewString()[:8] + "@example.com"
	oldPass := "password123"
	newPass := "password456"
	_ = registerLogin(t, base, email, oldPass, "tenant-"+uuid.NewString()[:8])

	c := cookieClient()
	g1, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b1 := readBody(t, g1)
	if g1.StatusCode != 200 {
		t.Fatalf("forgot get status=%d body=%s", g1.StatusCode, b1)
	}
	if hasBareOAuthAuthorizeTarget(b1) {
		t.Fatalf("forgot page links to bare /oauth/authorize:\n%s", b1)
	}
	csrf := htmlFormValue(b1, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf on forgot form")
	}

	posted, err := c.PostForm(base+"/oauth/forgot-password", url.Values{
		"csrf": {csrf}, "email": {email},
	})
	if err != nil {
		t.Fatal(err)
	}
	pb := readBody(t, posted)
	if posted.StatusCode != 200 || !strings.Contains(pb, "reset link is on its way") {
		t.Fatalf("forgot post status=%d body=%s", posted.StatusCode, pb)
	}
	if hasBareOAuthAuthorizeTarget(pb) {
		t.Fatalf("forgot-sent page links to bare /oauth/authorize:\n%s", pb)
	}
	msg, ok := rec.Last()
	if !ok {
		t.Fatal("expected reset email")
	}
	resetLink := extractResetLink(t, msg.Body)

	r1, err := c.Get(resetLink)
	if err != nil {
		t.Fatal(err)
	}
	rb := readBody(t, r1)
	if r1.StatusCode != 200 {
		t.Fatalf("reset get status=%d body=%s", r1.StatusCode, rb)
	}
	rcsrf := htmlFormValue(rb, "csrf")
	tok := htmlFormValue(rb, "token")
	if rcsrf == "" || tok == "" {
		t.Fatalf("reset form missing fields: csrf=%q token=%q body=%s", rcsrf, tok, rb)
	}

	r2, err := c.PostForm(base+"/oauth/reset-password", url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {newPass}, "password_confirm": {newPass},
	})
	if err != nil {
		t.Fatal(err)
	}
	success := readBody(t, r2)
	if r2.StatusCode != 200 {
		t.Fatalf("reset post status=%d body=%s", r2.StatusCode, success)
	}
	if !strings.Contains(success, "Password") && !strings.Contains(strings.ToLower(success), "password") {
		t.Fatalf("success page missing password copy: %s", success)
	}
	if hasMetaRefresh(success) {
		t.Fatalf("standalone success must not meta-refresh: %s", success)
	}
	if hasBareOAuthAuthorizeTarget(success) {
		t.Fatalf("standalone success must not link/redirect to bare /oauth/authorize: %s", success)
	}
	if strings.Contains(success, "/oauth/authorize") {
		t.Fatalf("standalone success must not mention /oauth/authorize: %s", success)
	}
	lower := strings.ToLower(success)
	if !strings.Contains(lower, "return to your app") && !strings.Contains(lower, "return to your client") {
		t.Fatalf("standalone success must tell user to return to app/client: %s", success)
	}

	oldCode, _ := loginAPI(t, base, email, oldPass)
	if oldCode == http.StatusOK || oldCode == http.StatusCreated {
		t.Fatalf("old password still works: status=%d", oldCode)
	}
	newCode, newBody := loginAPI(t, base, email, newPass)
	if newCode != http.StatusOK && newCode != http.StatusCreated {
		t.Fatalf("new password login failed: %d %s", newCode, newBody)
	}
}

// TestE2E_PasswordReset_DuringOAuthResume threads authorize params through
// login → forgot → emailed link → reset → success → authorize → code → token → MCP.
func TestE2E_PasswordReset_DuringOAuthResume(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	email := "reset-oauth-" + uuid.NewString()[:8] + "@example.com"
	oldPass := "password123"
	newPass := "password789"
	_ = registerLogin(t, base, email, oldPass, "tenant-"+uuid.NewString()[:8])

	redir := "http://127.0.0.1:39991/callback"
	clientID := e2eRegisterClient(t, base, redir)
	verifier, challenge := e2ePKCE(t)
	state := "oauth-state-" + uuid.NewString()[:8]
	resource := strings.TrimRight(base, "/") + "/mcp"
	authQ := authorizeQueryValues(clientID, redir, challenge, resource, state)

	c := cookieClient()
	loginResp, err := c.Get(base + "/oauth/authorize?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loginBody := readBody(t, loginResp)
	if loginResp.StatusCode != 200 {
		t.Fatalf("authorize get status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	forgotHref := hrefFor(loginBody, "Forgot password?")
	if forgotHref == "" {
		t.Fatalf("missing Forgot password? link: %s", loginBody)
	}
	if !strings.Contains(forgotHref, "client_id=") {
		t.Fatalf("forgot href dropped OAuth params: %q", forgotHref)
	}
	if hasBareOAuthAuthorizeTarget(loginBody) {
		t.Fatalf("login page has bare authorize target: %s", loginBody)
	}

	forgotURL := forgotHref
	if strings.HasPrefix(forgotHref, "/") {
		forgotURL = base + forgotHref
	}
	gForgot, err := c.Get(forgotURL)
	if err != nil {
		t.Fatal(err)
	}
	forgotBody := readBody(t, gForgot)
	if gForgot.StatusCode != 200 {
		t.Fatalf("forgot get status=%d body=%s", gForgot.StatusCode, forgotBody)
	}
	if htmlFormValue(forgotBody, "client_id") != clientID {
		t.Fatalf("forgot form missing client_id hidden field: %s", forgotBody)
	}
	csrf := htmlFormValue(forgotBody, "csrf")

	postForgot, err := c.PostForm(base+"/oauth/forgot-password", mergeForm(authQ, url.Values{
		"csrf": {csrf}, "email": {email},
	}))
	if err != nil {
		t.Fatal(err)
	}
	sentBody := readBody(t, postForgot)
	if postForgot.StatusCode != 200 || !strings.Contains(sentBody, "reset link is on its way") {
		t.Fatalf("forgot post status=%d body=%s", postForgot.StatusCode, sentBody)
	}
	msg, ok := rec.Last()
	if !ok {
		t.Fatal("expected reset email")
	}
	resetLink := extractResetLink(t, msg.Body)
	ru, err := url.Parse(resetLink)
	if err != nil {
		t.Fatal(err)
	}
	if ru.Query().Get("client_id") != clientID {
		t.Fatalf("emailed reset link missing OAuth params: %q", resetLink)
	}
	if ru.Query().Get("state") != state {
		t.Fatalf("emailed reset link missing state: %q", resetLink)
	}

	r1, err := c.Get(resetLink)
	if err != nil {
		t.Fatal(err)
	}
	rb := readBody(t, r1)
	if r1.StatusCode != 200 {
		t.Fatalf("reset get status=%d body=%s", r1.StatusCode, rb)
	}
	if htmlFormValue(rb, "client_id") != clientID {
		t.Fatalf("reset form dropped client_id: %s", rb)
	}
	rcsrf := htmlFormValue(rb, "csrf")
	tok := htmlFormValue(rb, "token")

	r2, err := c.PostForm(base+"/oauth/reset-password", mergeForm(authQ, url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {newPass}, "password_confirm": {newPass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	success := readBody(t, r2)
	if r2.StatusCode != 200 {
		t.Fatalf("reset post status=%d body=%s", r2.StatusCode, success)
	}
	next := hrefFor(success, "Sign in")
	if next == "" {
		// also accept "Back to sign in" / "Continue"
		for _, label := range []string{"Back to sign in", "Continue", "Sign in to continue"} {
			next = hrefFor(success, label)
			if next != "" {
				break
			}
		}
	}
	if next == "" && hasMetaRefresh(success) {
		// parse refresh target
		lower := strings.ToLower(success)
		const mark = "url="
		i := strings.Index(lower, mark)
		if i >= 0 {
			rest := success[i+len(mark):]
			rest = strings.TrimLeft(rest, `"'`)
			end := strings.IndexAny(rest, `"' >`)
			if end > 0 {
				next = rest[:end]
			}
		}
	}
	if next == "" {
		t.Fatalf("success page has no next link/redirect to authorize: %s", success)
	}
	if hasBareOAuthAuthorizeTarget(success) {
		t.Fatalf("OAuth success must not target bare /oauth/authorize: %s", success)
	}
	if !strings.HasPrefix(next, "/oauth/authorize?") && !strings.Contains(next, "/oauth/authorize?") {
		t.Fatalf("success next must be /oauth/authorize?<params>, got %q", next)
	}
	nextURL := next
	if strings.HasPrefix(next, "/") {
		nextURL = base + next
	}
	nu, err := url.Parse(nextURL)
	if err != nil {
		t.Fatal(err)
	}
	if nu.Query().Get("client_id") != clientID || nu.Query().Get("state") != state {
		t.Fatalf("success next dropped OAuth params: %q", next)
	}

	login2, err := c.Get(nextURL)
	if err != nil {
		t.Fatal(err)
	}
	login2Body := readBody(t, login2)
	if login2.StatusCode != 200 {
		t.Fatalf("authorize after reset status=%d body=%s", login2.StatusCode, login2Body)
	}
	lcsrf := htmlFormValue(login2Body, "csrf")
	authPost, err := c.PostForm(base+"/oauth/authorize", mergeForm(authQ, url.Values{
		"csrf": {lcsrf}, "email": {email}, "password": {newPass},
	}))
	if err != nil {
		t.Fatal(err)
	}
	authBody := readBody(t, authPost)
	if authPost.StatusCode != http.StatusFound {
		t.Fatalf("authorize post status=%d body=%s", authPost.StatusCode, authBody)
	}
	loc := authPost.Header.Get("Location")
	lu, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if lu.Query().Get("state") != state {
		t.Fatalf("code redirect missing original state: %s", loc)
	}
	code := lu.Query().Get("code")
	if code == "" {
		t.Fatalf("code redirect missing code: %s", loc)
	}

	tokResp, err := http.PostForm(base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redir},
		"client_id": {clientID}, "code_verifier": {verifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	tokBody := readBody(t, tokResp)
	if tokResp.StatusCode != 200 {
		t.Fatalf("token status=%d body=%s", tokResp.StatusCode, tokBody)
	}
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(tokBody), &tokens); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tokens.AccessToken, "dj_oat_") {
		t.Fatalf("access token prefix: %q", tokens.AccessToken)
	}

	session := mcpConnect(t, base, tokens.AccessToken)
	res := callTool(t, session, "list_machines", map[string]any{})
	decoded := decodeToolJSON(t, res)
	m, ok := decoded.(map[string]any)
	if !ok {
		t.Fatalf("list_machines want object, got %T", decoded)
	}
	machines, ok := m["machines"].([]any)
	if !ok || machines == nil {
		t.Fatalf("list_machines machines missing/null: %#v", m)
	}
}

func mergeForm(auth, extra url.Values) url.Values {
	out := url.Values{}
	for k, vs := range auth {
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	for k, vs := range extra {
		out.Del(k)
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	return out
}

// TestE2E_PasswordReset_Negatives covers invalid/used/expired tokens and
// password mismatch while preserving OAuth params on re-render.
func TestE2E_PasswordReset_Negatives(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	// Use wall-clock-aligned injectable time so csrfCookie MaxAge (from time.Until)
	// stays healthy; only advance for the expired-token case below.
	now := time.Now().UTC().Truncate(time.Second)
	clock := &now
	base := startLiveServerOAuth(t, st, rec, clock)

	email := "reset-neg-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	_ = registerLogin(t, base, email, pass, "tenant-"+uuid.NewString()[:8])

	redir := "http://127.0.0.1:39992/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	resource := strings.TrimRight(base, "/") + "/mcp"
	authQ := authorizeQueryValues(clientID, redir, challenge, resource, "neg-state")

	c := cookieClient()

	// --- invalid token ---
	invURL := base + "/oauth/reset-password?" + mergeForm(authQ, url.Values{
		"token": {"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"},
	}).Encode()
	invGet, err := c.Get(invURL)
	if err != nil {
		t.Fatal(err)
	}
	invGetBody := readBody(t, invGet)
	assertHTMLNotJSONError(t, invGet.StatusCode, invGetBody)
	icsrf := htmlFormValue(invGetBody, "csrf")
	invPost, err := c.PostForm(base+"/oauth/reset-password", mergeForm(authQ, url.Values{
		"csrf": {icsrf}, "token": {"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"},
		"password": {"password999"}, "password_confirm": {"password999"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	invBody := readBody(t, invPost)
	assertHTMLNotJSONError(t, invPost.StatusCode, invBody)
	if invPost.StatusCode != 200 {
		t.Fatalf("invalid token status=%d body=%s", invPost.StatusCode, invBody)
	}
	if !strings.Contains(strings.ToLower(invBody), "invalid") && !strings.Contains(strings.ToLower(invBody), "expired") {
		t.Fatalf("invalid token missing form error: %s", invBody)
	}
	if htmlFormValue(invBody, "client_id") != clientID {
		t.Fatalf("invalid-token re-render dropped OAuth params: %s", invBody)
	}

	// --- password mismatch keeps OAuth params ---
	gForgot, err := c.Get(base + "/oauth/forgot-password?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	fb := readBody(t, gForgot)
	fcsrf := htmlFormValue(fb, "csrf")
	postForgot, err := c.PostForm(base+"/oauth/forgot-password", mergeForm(authQ, url.Values{
		"csrf": {fcsrf}, "email": {email},
	}))
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, postForgot)
	msg, ok := rec.Last()
	if !ok {
		t.Fatal("expected email")
	}
	resetLink := extractResetLink(t, msg.Body)
	tok := extractResetToken(t, msg.Body)

	r1, err := c.Get(resetLink)
	if err != nil {
		t.Fatal(err)
	}
	rb := readBody(t, r1)
	rcsrf := htmlFormValue(rb, "csrf")
	mm, err := c.PostForm(base+"/oauth/reset-password", mergeForm(authQ, url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password999"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	mmBody := readBody(t, mm)
	assertHTMLNotJSONError(t, mm.StatusCode, mmBody)
	if mm.StatusCode != 200 || !strings.Contains(strings.ToLower(mmBody), "match") {
		t.Fatalf("mismatch status=%d body=%s", mm.StatusCode, mmBody)
	}
	if htmlFormValue(mmBody, "client_id") != clientID {
		t.Fatalf("mismatch re-render dropped OAuth params: %s", mmBody)
	}
	if htmlFormValue(mmBody, "state") != "neg-state" {
		t.Fatalf("mismatch re-render dropped state: %s", mmBody)
	}

	// --- used token (consume, then reuse) ---
	r1b, err := c.Get(resetLink)
	if err != nil {
		t.Fatal(err)
	}
	rb2 := readBody(t, r1b)
	rcsrf2 := htmlFormValue(rb2, "csrf")
	okReset, err := c.PostForm(base+"/oauth/reset-password", mergeForm(authQ, url.Values{
		"csrf": {rcsrf2}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password456"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	okBody := readBody(t, okReset)
	if okReset.StatusCode != 200 || !strings.Contains(strings.ToLower(okBody), "password") {
		t.Fatalf("consume reset status=%d body=%s", okReset.StatusCode, okBody)
	}
	usedGet, err := c.Get(resetLink)
	if err != nil {
		t.Fatal(err)
	}
	usedGetBody := readBody(t, usedGet)
	assertHTMLNotJSONError(t, usedGet.StatusCode, usedGetBody)
	ucsrf := htmlFormValue(usedGetBody, "csrf")
	usedPost, err := c.PostForm(base+"/oauth/reset-password", mergeForm(authQ, url.Values{
		"csrf": {ucsrf}, "token": {tok},
		"password": {"password777"}, "password_confirm": {"password777"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	usedBody := readBody(t, usedPost)
	assertHTMLNotJSONError(t, usedPost.StatusCode, usedBody)
	if usedPost.StatusCode != 200 {
		t.Fatalf("used token status=%d body=%s", usedPost.StatusCode, usedBody)
	}
	if !strings.Contains(strings.ToLower(usedBody), "invalid") && !strings.Contains(strings.ToLower(usedBody), "expired") {
		t.Fatalf("used token missing form error: %s", usedBody)
	}

	// --- expired token ---
	rec.Reset()
	gForgot2, err := c.Get(base + "/oauth/forgot-password?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	fb2 := readBody(t, gForgot2)
	fcsrf2 := htmlFormValue(fb2, "csrf")
	postForgot2, err := c.PostForm(base+"/oauth/forgot-password", mergeForm(authQ, url.Values{
		"csrf": {fcsrf2}, "email": {email},
	}))
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, postForgot2)
	msg2, ok2 := rec.Last()
	if !ok2 {
		t.Fatal("expected second email")
	}
	expLink := extractResetLink(t, msg2.Body)
	expTok := extractResetToken(t, msg2.Body)
	*clock = clock.Add(31 * time.Minute)

	expGet, err := c.Get(expLink)
	if err != nil {
		t.Fatal(err)
	}
	expGetBody := readBody(t, expGet)
	assertHTMLNotJSONError(t, expGet.StatusCode, expGetBody)
	ecsrf := htmlFormValue(expGetBody, "csrf")
	expPost, err := c.PostForm(base+"/oauth/reset-password", mergeForm(authQ, url.Values{
		"csrf": {ecsrf}, "token": {expTok},
		"password": {"password888"}, "password_confirm": {"password888"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	expBody := readBody(t, expPost)
	assertHTMLNotJSONError(t, expPost.StatusCode, expBody)
	if expPost.StatusCode != 200 {
		t.Fatalf("expired token status=%d body=%s", expPost.StatusCode, expBody)
	}
	if !strings.Contains(strings.ToLower(expBody), "invalid") && !strings.Contains(strings.ToLower(expBody), "expired") {
		t.Fatalf("expired token missing form error: %s", expBody)
	}

	// Invalid authorize params on a reset URL must still show the HTML form
	// (standalone fallback), never authorize JSON / client redirect.
	badGet, err := c.Get(base + "/oauth/reset-password?" + url.Values{
		"token": {"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"},
		"client_id": {"missing-client"}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {resource}, "scope": {"mcp"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	badBody := readBody(t, badGet)
	assertHTMLNotJSONError(t, badGet.StatusCode, badBody)
	if badGet.StatusCode != 200 || !strings.Contains(badBody, "Set new password") {
		t.Fatalf("invalid authorize params must still show reset form: %d %s", badGet.StatusCode, badBody)
	}
	if htmlFormValue(badBody, "client_id") != "" {
		t.Fatalf("invalid authorize must drop OAuth resume fields: %s", badBody)
	}
}

// TestE2E_Signup_StandaloneAndOAuthBackLink asserts the standalone signup success
// page body (not authorize JSON) and that "Already have an account?" keeps OAuth params.
func TestE2E_Signup_StandaloneAndOAuthBackLink(t *testing.T) {
	st := openStore(t)
	rec := &mailer.RecordingMailer{}
	base := startLiveServerOAuth(t, st, rec, nil)

	c := cookieClient()

	// Standalone signup success
	g1, err := c.Get(base + "/oauth/signup")
	if err != nil {
		t.Fatal(err)
	}
	b1 := readBody(t, g1)
	if g1.StatusCode != 200 {
		t.Fatalf("signup get status=%d body=%s", g1.StatusCode, b1)
	}
	csrf := htmlFormValue(b1, "csrf")
	email := "signup-standalone-" + uuid.NewString()[:8] + "@example.com"
	post, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {csrf}, "email": {email},
		"password": {"password123"}, "password_confirm": {"password123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	success := readBody(t, post)
	if post.StatusCode != 200 {
		t.Fatalf("signup post status=%d body=%s", post.StatusCode, success)
	}
	assertHTMLNotJSONError(t, post.StatusCode, success)
	if !strings.Contains(success, "Account created") {
		t.Fatalf("standalone signup success missing body: %s", success)
	}
	if hasBareOAuthAuthorizeTarget(success) || strings.Contains(success, "/oauth/authorize") {
		t.Fatalf("standalone signup success must not link to authorize: %s", success)
	}
	if hasMetaRefresh(success) {
		t.Fatalf("standalone signup success must not meta-refresh: %s", success)
	}

	// OAuth-preserving back link on signup
	redir := "http://127.0.0.1:39993/callback"
	clientID := e2eRegisterClient(t, base, redir)
	_, challenge := e2ePKCE(t)
	resource := strings.TrimRight(base, "/") + "/mcp"
	state := "signup-state-" + uuid.NewString()[:8]
	authQ := authorizeQueryValues(clientID, redir, challenge, resource, state)

	g2, err := c.Get(base + "/oauth/signup?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b2 := readBody(t, g2)
	if g2.StatusCode != 200 {
		t.Fatalf("oauth signup get status=%d body=%s", g2.StatusCode, b2)
	}
	back := hrefFor(b2, "Already have an account? Sign in")
	if back == "" {
		t.Fatalf("missing Already have an account? link: %s", b2)
	}
	if hasBareOAuthAuthorizeTarget(b2) {
		t.Fatalf("signup page has bare authorize href: %s", b2)
	}
	if !strings.Contains(back, "/oauth/authorize?") {
		t.Fatalf("back link must be /oauth/authorize?<params>, got %q", back)
	}
	bu, err := url.Parse(back)
	if err != nil {
		// relative
		bu, err = url.Parse("http://example.invalid" + back)
		if err != nil {
			t.Fatal(err)
		}
	}
	if bu.Query().Get("client_id") != clientID {
		t.Fatalf("back link dropped client_id: %q", back)
	}
	if bu.Query().Get("state") != state {
		t.Fatalf("back link dropped state: %q", back)
	}
	if bu.Query().Get("redirect_uri") != redir {
		t.Fatalf("back link dropped redirect_uri: %q", back)
	}
}
