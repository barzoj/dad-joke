package oauth_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

func TestOAuthForgotReset_HappyPathAndCSRF(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	public := "http://oauth.test.invalid"
	secure := false
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: public,
		CookieSecure:  &secure,
		Mailer:        rec,
	})
	email := "forgot-" + uuid.NewString()[:8] + "@example.com"
	seedUser(t, st, email, "password123")

	redir := "http://127.0.0.1:39981/callback"
	clientID := registerClient(t, base, redir)
	_, challenge := pkcePair(t)
	state := "unit-state-" + uuid.NewString()[:8]
	authQ := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"}, "state": {state}, "scope": {"mcp"},
	}

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	authURL := base + "/oauth/authorize?" + authQ.Encode()
	loginResp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	loginHTML := string(loginBody)
	if !strings.Contains(loginHTML, "Forgot password?") {
		t.Fatalf("expected forgot link text: %s", loginHTML)
	}
	forgotHref := hrefAttr(loginHTML, "Forgot password?")
	if !strings.Contains(forgotHref, "client_id=") || !strings.Contains(forgotHref, "state=") {
		t.Fatalf("forgot href must keep OAuth params: %q", forgotHref)
	}
	if strings.Contains(loginHTML, `href="/oauth/forgot-password"`) {
		t.Fatalf("forgot must not be bare /oauth/forgot-password: %s", loginHTML)
	}

	g1, err := c.Get(base + forgotHref)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(g1.Body)
	_ = g1.Body.Close()
	forgotHTML := string(b1)
	if hasBareAuthorize(forgotHTML) {
		t.Fatalf("forgot page bare authorize: %s", forgotHTML)
	}
	if formValue(forgotHTML, "client_id") != clientID {
		t.Fatalf("forgot form missing client_id: %s", forgotHTML)
	}
	csrf := formValue(forgotHTML, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf")
	}

	bad, err := c.PostForm(base+"/oauth/forgot-password", mergeValues(authQ, url.Values{"csrf": {"nope"}, "email": {email}}))
	if err != nil {
		t.Fatal(err)
	}
	bb, _ := io.ReadAll(bad.Body)
	_ = bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest || !strings.Contains(string(bb), "csrf") {
		t.Fatalf("csrf status=%d body=%s", bad.StatusCode, bb)
	}

	g2, err := c.Get(base + forgotHref)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(g2.Body)
	_ = g2.Body.Close()
	csrf2 := formValue(string(b2), "csrf")
	ok, err := c.PostForm(base+"/oauth/forgot-password", mergeValues(authQ, url.Values{"csrf": {csrf2}, "email": {email}}))
	if err != nil {
		t.Fatal(err)
	}
	ob, _ := io.ReadAll(ok.Body)
	_ = ok.Body.Close()
	sentHTML := string(ob)
	if ok.StatusCode != 200 || !strings.Contains(sentHTML, "reset link is on its way") {
		t.Fatalf("forgot status=%d body=%s", ok.StatusCode, sentHTML)
	}
	back := hrefAttr(sentHTML, "Back to sign in")
	if !strings.Contains(back, "/oauth/authorize?") || !strings.Contains(back, clientID) {
		t.Fatalf("sent page back link: %q", back)
	}
	msg, okMsg := rec.Last()
	if !okMsg {
		t.Fatal("expected email")
	}
	link := extractResetLink(t, msg.Body)
	lu, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if lu.Query().Get("client_id") != clientID || lu.Query().Get("state") != state {
		t.Fatalf("email link missing OAuth params: %q", link)
	}
	tok := lu.Query().Get("token")
	// PublicBaseURL is not the listen address; hit the live test server with the same query.
	localReset := base + "/oauth/reset-password?" + lu.RawQuery

	r1, err := c.Get(localReset)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	resetHTML := string(rb)
	if r1.StatusCode != 200 {
		t.Fatalf("reset get status=%d", r1.StatusCode)
	}
	if formValue(resetHTML, "client_id") != clientID {
		t.Fatalf("reset form dropped client_id: %s", resetHTML)
	}
	rcsrf := formValue(resetHTML, "csrf")
	r2, err := c.PostForm(base+"/oauth/reset-password", mergeValues(authQ, url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password456"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	r2b, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	success := string(r2b)
	if r2.StatusCode != 200 || !strings.Contains(success, "Password updated") {
		t.Fatalf("reset post status=%d body=%s", r2.StatusCode, success)
	}
	if hasMetaRefresh(success) {
		t.Fatalf("success must not meta-refresh: %s", success)
	}
	if hasBareAuthorize(success) {
		t.Fatalf("success bare authorize: %s", success)
	}
	signIn := hrefAttr(success, "Sign in")
	su, err := url.Parse(signIn)
	if err != nil || !strings.HasPrefix(signIn, "/oauth/authorize?") ||
		su.Query().Get("state") != state || su.Query().Get("client_id") != clientID {
		t.Fatalf("success Sign in landing: %q", signIn)
	}
}

func TestOAuthForgotReset_StandaloneLanding(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	public := "http://oauth.test.invalid"
	secure := false
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: public,
		CookieSecure:  &secure,
		Mailer:        rec,
	})
	email := "standalone-" + uuid.NewString()[:8] + "@example.com"
	seedUser(t, st, email, "password123")

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	g1, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(g1.Body)
	_ = g1.Body.Close()
	forgotHTML := string(b1)
	if hasBareAuthorize(forgotHTML) {
		t.Fatalf("standalone forgot bare authorize: %s", forgotHTML)
	}
	if strings.Contains(forgotHTML, "Back to sign in") {
		t.Fatalf("standalone forgot must not show Back to sign in: %s", forgotHTML)
	}
	csrf := formValue(forgotHTML, "csrf")
	ok, err := c.PostForm(base+"/oauth/forgot-password", url.Values{"csrf": {csrf}, "email": {email}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(ok.Body)
	_ = ok.Body.Close()
	if ok.StatusCode != 200 {
		t.Fatalf("forgot post status=%d", ok.StatusCode)
	}
	tok := extractResetToken(t, rec.Messages[0].Body)
	r1, err := c.Get(base + "/oauth/reset-password?token=" + url.QueryEscape(tok))
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	rcsrf := formValue(string(rb), "csrf")
	r2, err := c.PostForm(base+"/oauth/reset-password", url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password456"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2b, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	success := string(r2b)
	if r2.StatusCode != 200 || !strings.Contains(success, "Password updated") {
		t.Fatalf("reset post status=%d body=%s", r2.StatusCode, success)
	}
	if hasMetaRefresh(success) || hasBareAuthorize(success) || strings.Contains(success, "/oauth/authorize") {
		t.Fatalf("standalone success must not refresh/link authorize: %s", success)
	}
	lower := strings.ToLower(success)
	if !strings.Contains(lower, "return to your app") && !strings.Contains(lower, "return to your client") {
		t.Fatalf("standalone success copy: %s", success)
	}
}

func TestOAuthReset_InvalidAuthorizeParamsStillShowsForm(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	public := "http://oauth.test.invalid"
	secure := false
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: public,
		CookieSecure:  &secure,
		Mailer:        rec,
	})
	email := "bad-oauth-" + uuid.NewString()[:8] + "@example.com"
	seedUser(t, st, email, "password123")

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	g1, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(g1.Body)
	_ = g1.Body.Close()
	csrf := formValue(string(b1), "csrf")
	posted, err := c.PostForm(base+"/oauth/forgot-password", url.Values{"csrf": {csrf}, "email": {email}})
	if err != nil {
		t.Fatal(err)
	}
	_ = posted.Body.Close()
	tok := extractResetToken(t, rec.Messages[0].Body)

	// Stale/invalid authorize params must not block the reset form (no JSON error).
	badQ := url.Values{
		"token": {tok}, "client_id": {"not-a-real-client"},
		"redirect_uri": {"http://evil.example/cb"}, "response_type": {"code"},
		"code_challenge": {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		"code_challenge_method": {"S256"}, "resource": {public + "/mcp"}, "scope": {"mcp"},
	}
	r1, err := c.Get(base + "/oauth/reset-password?" + badQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	body := string(rb)
	if r1.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", r1.StatusCode, body)
	}
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		t.Fatalf("want HTML reset form, got JSON: %s", body)
	}
	if !strings.Contains(body, "Set new password") {
		t.Fatalf("expected reset form: %s", body)
	}
	if formValue(body, "client_id") != "" || hasBareAuthorize(body) {
		t.Fatalf("invalid authorize params must fall back to standalone: %s", body)
	}
	rcsrf := formValue(body, "csrf")
	r2, err := c.PostForm(base+"/oauth/reset-password", url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password456"},
		"client_id": {"not-a-real-client"}, "redirect_uri": {"http://evil.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2b, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	success := string(r2b)
	if r2.StatusCode != 200 || !strings.Contains(success, "Password updated") {
		t.Fatalf("reset with bad oauth params status=%d body=%s", r2.StatusCode, success)
	}
	if strings.Contains(success, "/oauth/authorize") || hasMetaRefresh(success) {
		t.Fatalf("standalone fallback success: %s", success)
	}
}

func TestOAuthForgot_DisabledWithoutMailer(t *testing.T) {
	t.Parallel()
	st := memory.New()
	public := "http://oauth.test.invalid"
	secure := false
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: public,
		CookieSecure:  &secure,
	})
	resp, err := http.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	post, err := http.PostForm(base+"/oauth/forgot-password", url.Values{"csrf": {"x"}, "email": {"a@b.c"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = post.Body.Close()
	if post.StatusCode != http.StatusForbidden {
		t.Fatalf("post status=%d", post.StatusCode)
	}
}

func TestOAuthReset_PasswordMismatch(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	public := "http://oauth.test.invalid"
	secure := false
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: public,
		CookieSecure:  &secure,
		Mailer:        rec,
	})
	email := "mm-" + uuid.NewString()[:8] + "@example.com"
	seedUser(t, st, email, "password123")

	redir := "http://127.0.0.1:39982/callback"
	clientID := registerClient(t, base, redir)
	_, challenge := pkcePair(t)
	authQ := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"}, "state": {"mm-state"}, "scope": {"mcp"},
	}

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	g1, err := c.Get(base + "/oauth/forgot-password?" + authQ.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(g1.Body)
	_ = g1.Body.Close()
	csrf := formValue(string(b1), "csrf")
	posted, err := c.PostForm(base+"/oauth/forgot-password", mergeValues(authQ, url.Values{"csrf": {csrf}, "email": {email}}))
	if err != nil {
		t.Fatal(err)
	}
	_ = posted.Body.Close()
	tok := extractResetToken(t, rec.Messages[0].Body)

	r1, err := c.Get(base + "/oauth/reset-password?" + mergeValues(authQ, url.Values{"token": {tok}}).Encode())
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	rcsrf := formValue(string(rb), "csrf")
	r2, err := c.PostForm(base+"/oauth/reset-password", mergeValues(authQ, url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password999"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	r2b, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	body := string(r2b)
	if r2.StatusCode != 200 || !strings.Contains(strings.ToLower(body), "match") {
		t.Fatalf("status=%d body=%s", r2.StatusCode, body)
	}
	if formValue(body, "client_id") != clientID || formValue(body, "state") != "mm-state" {
		t.Fatalf("mismatch must keep OAuth params: %s", body)
	}
}

func extractResetToken(t *testing.T, body string) string {
	t.Helper()
	link := extractResetLink(t, body)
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

func extractResetLink(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, "http")
	if i < 0 {
		t.Fatalf("missing URL in %q", body)
	}
	rest := body[i:]
	end := strings.IndexAny(rest, " \r\n\t\"'")
	if end < 0 {
		return rest
	}
	link := rest[:end]
	if !strings.Contains(link, "/oauth/reset-password?") {
		t.Fatalf("not a reset link: %q", link)
	}
	return link
}

func mergeValues(a, b url.Values) url.Values {
	out := url.Values{}
	for k, vs := range a {
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	for k, vs := range b {
		out.Del(k)
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	return out
}

func hasBareAuthorize(body string) bool {
	for _, needle := range []string{
		`href="/oauth/authorize"`,
		`href='/oauth/authorize'`,
		`url=/oauth/authorize"`,
		`content="0;url=/oauth/authorize"`,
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

func hrefAttr(html, linkText string) string {
	lower := strings.ToLower(html)
	needle := ">" + strings.ToLower(linkText) + "</a>"
	idx := strings.Index(lower, needle)
	if idx < 0 {
		return ""
	}
	frag := html[:idx]
	aStart := strings.LastIndex(strings.ToLower(frag), "<a ")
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
	return htmlUnescapeAttr(rest[:end])
}

func htmlUnescapeAttr(s string) string {
	return strings.NewReplacer(
		"&amp;", "&",
		"&lt;", "<",
		"&gt;", ">",
		"&quot;", `"`,
		"&#39;", "'",
	).Replace(s)
}
