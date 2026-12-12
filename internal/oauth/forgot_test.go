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

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	authURL := base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}.Encode()
	loginResp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	if !strings.Contains(string(loginBody), "Forgot password?") || !strings.Contains(string(loginBody), "/oauth/forgot-password") {
		t.Fatalf("expected forgot link: %s", loginBody)
	}

	g1, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(g1.Body)
	_ = g1.Body.Close()
	csrf := formValue(string(b1), "csrf")
	if csrf == "" {
		t.Fatal("missing csrf")
	}

	bad, err := c.PostForm(base+"/oauth/forgot-password", url.Values{"csrf": {"nope"}, "email": {email}})
	if err != nil {
		t.Fatal(err)
	}
	bb, _ := io.ReadAll(bad.Body)
	_ = bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest || !strings.Contains(string(bb), "csrf") {
		t.Fatalf("csrf status=%d body=%s", bad.StatusCode, bb)
	}

	g2, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(g2.Body)
	_ = g2.Body.Close()
	csrf2 := formValue(string(b2), "csrf")
	ok, err := c.PostForm(base+"/oauth/forgot-password", url.Values{"csrf": {csrf2}, "email": {email}})
	if err != nil {
		t.Fatal(err)
	}
	ob, _ := io.ReadAll(ok.Body)
	_ = ok.Body.Close()
	if ok.StatusCode != 200 || !strings.Contains(string(ob), "reset link is on its way") {
		t.Fatalf("forgot status=%d body=%s", ok.StatusCode, ob)
	}
	msg, okMsg := rec.Last()
	if !okMsg {
		t.Fatal("expected email")
	}
	tok := extractResetToken(t, msg.Body)

	r1, err := c.Get(base + "/oauth/reset-password?token=" + url.QueryEscape(tok))
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != 200 {
		t.Fatalf("reset get status=%d", r1.StatusCode)
	}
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
	if r2.StatusCode != 200 || !strings.Contains(string(r2b), "Password updated") {
		t.Fatalf("reset post status=%d body=%s", r2.StatusCode, r2b)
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

	r1, err := c.Get(base + "/oauth/reset-password?token=" + url.QueryEscape(tok))
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	rcsrf := formValue(string(rb), "csrf")
	r2, err := c.PostForm(base+"/oauth/reset-password", url.Values{
		"csrf": {rcsrf}, "token": {tok},
		"password": {"password456"}, "password_confirm": {"password999"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2b, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != 200 || !strings.Contains(strings.ToLower(string(r2b)), "match") {
		t.Fatalf("status=%d body=%s", r2.StatusCode, r2b)
	}
}

func extractResetToken(t *testing.T, body string) string {
	t.Helper()
	const marker = "/oauth/reset-password?token="
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("missing token in %q", body)
	}
	rest := body[i+len(marker):]
	end := strings.IndexAny(rest, " \r\n\t\"'")
	if end < 0 {
		return rest
	}
	return rest[:end]
}
