package oauth_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/ratelimit"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

func TestOAuthSignup_HappyPathCreatesSessionAndContinuesAuthorize(t *testing.T) {
	t.Parallel()
	st := memory.New()
	public := "http://oauth.test.invalid"
	on := true
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: public,
		AllowSignup:   &on,
	})

	redir := "http://127.0.0.1:39991/callback"
	clientID := registerClient(t, base, redir)
	verifier, challenge := pkcePair(t)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	authURL := base + "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redir},
		"state":                 {"signup-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {public + "/mcp"},
		"scope":                 {"mcp"},
	}.Encode()
	loginResp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != 200 {
		t.Fatalf("login status=%d", loginResp.StatusCode)
	}
	if !strings.Contains(string(loginBody), "No account? Sign up") {
		t.Fatalf("expected signup link on login page when ALLOW_SIGNUP=true")
	}
	if !strings.Contains(string(loginBody), `/oauth/signup?`) {
		t.Fatalf("signup link missing query: %s", loginBody)
	}

	signupURL := base + "/oauth/signup?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redir},
		"state":                 {"signup-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {public + "/mcp"},
		"scope":                 {"mcp"},
	}.Encode()
	s1, err := c.Get(signupURL)
	if err != nil {
		t.Fatal(err)
	}
	sBody, _ := io.ReadAll(s1.Body)
	_ = s1.Body.Close()
	signupHTML := string(sBody)
	if s1.StatusCode != 200 {
		t.Fatalf("signup get status=%d body=%s", s1.StatusCode, signupHTML)
	}
	back := hrefAttr(signupHTML, "Already have an account? Sign in")
	if !strings.HasPrefix(back, "/oauth/authorize?") {
		t.Fatalf("signup back link landing: %q", back)
	}
	bu, err := url.Parse(back)
	if err != nil || bu.Query().Get("client_id") != clientID || bu.Query().Get("state") != "signup-state" {
		t.Fatalf("signup back link params: %q", back)
	}
	if strings.Contains(signupHTML, `href="/oauth/authorize"`) {
		t.Fatalf("signup must not link bare authorize: %s", signupHTML)
	}
	csrf := formValue(signupHTML, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf on signup form")
	}

	email := "new-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	s2, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf":                  {csrf},
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redir},
		"state":                 {"signup-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {public + "/mcp"},
		"scope":                 {"mcp"},
		"email":                 {email},
		"password":              {pass},
		"password_confirm":      {pass},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Body.Close() }()
	if s2.StatusCode != http.StatusFound {
		b, _ := io.ReadAll(s2.Body)
		t.Fatalf("signup post status=%d body=%s", s2.StatusCode, b)
	}
	loc := s2.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" || u.Query().Get("state") != "signup-state" {
		t.Fatalf("authorize continue loc=%s", loc)
	}
	sc := s2.Header.Get("Set-Cookie")
	if !strings.Contains(sc, "dj_session=") {
		t.Fatalf("expected session cookie, got %q", sc)
	}

	user, err := st.Users().GetByEmail(t.Context(), email)
	if err != nil {
		t.Fatalf("user not created: %v", err)
	}
	if user.Email != email {
		t.Fatalf("email=%q", user.Email)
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

	// Session cookie must authenticate ControlAPI.
	meReq, _ := http.NewRequest(http.MethodGet, base+"/v1/auth/me", nil)
	meResp, err := c.Do(meReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = meResp.Body.Close() }()
	if meResp.StatusCode != 200 {
		b, _ := io.ReadAll(meResp.Body)
		t.Fatalf("me via session cookie status=%d body=%s", meResp.StatusCode, b)
	}
}

func TestOAuthSignup_DisabledFailClosed(t *testing.T) {
	t.Parallel()
	st := memory.New()
	public := "http://oauth.test.invalid"
	off := false
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: public,
		AllowSignup:   &off,
	})
	redir := "http://127.0.0.1:39992/callback"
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
	if strings.Contains(string(loginBody), "No account? Sign up") || strings.Contains(string(loginBody), "/oauth/signup") {
		t.Fatalf("signup link must be hidden when signup disabled")
	}

	signupURL := base + "/oauth/signup?" + url.Values{
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}.Encode()
	getResp, err := c.Get(signupURL)
	if err != nil {
		t.Fatal(err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusForbidden {
		t.Fatalf("GET signup status=%d want 403 body=%s", getResp.StatusCode, getBody)
	}
	if !strings.Contains(strings.ToLower(string(getBody)), "disabled") {
		t.Fatalf("GET signup error unclear: %s", getBody)
	}

	postResp, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {"x"}, "email": {"blocked@example.com"}, "password": {"password123"},
		"password_confirm": {"password123"},
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST signup status=%d want 403 body=%s", postResp.StatusCode, postBody)
	}
	if _, err := st.Users().GetByEmail(t.Context(), "blocked@example.com"); err == nil {
		t.Fatal("account must not be created when signup disabled")
	}
}

func TestOAuthSignup_PasswordMismatch(t *testing.T) {
	t.Parallel()
	st := memory.New()
	public := "http://oauth.test.invalid"
	on := true
	base, _ := startOAuthServerCfg(t, st, server.Config{PublicBaseURL: public, AllowSignup: &on})
	redir := "http://127.0.0.1:39993/callback"
	clientID := registerClient(t, base, redir)
	_, challenge := pkcePair(t)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}
	r1, err := c.Get(base + "/oauth/signup?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	csrf := formValue(string(b1), "csrf")

	email := "mismatch-" + uuid.NewString()[:8] + "@example.com"
	r2, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {csrf}, "email": {email}, "password": {"password123"},
		"password_confirm": {"password999"},
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", r2.StatusCode, b2)
	}
	if !strings.Contains(strings.ToLower(string(b2)), "match") {
		t.Fatalf("expected password mismatch error, got %s", b2)
	}
	if _, err := st.Users().GetByEmail(t.Context(), email); err == nil {
		t.Fatal("user must not be created on password mismatch")
	}
}

func TestOAuthSignup_DuplicateEmail(t *testing.T) {
	t.Parallel()
	st := memory.New()
	public := "http://oauth.test.invalid"
	on := true
	base, _ := startOAuthServerCfg(t, st, server.Config{PublicBaseURL: public, AllowSignup: &on})
	email := "dup-" + uuid.NewString()[:8] + "@example.com"
	seedUser(t, st, email, "password123")

	redir := "http://127.0.0.1:39994/callback"
	clientID := registerClient(t, base, redir)
	_, challenge := pkcePair(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}
	r1, err := c.Get(base + "/oauth/signup?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	csrf := formValue(string(b1), "csrf")

	r2, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {csrf}, "email": {email}, "password": {"password123"},
		"password_confirm": {"password123"},
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", r2.StatusCode, b2)
	}
	if !strings.Contains(string(b2), "email already registered") {
		t.Fatalf("expected duplicate email message, got %s", b2)
	}
}

func TestOAuthSignup_CSRFRejected(t *testing.T) {
	t.Parallel()
	st := memory.New()
	public := "http://oauth.test.invalid"
	on := true
	base, _ := startOAuthServerCfg(t, st, server.Config{PublicBaseURL: public, AllowSignup: &on})
	redir := "http://127.0.0.1:39996/callback"
	clientID := registerClient(t, base, redir)
	_, challenge := pkcePair(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}
	r1, err := c.Get(base + "/oauth/signup?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()

	email := "csrf-" + uuid.NewString()[:8] + "@example.com"
	r2, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {"not-the-cookie-value"}, "email": {email}, "password": {"password123"},
		"password_confirm": {"password123"},
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", r2.StatusCode, b2)
	}
	if !strings.Contains(string(b2), "csrf") {
		t.Fatalf("expected csrf error, got %s", b2)
	}
	if _, err := st.Users().GetByEmail(t.Context(), email); err == nil {
		t.Fatal("user must not be created on csrf failure")
	}
}

func TestOAuthSignup_RateLimit(t *testing.T) {
	t.Parallel()
	st := memory.New()
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	clock := &now
	secure := false
	on := true
	lim := ratelimit.New(ratelimit.Config{Window: time.Minute, MaxHits: 2, Clock: func() time.Time { return clock.UTC() }})
	base, _ := startOAuthServerCfg(t, st, server.Config{
		PublicBaseURL: "http://oauth.test.invalid",
		CookieSecure:  &secure,
		AllowSignup:   &on,
		DCRLimiter:    lim,
		Clock:         func() time.Time { return clock.UTC() },
	})
	redir := "http://127.0.0.1:39997/callback"
	clientID := registerClient(t, base, redir) // consumes 1 DCR hit on shared limiter
	_, challenge := pkcePair(t)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {"http://oauth.test.invalid/mcp"},
	}

	// registerClient used 1 Allow(); one signup succeeds (hit 2); next is limited.
	r1, err := c.Get(base + "/oauth/signup?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	csrf := formValue(string(b1), "csrf")

	okEmail := "ok-" + uuid.NewString()[:8] + "@example.com"
	ok, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {csrf}, "email": {okEmail}, "password": {"password123"},
		"password_confirm": {"password123"},
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {"http://oauth.test.invalid/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = ok.Body.Close()
	if ok.StatusCode != http.StatusFound {
		t.Fatalf("first signup status=%d want 302", ok.StatusCode)
	}

	r3, err := c.Get(base + "/oauth/signup?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	csrf3 := formValue(string(b3), "csrf")
	limitedEmail := "lim-" + uuid.NewString()[:8] + "@example.com"
	limited, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {csrf3}, "email": {limitedEmail}, "password": {"password123"},
		"password_confirm": {"password123"},
		"client_id": {clientID}, "redirect_uri": {redir},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {"http://oauth.test.invalid/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lb, _ := io.ReadAll(limited.Body)
	_ = limited.Body.Close()
	if limited.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("want 429 got %d body=%s", limited.StatusCode, lb)
	}
	if limited.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
	if _, err := st.Users().GetByEmail(t.Context(), limitedEmail); err == nil {
		t.Fatal("rate-limited signup must not create account")
	}
}

func TestOAuthSignup_StandaloneSuccessLanding(t *testing.T) {
	t.Parallel()
	st := memory.New()
	public := "http://oauth.test.invalid"
	on := true
	base, _ := startOAuthServerCfg(t, st, server.Config{PublicBaseURL: public, AllowSignup: &on})
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	g1, err := c.Get(base + "/oauth/signup")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(g1.Body)
	_ = g1.Body.Close()
	csrf := formValue(string(b1), "csrf")
	email := "standalone-signup-" + uuid.NewString()[:8] + "@example.com"
	post, err := c.PostForm(base+"/oauth/signup", url.Values{
		"csrf": {csrf}, "email": {email},
		"password": {"password123"}, "password_confirm": {"password123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(post.Body)
	_ = post.Body.Close()
	success := string(body)
	if post.StatusCode != 200 || !strings.Contains(success, "Account created") {
		t.Fatalf("standalone signup status=%d body=%s", post.StatusCode, success)
	}
	if hasMetaRefresh(success) || hasBareAuthorize(success) || strings.Contains(success, "/oauth/authorize") {
		t.Fatalf("standalone signup success must not link/refresh authorize: %s", success)
	}
}
