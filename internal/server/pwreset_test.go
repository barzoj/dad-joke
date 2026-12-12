package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/password"
	"github.com/barzoj/dad-joke/internal/ratelimit"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/barzoj/dad-joke/internal/tokenhash"
	"github.com/google/uuid"
)

func startPWResetServer(t *testing.T, st store.Store, m mailer.Mailer, cfg server.Config) (base string, clock *time.Time) {
	t.Helper()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock = &now
	secure := false
	cfg.Store = st
	cfg.Mailer = m
	if cfg.PublicBaseURL == "" {
		cfg.PublicBaseURL = "http://pwreset.test.invalid"
	}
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
	return "http://" + ln.Addr().String(), clock
}

func extractResetToken(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, "http")
	if i < 0 {
		t.Fatalf("reset link missing in body: %q", body)
	}
	rest := body[i:]
	end := strings.IndexAny(rest, " \r\n\t\"'")
	if end >= 0 {
		rest = rest[:end]
	}
	u, err := url.Parse(rest)
	if err != nil {
		t.Fatalf("parse reset link %q: %v", rest, err)
	}
	tok := u.Query().Get("token")
	if tok == "" {
		t.Fatalf("missing token in %q", rest)
	}
	return tok
}

func TestPasswordReset_HappyPathJSON(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	email := "reset-" + uuid.NewString()[:8] + "@example.com"
	oldPass := "password123"
	newPass := "password456"
	if _, err := createuser.Run(context.Background(), st, email, oldPass, ""); err != nil {
		t.Fatal(err)
	}
	base, _ := startPWResetServer(t, st, rec, server.Config{})

	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": email,
	})
	if code != 200 {
		t.Fatalf("request status=%d body=%s", code, body)
	}
	var ack map[string]any
	if err := json.Unmarshal(body, &ack); err != nil || ack["ok"] != true {
		t.Fatalf("ack=%s", body)
	}
	msg, ok := rec.Last()
	if !ok {
		t.Fatal("expected email")
	}
	if msg.To != email {
		t.Fatalf("to=%q", msg.To)
	}
	tok := extractResetToken(t, msg.Body)

	code, _, body = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": tok, "password": newPass, "password_confirm": newPass,
	})
	if code != 204 {
		t.Fatalf("confirm status=%d body=%s", code, body)
	}

	code, _, body = doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"email": email, "password": oldPass,
	})
	if code != 401 {
		t.Fatalf("old password should fail status=%d body=%s", code, body)
	}
	code, _, body = doJSON(t, http.MethodPost, base+"/v1/auth/login", "", map[string]any{
		"email": email, "password": newPass,
	})
	if code != 200 {
		t.Fatalf("new password login status=%d body=%s", code, body)
	}
}

func TestPasswordReset_UnknownEmailSameResponse(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	base, _ := startPWResetServer(t, st, rec, server.Config{})

	known := "known-" + uuid.NewString()[:8] + "@example.com"
	if _, err := createuser.Run(context.Background(), st, known, "password123", ""); err != nil {
		t.Fatal(err)
	}

	code1, _, body1 := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": known,
	})
	code2, _, body2 := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": "nobody-" + uuid.NewString()[:8] + "@example.com",
	})
	if code1 != 200 || code2 != 200 {
		t.Fatalf("status known=%d unknown=%d", code1, code2)
	}
	if string(body1) != string(body2) {
		t.Fatalf("bodies must match known=%s unknown=%s", body1, body2)
	}
	if len(rec.Messages) != 1 {
		t.Fatalf("expected one email for known address, got %d", len(rec.Messages))
	}
}

func TestPasswordReset_FailingMailerAndStoreSameResponse(t *testing.T) {
	t.Parallel()
	st := memory.New()
	known := "fail-" + uuid.NewString()[:8] + "@example.com"
	if _, err := createuser.Run(context.Background(), st, known, "password123", ""); err != nil {
		t.Fatal(err)
	}
	unknown := "nobody-" + uuid.NewString()[:8] + "@example.com"

	failMail := &mailer.RecordingMailer{Err: errors.New("smtp unavailable")}
	baseMail, _ := startPWResetServer(t, st, failMail, server.Config{})
	codeKnown, _, bodyKnown := doJSON(t, http.MethodPost, baseMail+"/v1/auth/password-reset/request", "", map[string]any{
		"email": known,
	})
	codeUnknown, _, bodyUnknown := doJSON(t, http.MethodPost, baseMail+"/v1/auth/password-reset/request", "", map[string]any{
		"email": unknown,
	})
	if codeKnown != 200 || codeUnknown != 200 {
		t.Fatalf("mailer fail status known=%d unknown=%d", codeKnown, codeUnknown)
	}
	if string(bodyKnown) != string(bodyUnknown) {
		t.Fatalf("mailer fail bodies must match known=%s unknown=%s", bodyKnown, bodyUnknown)
	}

	failStore := &failingPWResetCreateStore{Store: memory.New(), err: errors.New("token store down")}
	if _, err := createuser.Run(context.Background(), failStore, known, "password123", ""); err != nil {
		t.Fatal(err)
	}
	baseStore, _ := startPWResetServer(t, failStore, &mailer.RecordingMailer{}, server.Config{})
	codeKnown, _, bodyKnown = doJSON(t, http.MethodPost, baseStore+"/v1/auth/password-reset/request", "", map[string]any{
		"email": known,
	})
	codeUnknown, _, bodyUnknown = doJSON(t, http.MethodPost, baseStore+"/v1/auth/password-reset/request", "", map[string]any{
		"email": unknown,
	})
	if codeKnown != 200 || codeUnknown != 200 {
		t.Fatalf("store fail status known=%d unknown=%d", codeKnown, codeUnknown)
	}
	if string(bodyKnown) != string(bodyUnknown) {
		t.Fatalf("store fail bodies must match known=%s unknown=%s", bodyKnown, bodyUnknown)
	}
}

// failingPWResetCreateStore forces PasswordResets().Create to fail.
type failingPWResetCreateStore struct {
	store.Store
	err error
}

func (f *failingPWResetCreateStore) PasswordResets() store.PasswordResetStore {
	return failingPWResetCreate{inner: f.Store.PasswordResets(), err: f.err}
}

type failingPWResetCreate struct {
	inner store.PasswordResetStore
	err   error
}

func (f failingPWResetCreate) Create(context.Context, *store.PasswordResetToken) error {
	return f.err
}
func (f failingPWResetCreate) GetByHash(ctx context.Context, hash string) (*store.PasswordResetToken, error) {
	return f.inner.GetByHash(ctx, hash)
}
func (f failingPWResetCreate) MarkUsed(ctx context.Context, id string, at time.Time) error {
	return f.inner.MarkUsed(ctx, id, at)
}
func (f failingPWResetCreate) UnmarkUsed(ctx context.Context, id string) error {
	return f.inner.UnmarkUsed(ctx, id)
}
func (f failingPWResetCreate) InvalidateUnusedForUser(ctx context.Context, userID string, at time.Time, exceptID string) error {
	return f.inner.InvalidateUnusedForUser(ctx, userID, at, exceptID)
}
func (f failingPWResetCreate) ReplaceUnused(context.Context, *store.PasswordResetToken) error {
	return f.err
}

func TestPasswordReset_DisabledWithoutMailer(t *testing.T) {
	t.Parallel()
	st := memory.New()
	secure := false
	public := "http://pwreset.test.invalid"
	base, _ := startPWResetServer(t, st, nil, server.Config{
		PublicBaseURL: public,
		CookieSecure:  &secure,
	})

	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": "x@example.com",
	})
	if code != 403 {
		t.Fatalf("request status=%d body=%s", code, body)
	}
	code, _, body = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": "deadbeef", "password": "password123", "password_confirm": "password123",
	})
	if code != 403 {
		t.Fatalf("confirm status=%d body=%s", code, body)
	}

	// Login page must not show forgot link when disabled.
	redir := "http://127.0.0.1:39191/callback"
	clientBody := `{"redirect_uris":["` + redir + `"],"client_name":"t","token_endpoint_auth_method":"none"}`
	reg, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(clientBody))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reg.Body.Close() }()
	var out struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(reg.Body).Decode(&out)
	authURL := base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {out.ClientID}, "redirect_uri": {redir},
		"code_challenge": {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}.Encode()
	loginResp, err := http.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	lb, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	if strings.Contains(string(lb), "Forgot password") || strings.Contains(string(lb), "/oauth/forgot-password") {
		t.Fatalf("forgot link must be hidden when delivery disabled")
	}

	forgot, err := http.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	fb, _ := io.ReadAll(forgot.Body)
	_ = forgot.Body.Close()
	if forgot.StatusCode != http.StatusForbidden {
		t.Fatalf("forgot GET status=%d body=%s", forgot.StatusCode, fb)
	}
}

func TestPasswordReset_ExpiredInvalidUsedToken(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	email := "exp-" + uuid.NewString()[:8] + "@example.com"
	if _, err := createuser.Run(context.Background(), st, email, "password123", ""); err != nil {
		t.Fatal(err)
	}
	base, clock := startPWResetServer(t, st, rec, server.Config{
		PasswordResetTokenTTL: 30 * time.Minute,
	})

	code, _, _ := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{"email": email})
	if code != 200 {
		t.Fatalf("request status=%d", code)
	}
	tok := extractResetToken(t, rec.Messages[0].Body)

	// Invalid token
	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": "not-a-real-token", "password": "password999", "password_confirm": "password999",
	})
	if code != 400 || !strings.Contains(string(body), "invalid or expired") {
		t.Fatalf("invalid token status=%d body=%s", code, body)
	}

	// Expired
	*clock = clock.Add(31 * time.Minute)
	code, _, body = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": tok, "password": "password999", "password_confirm": "password999",
	})
	if code != 400 || !strings.Contains(string(body), "invalid or expired") {
		t.Fatalf("expired status=%d body=%s", code, body)
	}

	// Fresh token, use once, reuse fails
	*clock = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rec.Messages = nil
	code, _, _ = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{"email": email})
	if code != 200 {
		t.Fatal(code)
	}
	tok2 := extractResetToken(t, rec.Messages[0].Body)
	code, _, _ = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": tok2, "password": "password999", "password_confirm": "password999",
	})
	if code != 204 {
		t.Fatalf("first use status=%d", code)
	}
	code, _, body = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": tok2, "password": "password888", "password_confirm": "password888",
	})
	if code != 400 || !strings.Contains(string(body), "invalid or expired") {
		t.Fatalf("reuse status=%d body=%s", code, body)
	}
}

func TestPasswordReset_PasswordChangedAtRejectsSessionWithoutRevoke(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	email := "cutoff-" + uuid.NewString()[:8] + "@example.com"
	base, clock := startPWResetServer(t, st, rec, server.Config{})
	user, err := createuser.CreateParent(context.Background(), st, email, "password123", "", clock.UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, rawSes, err := createuser.IssueSession(context.Background(), st, user, clock.UTC(), createuser.SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := doJSON(t, http.MethodGet, base+"/v1/auth/me", rawSes, nil)
	if code != 200 {
		t.Fatalf("me before reset status=%d", code)
	}
	code, _, _ = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{"email": email})
	if code != 200 {
		t.Fatal(code)
	}
	tok := extractResetToken(t, rec.Messages[0].Body)
	*clock = clock.Add(time.Minute)
	st.ConfirmFailStep = "cleanup"
	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": tok, "password": "password456", "password_confirm": "password456",
	})
	if code != 204 {
		t.Fatalf("confirm status=%d body=%s", code, body)
	}
	sesRow, err := st.Sessions().GetByHash(context.Background(), tokenhash.Hash(rawSes))
	if err != nil || sesRow.RevokedAt != nil {
		t.Fatalf("cleanup skipped: session must stay unrevoked: %v %+v", err, sesRow)
	}
	code, _, body = doJSON(t, http.MethodGet, base+"/v1/auth/me", rawSes, nil)
	if code != 401 {
		t.Fatalf("session must be rejected via password_changed_at status=%d body=%s", code, body)
	}
}

func TestPasswordReset_RevokesSessionsAndOAuthLeavesPATAgent(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	email := "rev-" + uuid.NewString()[:8] + "@example.com"
	pass := "password123"
	user, err := createuser.CreateParent(context.Background(), st, email, pass, "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	ses, rawSes, err := createuser.IssueSession(context.Background(), st, user, time.Now().UTC(), createuser.SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	_ = ses

	now := time.Now().UTC()
	refresh := &store.OAuthToken{
		Kind: store.OAuthTokenKindRefresh, Hash: tokenhash.Hash("refresh-raw"), Prefix: "dj_ort_xx",
		ClientID: "c1", UserID: user.ID, TenantID: user.TenantID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(context.Background(), refresh); err != nil {
		t.Fatal(err)
	}
	access := &store.OAuthToken{
		Kind: store.OAuthTokenKindAccess, Hash: tokenhash.Hash("access-raw"), Prefix: "dj_oat_xx",
		ClientID: "c1", UserID: user.ID, TenantID: user.TenantID, RefreshTokenID: refresh.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(context.Background(), access); err != nil {
		t.Fatal(err)
	}

	patRaw, patPrefix, patHash, err := tokenhash.Generate(store.TokenKindPAT)
	if err != nil {
		t.Fatal(err)
	}
	pat := &store.Token{
		TenantID: user.TenantID, Kind: store.TokenKindPAT, Name: "keep-pat",
		Prefix: patPrefix, Hash: patHash, CreatedAt: now,
	}
	if err := st.Tokens().Create(context.Background(), pat); err != nil {
		t.Fatal(err)
	}
	agtRaw, agtPrefix, agtHash, err := tokenhash.Generate(store.TokenKindAgent)
	if err != nil {
		t.Fatal(err)
	}
	agt := &store.Token{
		TenantID: user.TenantID, Kind: store.TokenKindAgent, Name: "keep-agt",
		Prefix: agtPrefix, Hash: agtHash, CreatedAt: now,
	}
	if err := st.Tokens().Create(context.Background(), agt); err != nil {
		t.Fatal(err)
	}
	_ = patRaw
	_ = agtRaw

	base, _ := startPWResetServer(t, st, rec, server.Config{})

	// Session works before reset.
	code, _, _ := doJSON(t, http.MethodGet, base+"/v1/auth/me", rawSes, nil)
	if code != 200 {
		t.Fatalf("me before reset status=%d", code)
	}

	code, _, _ = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{"email": email})
	if code != 200 {
		t.Fatal(code)
	}
	tok := extractResetToken(t, rec.Messages[0].Body)
	code, _, body := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/confirm", "", map[string]any{
		"token": tok, "password": "password456", "password_confirm": "password456",
	})
	if code != 204 {
		t.Fatalf("confirm status=%d body=%s", code, body)
	}

	code, _, body = doJSON(t, http.MethodGet, base+"/v1/auth/me", rawSes, nil)
	if code != 401 {
		t.Fatalf("session must be revoked status=%d body=%s", code, body)
	}
	a2, err := st.OAuthTokens().GetByID(context.Background(), access.ID)
	if err != nil || a2.RevokedAt == nil {
		t.Fatalf("access not revoked: %v %+v", err, a2)
	}
	r2, err := st.OAuthTokens().GetByID(context.Background(), refresh.ID)
	if err != nil || r2.RevokedAt == nil {
		t.Fatalf("refresh not revoked: %v %+v", err, r2)
	}
	pat2, err := st.Tokens().GetByID(context.Background(), user.TenantID, pat.ID)
	if err != nil || pat2.RevokedAt != nil {
		t.Fatalf("PAT must remain active: %v %+v", err, pat2)
	}
	agt2, err := st.Tokens().GetByID(context.Background(), user.TenantID, agt.ID)
	if err != nil || agt2.RevokedAt != nil {
		t.Fatalf("agent token must remain active: %v %+v", err, agt2)
	}

	// PAT still authenticates ControlAPI list machines.
	code, _, _ = doJSON(t, http.MethodGet, base+"/v1/machines", patRaw, nil)
	if code != 200 {
		t.Fatalf("PAT after reset status=%d", code)
	}
}

func TestPasswordReset_RateLimit(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := &now
	lim := ratelimit.New(ratelimit.Config{Window: time.Minute, MaxHits: 2, Clock: func() time.Time { return clock.UTC() }})
	base, _ := startPWResetServer(t, st, rec, server.Config{
		PasswordResetLimiter: lim,
		Clock:                func() time.Time { return clock.UTC() },
	})

	code, _, _ := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": "a@example.com",
	})
	if code != 200 {
		t.Fatalf("1st status=%d", code)
	}
	code, _, _ = doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": "b@example.com",
	})
	if code != 200 {
		t.Fatalf("2nd status=%d", code)
	}
	code, hdr, body := doJSON(t, http.MethodPost, base+"/v1/auth/password-reset/request", "", map[string]any{
		"email": "c@example.com",
	})
	if code != 429 {
		t.Fatalf("3rd status=%d body=%s", code, body)
	}
	if hdr.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
}

func TestPasswordReset_HTMLForgotAndResetCSRF(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	email := "html-" + uuid.NewString()[:8] + "@example.com"
	if _, err := createuser.Run(context.Background(), st, email, "password123", ""); err != nil {
		t.Fatal(err)
	}
	public := "http://pwreset.test.invalid"
	base, _ := startPWResetServer(t, st, rec, server.Config{PublicBaseURL: public})

	// Login shows forgot link when delivery configured.
	redir := "http://127.0.0.1:39192/callback"
	regBody := `{"redirect_uris":["` + redir + `"],"client_name":"t","token_endpoint_auth_method":"none"}`
	reg, err := http.Post(base+"/oauth/register", "application/json", strings.NewReader(regBody))
	if err != nil {
		t.Fatal(err)
	}
	var cout struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(reg.Body).Decode(&cout)
	_ = reg.Body.Close()
	authURL := base + "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {cout.ClientID}, "redirect_uri": {redir},
		"code_challenge": {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, "code_challenge_method": {"S256"},
		"resource": {public + "/mcp"},
	}.Encode()
	loginResp, err := http.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	lb, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	loginHTML := string(lb)
	if !strings.Contains(loginHTML, "Forgot password?") || !strings.Contains(loginHTML, "/oauth/forgot-password?") {
		t.Fatalf("expected OAuth-preserving forgot link on login: %s", loginHTML)
	}
	if strings.Contains(loginHTML, `href="/oauth/forgot-password"`) {
		t.Fatalf("forgot must not be bare: %s", loginHTML)
	}

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	// Standalone forgot (no pending authorize): no bare /oauth/authorize link.
	g1, err := c.Get(base + "/oauth/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(g1.Body)
	_ = g1.Body.Close()
	forgotHTML := string(b1)
	if strings.Contains(forgotHTML, `href="/oauth/authorize"`) {
		t.Fatalf("standalone forgot bare authorize: %s", forgotHTML)
	}
	csrf := formValueHTML(forgotHTML, "csrf")
	if csrf == "" {
		t.Fatal("missing csrf")
	}

	// CSRF mismatch
	bad, err := c.PostForm(base+"/oauth/forgot-password", url.Values{
		"csrf": {"wrong"}, "email": {email},
	})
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
	csrf2 := formValueHTML(string(b2), "csrf")
	ok, err := c.PostForm(base+"/oauth/forgot-password", url.Values{
		"csrf": {csrf2}, "email": {email},
	})
	if err != nil {
		t.Fatal(err)
	}
	ob, _ := io.ReadAll(ok.Body)
	_ = ok.Body.Close()
	if ok.StatusCode != 200 || !strings.Contains(string(ob), "reset link is on its way") {
		t.Fatalf("forgot post status=%d body=%s", ok.StatusCode, ob)
	}
	tok := extractResetToken(t, rec.Messages[0].Body)

	r1, err := c.Get(base + "/oauth/reset-password?token=" + url.QueryEscape(tok))
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	rcsrf := formValueHTML(string(rb), "csrf")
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
	if strings.Contains(strings.ToLower(success), `http-equiv="refresh"`) ||
		strings.Contains(success, `href="/oauth/authorize"`) ||
		strings.Contains(success, "/oauth/authorize") {
		t.Fatalf("standalone success must not refresh/link authorize: %s", success)
	}
	if !strings.Contains(strings.ToLower(success), "return to your app") &&
		!strings.Contains(strings.ToLower(success), "return to your client") {
		t.Fatalf("standalone success landing copy: %s", success)
	}

	user, err := st.Users().GetByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	if !password.VerifyOrDummy(user.PasswordHash, "password456") {
		t.Fatal("password not updated")
	}
}

// formValueHTML is a tiny helper mirroring oauth_test.formValue.
func formValueHTML(html, name string) string {
	needle := `name="` + name + `"`
	i := strings.Index(html, needle)
	if i < 0 {
		return ""
	}
	frag := html[i:]
	v := strings.Index(frag, `value="`)
	if v < 0 {
		return ""
	}
	frag = frag[v+len(`value="`):]
	end := strings.Index(frag, `"`)
	if end < 0 {
		return ""
	}
	return frag[:end]
}
