package pwreset_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/password"
	"github.com/barzoj/dad-joke/internal/pwreset"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/barzoj/dad-joke/internal/tokenhash"
	"github.com/google/uuid"
)

func newSvc(t *testing.T, st store.Store, m mailer.Mailer, clock *time.Time) *pwreset.Service {
	t.Helper()
	return &pwreset.Service{
		Store:         st,
		Mailer:        m,
		PublicBaseURL: "http://pwreset.test.invalid",
		TokenTTL:      30 * time.Minute,
		Clock:         func() time.Time { return clock.UTC() },
	}
}

func TestParseTokenTTL(t *testing.T) {
	t.Parallel()
	d, err := pwreset.ParseTokenTTL("")
	if err != nil || d != pwreset.DefaultTokenTTL {
		t.Fatalf("empty: %v %v", d, err)
	}
	d, err = pwreset.ParseTokenTTL("1h")
	if err != nil || d != time.Hour {
		t.Fatalf("1h: %v %v", d, err)
	}
	if _, err := pwreset.ParseTokenTTL("1m"); err == nil {
		t.Fatal("expected too-short error")
	}
	if _, err := pwreset.ParseTokenTTL("not-a-duration"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestService_EnabledAndResetURL(t *testing.T) {
	t.Parallel()
	var s *pwreset.Service
	if s.Enabled() {
		t.Fatal("nil service must be disabled")
	}
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	if !svc.Enabled() {
		t.Fatal("expected enabled")
	}
	u := svc.ResetURL("abc")
	if u != "http://pwreset.test.invalid/oauth/reset-password?token=abc" {
		t.Fatalf("url=%q", u)
	}
	extra := url.Values{"client_id": {"cid"}, "state": {"s1"}, "token": {"ignore-me"}}
	u2 := svc.ResetURL("abc", extra)
	parsed, err := url.Parse(u2)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("token") != "abc" || parsed.Query().Get("client_id") != "cid" || parsed.Query().Get("state") != "s1" {
		t.Fatalf("extra query url=%q", u2)
	}
	if !strings.HasPrefix(parsed.RawQuery, "token=abc&") {
		t.Fatalf("token must be first query key: %q", parsed.RawQuery)
	}
}

func TestService_RequestUnknownAndKnown(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)

	if err := svc.Request(context.Background(), "not-an-email"); err == nil {
		t.Fatal("expected invalid email")
	}
	if err := svc.Request(context.Background(), "nobody@example.com"); err != nil {
		t.Fatal(err)
	}
	if len(rec.Messages) != 0 {
		t.Fatal("unknown email must not send")
	}

	email := "u-" + uuid.NewString()[:8] + "@example.com"
	if _, err := createuser.Run(context.Background(), st, email, "password123", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	msg, ok := rec.Last()
	if !ok || msg.To != email || !strings.Contains(msg.Body, "/oauth/reset-password?token=") {
		t.Fatalf("bad mail: %+v", msg)
	}

	// Second request invalidates prior unused tokens; prior raw token must fail Confirm.
	firstTok := extractToken(t, rec.Messages[0].Body)
	rec.Messages = nil
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	if len(rec.Messages) != 1 {
		t.Fatal("expected second mail")
	}
	if err := svc.Confirm(context.Background(), firstTok, "password456", "password456"); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("prior token must be invalid after re-request: %v", err)
	}
	secondTok := extractToken(t, rec.Messages[0].Body)
	if err := svc.Confirm(context.Background(), secondTok, "password456", "password456"); err != nil {
		t.Fatal(err)
	}
}

func TestService_ConcurrentRequestsLeaveLatestUsable(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	email := "race-" + uuid.NewString()[:8] + "@example.com"
	if _, err := createuser.Run(context.Background(), st, email, "password123", ""); err != nil {
		t.Fatal(err)
	}

	const n = 8
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			errCh <- svc.Request(context.Background(), email)
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	msgs := rec.Snapshot()
	if len(msgs) == 0 {
		t.Fatal("expected at least one email")
	}
	// At least one emailed token must still confirm (ReplaceUnused is atomic).
	var confirmed bool
	for _, msg := range msgs {
		tok := extractToken(t, msg.Body)
		if err := svc.Confirm(context.Background(), tok, "password456", "password456"); err == nil {
			confirmed = true
			break
		}
	}
	if !confirmed {
		t.Fatal("concurrent requests must leave at least one usable token")
	}
}

func TestService_RequestUnknownMintsToken(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	var mints atomic.Int32
	svc.GenerateToken = func() (string, string, error) {
		mints.Add(1)
		return "raw", tokenhash.Hash("raw"), nil
	}
	if err := svc.Request(context.Background(), "nobody@example.com"); err != nil {
		t.Fatal(err)
	}
	if mints.Load() != 1 {
		t.Fatalf("unknown email must mint/hash a dummy token, got %d", mints.Load())
	}
}

func TestService_RequestDeliveryAndStoreFailuresAck(t *testing.T) {
	t.Parallel()
	st := memory.New()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	email := "fail-" + uuid.NewString()[:8] + "@example.com"
	if _, err := createuser.Run(context.Background(), st, email, "password123", ""); err != nil {
		t.Fatal(err)
	}

	var logs []string
	failMail := &mailer.RecordingMailer{Err: errors.New("smtp down")}
	svcMail := newSvc(t, st, failMail, &now)
	svcMail.Log = func(format string, args ...any) {
		logs = append(logs, format)
	}
	if err := svcMail.Request(context.Background(), email); err != nil {
		t.Fatalf("mailer failure must still ack: %v", err)
	}
	if err := svcMail.Request(context.Background(), "unknown-"+uuid.NewString()[:8]+"@example.com"); err != nil {
		t.Fatalf("unknown must ack: %v", err)
	}
	if len(logs) == 0 {
		t.Fatal("expected server-side log on send failure")
	}

	logs = nil
	failStore := &failingResetCreateStore{Store: st, err: errors.New("create failed")}
	svcStore := newSvc(t, failStore, &mailer.RecordingMailer{}, &now)
	svcStore.Log = func(format string, args ...any) {
		logs = append(logs, format)
	}
	if err := svcStore.Request(context.Background(), email); err != nil {
		t.Fatalf("store failure must still ack: %v", err)
	}
	if len(logs) == 0 {
		t.Fatal("expected server-side log on store failure")
	}
}

func TestService_ConfirmHappyAndFailures(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	email := "c-" + uuid.NewString()[:8] + "@example.com"
	user, err := createuser.CreateParent(context.Background(), st, email, "password123", "", now)
	if err != nil {
		t.Fatal(err)
	}
	ses, _, err := createuser.IssueSession(context.Background(), st, user, now, createuser.SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	oauthTok := &store.OAuthToken{
		Kind: store.OAuthTokenKindAccess, Hash: tokenhash.Hash("oat"), Prefix: "dj_oat_xx",
		ClientID: "c", UserID: user.ID, TenantID: user.TenantID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(context.Background(), oauthTok); err != nil {
		t.Fatal(err)
	}

	if err := svc.Confirm(context.Background(), "", "password456", "password456"); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("empty token: %v", err)
	}
	if err := svc.Confirm(context.Background(), "x", "short", "short"); !errors.Is(err, pwreset.ErrPasswordTooShort) {
		t.Fatalf("short: %v", err)
	}
	if err := svc.Confirm(context.Background(), "x", "password456", "password789"); !errors.Is(err, pwreset.ErrPasswordMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	if err := svc.Confirm(context.Background(), "missing", "password456", "password456"); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("missing: %v", err)
	}

	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	tok := extractToken(t, rec.Messages[0].Body)

	now = now.Add(31 * time.Minute)
	if err := svc.Confirm(context.Background(), tok, "password456", "password456"); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("expired: %v", err)
	}
	now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rec.Messages = nil
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	tok = extractToken(t, rec.Messages[0].Body)
	if err := svc.Confirm(context.Background(), tok, "password456", "password456"); err != nil {
		t.Fatal(err)
	}
	got, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !password.VerifyOrDummy(got.PasswordHash, "password456") {
		t.Fatal("password not updated")
	}
	ses2, err := st.Sessions().GetByID(context.Background(), ses.ID)
	if err != nil || ses2.RevokedAt == nil {
		t.Fatalf("session not revoked: %v %+v", err, ses2)
	}
	o2, err := st.OAuthTokens().GetByID(context.Background(), oauthTok.ID)
	if err != nil || o2.RevokedAt == nil {
		t.Fatalf("oauth not revoked: %v %+v", err, o2)
	}
	if err := svc.Confirm(context.Background(), tok, "password789", "password789"); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("reuse: %v", err)
	}
}

func TestService_ConfirmPasswordFailReleasesToken(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	email := "rb-" + uuid.NewString()[:8] + "@example.com"
	user, err := createuser.CreateParent(context.Background(), st, email, "password123", "", now)
	if err != nil {
		t.Fatal(err)
	}
	ses, _, err := createuser.IssueSession(context.Background(), st, user, now, createuser.SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	tok := extractToken(t, rec.Messages[0].Body)

	before, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	st.ConfirmFailStep = "password"
	if err := svc.Confirm(context.Background(), tok, "password456", "password456"); err == nil {
		t.Fatal("expected confirm failure")
	}
	after, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.PasswordHash != before.PasswordHash || after.PasswordChangedAt != nil {
		t.Fatal("password must be unchanged after password-write failure")
	}
	ses2, err := st.Sessions().GetByID(context.Background(), ses.ID)
	if err != nil || ses2.RevokedAt != nil {
		t.Fatalf("session must remain active: %v %+v", err, ses2)
	}
	st.ConfirmFailStep = ""
	now = now.Add(time.Minute)
	if err := svc.Confirm(context.Background(), tok, "password456", "password456"); err != nil {
		t.Fatalf("token must remain usable after released claim: %v", err)
	}
	got, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !password.VerifyOrDummy(got.PasswordHash, "password456") {
		t.Fatal("retry confirm should update password")
	}
	if got.PasswordChangedAt == nil {
		t.Fatal("password_changed_at must be set")
	}
	if !got.RejectsCredentialIssuedAt(ses.CreatedAt) {
		t.Fatal("pre-change session rejected via password_changed_at")
	}
}

func TestService_ConfirmCleanupSkipStillRevokesViaPasswordChangedAt(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	email := "cleanup-" + uuid.NewString()[:8] + "@example.com"
	user, err := createuser.CreateParent(context.Background(), st, email, "password123", "", now)
	if err != nil {
		t.Fatal(err)
	}
	ses, _, err := createuser.IssueSession(context.Background(), st, user, now, createuser.SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	oauthTok := &store.OAuthToken{
		Kind: store.OAuthTokenKindAccess, Hash: "oa-" + uuid.NewString(), Prefix: "dj_oat_xx",
		ClientID: "c", UserID: user.ID, TenantID: user.TenantID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(context.Background(), oauthTok); err != nil {
		t.Fatal(err)
	}
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	tok := extractToken(t, rec.Messages[0].Body)

	st.ConfirmFailStep = "cleanup"
	now = now.Add(time.Minute)
	if err := svc.Confirm(context.Background(), tok, "password456", "password456"); err != nil {
		t.Fatal(err)
	}
	got, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !password.VerifyOrDummy(got.PasswordHash, "password456") {
		t.Fatal("password updated")
	}
	ses2, err := st.Sessions().GetByID(context.Background(), ses.ID)
	if err != nil || ses2.RevokedAt != nil {
		t.Fatalf("cleanup skipped leaves session unrevoked: %v %+v", err, ses2)
	}
	o2, err := st.OAuthTokens().GetByID(context.Background(), oauthTok.ID)
	if err != nil || o2.RevokedAt != nil {
		t.Fatalf("cleanup skipped leaves oauth unrevoked: %v %+v", err, o2)
	}
	if !got.RejectsCredentialIssuedAt(ses.CreatedAt) || !got.RejectsCredentialIssuedAt(oauthTok.CreatedAt) {
		t.Fatal("password_changed_at must invalidate pre-change credentials")
	}
}

func TestService_ConfirmConcurrentLoginRejected(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	email := "race-" + uuid.NewString()[:8] + "@example.com"
	user, err := createuser.CreateParent(context.Background(), st, email, "password123", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	tok := extractToken(t, rec.Messages[0].Body)

	// Simulate a login that races during confirm: session created just before At.
	confirmAt := now.Add(time.Minute)
	now = confirmAt
	concurrent, _, err := createuser.IssueSession(context.Background(), st, user, confirmAt.Add(-time.Second), createuser.SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Confirm(context.Background(), tok, "password456", "password456"); err != nil {
		t.Fatal(err)
	}
	got, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RejectsCredentialIssuedAt(concurrent.CreatedAt) {
		t.Fatal("concurrent pre-change session must be rejected")
	}
	post, _, err := createuser.IssueSession(context.Background(), st, user, confirmAt.Add(time.Second), createuser.SessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	if got.RejectsCredentialIssuedAt(post.CreatedAt) {
		t.Fatal("post-change session must remain valid")
	}
}

func TestService_ConfirmStaleResetTokenAfterPasswordChange(t *testing.T) {
	t.Parallel()
	st := memory.New()
	rec := &mailer.RecordingMailer{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := newSvc(t, st, rec, &now)
	email := "stale-" + uuid.NewString()[:8] + "@example.com"
	user, err := createuser.CreateParent(context.Background(), st, email, "password123", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	liveTok := extractToken(t, rec.Messages[0].Body)
	if err := svc.Confirm(context.Background(), liveTok, "password456", "password456"); err != nil {
		t.Fatal(err)
	}
	got, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil || got.PasswordChangedAt == nil {
		t.Fatalf("user: %v %+v", err, got)
	}
	rawStale := strings.Repeat("ab", 32)
	stale := &store.PasswordResetToken{
		UserID: user.ID, TenantID: user.TenantID, TokenHash: tokenhash.Hash(rawStale),
		ExpiresAt: got.PasswordChangedAt.Add(time.Hour),
		CreatedAt: got.PasswordChangedAt.Add(-time.Second),
	}
	if err := st.PasswordResets().Create(context.Background(), stale); err != nil {
		t.Fatal(err)
	}
	if err := svc.Confirm(context.Background(), rawStale, "password789", "password789"); !errors.Is(err, pwreset.ErrInvalidToken) {
		t.Fatalf("stale reset token: %v", err)
	}
	still, err := st.Users().GetByID(context.Background(), user.TenantID, user.ID)
	if err != nil || !password.VerifyOrDummy(still.PasswordHash, "password456") {
		t.Fatalf("password must stay at post-confirm value: %v", err)
	}
}

func TestService_Disabled(t *testing.T) {
	t.Parallel()
	svc := &pwreset.Service{}
	if err := svc.Request(context.Background(), "a@example.com"); !errors.Is(err, pwreset.ErrDisabled) {
		t.Fatalf("request: %v", err)
	}
	if err := svc.Confirm(context.Background(), "t", "password123", "password123"); !errors.Is(err, pwreset.ErrDisabled) {
		t.Fatalf("confirm: %v", err)
	}
}

func extractToken(t *testing.T, body string) string {
	t.Helper()
	const marker = "/oauth/reset-password?token="
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("no token in %q", body)
	}
	rest := body[i+len(marker):]
	end := strings.IndexAny(rest, " \r\n\t")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// failingResetCreateStore forces PasswordResets().Create to fail.
type failingResetCreateStore struct {
	store.Store
	err error
}

func (f *failingResetCreateStore) PasswordResets() store.PasswordResetStore {
	return failingResetCreate{inner: f.Store.PasswordResets(), err: f.err}
}

type failingResetCreate struct {
	inner store.PasswordResetStore
	err   error
}

func (f failingResetCreate) Create(context.Context, *store.PasswordResetToken) error {
	return f.err
}
func (f failingResetCreate) GetByHash(ctx context.Context, hash string) (*store.PasswordResetToken, error) {
	return f.inner.GetByHash(ctx, hash)
}
func (f failingResetCreate) MarkUsed(ctx context.Context, id string, at time.Time) error {
	return f.inner.MarkUsed(ctx, id, at)
}
func (f failingResetCreate) UnmarkUsed(ctx context.Context, id string) error {
	return f.inner.UnmarkUsed(ctx, id)
}
func (f failingResetCreate) InvalidateUnusedForUser(ctx context.Context, userID string, at time.Time, exceptID string) error {
	return f.inner.InvalidateUnusedForUser(ctx, userID, at, exceptID)
}
func (f failingResetCreate) ReplaceUnused(context.Context, *store.PasswordResetToken) error {
	return f.err
}
