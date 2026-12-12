package pwreset_test

import (
	"context"
	"errors"
	"strings"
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

	// Second request invalidates prior unused tokens.
	rec.Messages = nil
	if err := svc.Request(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	if len(rec.Messages) != 1 {
		t.Fatal("expected second mail")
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
