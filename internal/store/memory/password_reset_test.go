package memory_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
	"github.com/google/uuid"
)

func TestReplaceUnusedAndConfirmPasswordReset(t *testing.T) {
	t.Parallel()
	st := memory.New()
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	ten := &store.Tenant{Name: "t-" + uuid.NewString()[:8], CreatedAt: now}
	if err := st.Tenants().Create(ctx, ten); err != nil {
		t.Fatal(err)
	}
	user := &store.User{
		TenantID: ten.ID, Email: "u-" + uuid.NewString()[:8] + "@example.com",
		PasswordHash: "old-hash", CreatedAt: now,
	}
	if err := st.Users().Create(ctx, user); err != nil {
		t.Fatal(err)
	}

	first := &store.PasswordResetToken{
		UserID: user.ID, TenantID: ten.ID, TokenHash: "h1-" + uuid.NewString(),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.PasswordResets().ReplaceUnused(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := &store.PasswordResetToken{
		UserID: user.ID, TenantID: ten.ID, TokenHash: "h2-" + uuid.NewString(),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(time.Second),
	}
	if err := st.PasswordResets().ReplaceUnused(ctx, second); err != nil {
		t.Fatal(err)
	}
	got1, err := st.PasswordResets().GetByHash(ctx, first.TokenHash)
	if err != nil || got1.UsedAt == nil {
		t.Fatalf("first should be invalidated: %v %+v", err, got1)
	}
	got2, err := st.PasswordResets().GetByHash(ctx, second.TokenHash)
	if err != nil || got2.UsedAt != nil {
		t.Fatalf("second should be live: %v %+v", err, got2)
	}

	ses := &store.Session{
		UserID: user.ID, TenantID: ten.ID, Hash: "ses-" + uuid.NewString(),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.Sessions().Create(ctx, ses); err != nil {
		t.Fatal(err)
	}
	ot := &store.OAuthToken{
		Kind: store.OAuthTokenKindAccess, Hash: "oa-" + uuid.NewString(), Prefix: "dj_oat_xx",
		ClientID: "c", UserID: user.ID, TenantID: ten.ID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(ctx, ot); err != nil {
		t.Fatal(err)
	}

	st.ConfirmFailStep = "oauth"
	err = st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: second.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "new-hash", At: now,
	})
	if err == nil || !strings.Contains(err.Error(), "oauth") {
		t.Fatalf("expected injected oauth failure: %v", err)
	}
	u2, err := st.Users().GetByID(ctx, ten.ID, user.ID)
	if err != nil || u2.PasswordHash != "old-hash" {
		t.Fatalf("password rolled back: %v %+v", err, u2)
	}
	live, err := st.PasswordResets().GetByHash(ctx, second.TokenHash)
	if err != nil || live.UsedAt != nil {
		t.Fatalf("token must remain usable: %v %+v", err, live)
	}
	ses2, err := st.Sessions().GetByID(ctx, ses.ID)
	if err != nil || ses2.RevokedAt != nil {
		t.Fatalf("session must remain active: %v %+v", err, ses2)
	}

	st.ConfirmFailStep = ""
	if err := st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: second.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "new-hash", At: now,
	}); err != nil {
		t.Fatal(err)
	}
	u3, err := st.Users().GetByID(ctx, ten.ID, user.ID)
	if err != nil || u3.PasswordHash != "new-hash" {
		t.Fatalf("password updated: %v %+v", err, u3)
	}
	ses3, err := st.Sessions().GetByID(ctx, ses.ID)
	if err != nil || ses3.RevokedAt == nil {
		t.Fatalf("session revoked: %v %+v", err, ses3)
	}
	ot2, err := st.OAuthTokens().GetByID(ctx, ot.ID)
	if err != nil || ot2.RevokedAt == nil {
		t.Fatalf("oauth revoked: %v %+v", err, ot2)
	}
	if err := st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: second.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "x", At: now,
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("reuse: %v", err)
	}
}

func TestReplaceUnusedValidation(t *testing.T) {
	t.Parallel()
	st := memory.New()
	if err := st.PasswordResets().ReplaceUnused(context.Background(), nil); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil: %v", err)
	}
	if err := st.ConfirmPasswordReset(context.Background(), store.PasswordResetConfirm{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty confirm: %v", err)
	}
}

func TestPasswordResetCRUDHelpers(t *testing.T) {
	t.Parallel()
	st := memory.New()
	ctx := context.Background()
	now := time.Now().UTC()
	tok := &store.PasswordResetToken{
		UserID: "u1", TenantID: "t1", TokenHash: "hash-" + uuid.NewString(),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.PasswordResets().Create(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if err := st.PasswordResets().InvalidateUnusedForUser(ctx, "u1", now, tok.ID); err != nil {
		t.Fatal(err)
	}
	other := &store.PasswordResetToken{
		UserID: "u1", TenantID: "t1", TokenHash: "hash2-" + uuid.NewString(),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.PasswordResets().Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := st.PasswordResets().MarkUsed(ctx, other.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := st.PasswordResets().MarkUsed(ctx, other.ID, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("reuse: %v", err)
	}
	if err := st.Users().UpdatePasswordHash(ctx, "missing", "missing", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	if err := st.Sessions().RevokeAllForUser(ctx, "nobody", now); err != nil {
		t.Fatal(err)
	}
	if err := st.OAuthTokens().RevokeAllForUser(ctx, "nobody", now); err != nil {
		t.Fatal(err)
	}
}
