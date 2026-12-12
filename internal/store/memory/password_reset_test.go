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

	// Password write fails after claim → token released, password unchanged.
	st.ConfirmFailStep = "password"
	err = st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: second.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "new-hash", At: now,
	})
	if err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("expected injected password failure: %v", err)
	}
	u2, err := st.Users().GetByID(ctx, ten.ID, user.ID)
	if err != nil || u2.PasswordHash != "old-hash" || u2.PasswordChangedAt != nil {
		t.Fatalf("password unchanged: %v %+v", err, u2)
	}
	live, err := st.PasswordResets().GetByHash(ctx, second.TokenHash)
	if err != nil || live.UsedAt != nil {
		t.Fatalf("token must remain usable: %v %+v", err, live)
	}

	// Unclaim failure after password fail → password unchanged, token stays used.
	st.ConfirmFailStep = "unclaim"
	err = st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: second.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "new-hash", At: now,
	})
	if err == nil || !strings.Contains(err.Error(), "unclaim") {
		t.Fatalf("expected injected unclaim failure: %v", err)
	}
	uBurn, err := st.Users().GetByID(ctx, ten.ID, user.ID)
	if err != nil || uBurn.PasswordHash != "old-hash" {
		t.Fatalf("password must stay old after unclaim fail: %v %+v", err, uBurn)
	}
	burned, err := st.PasswordResets().GetByHash(ctx, second.TokenHash)
	if err != nil || burned.UsedAt == nil {
		t.Fatalf("token stays claimed when unclaim fails: %v %+v", err, burned)
	}

	// Fresh token for successful confirm with cleanup skipped.
	third := &store.PasswordResetToken{
		UserID: user.ID, TenantID: ten.ID, TokenHash: "h3-" + uuid.NewString(),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(2 * time.Second),
	}
	if err := st.PasswordResets().Create(ctx, third); err != nil {
		t.Fatal(err)
	}
	st.ConfirmFailStep = "cleanup"
	confirmAt := now.Add(3 * time.Second)
	if err := st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: third.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "new-hash", At: confirmAt,
	}); err != nil {
		t.Fatal(err)
	}
	u3, err := st.Users().GetByID(ctx, ten.ID, user.ID)
	if err != nil || u3.PasswordHash != "new-hash" {
		t.Fatalf("password updated: %v %+v", err, u3)
	}
	if u3.PasswordChangedAt == nil || !u3.PasswordChangedAt.Equal(confirmAt) {
		t.Fatalf("password_changed_at: %+v", u3.PasswordChangedAt)
	}
	if !u3.RejectsCredentialIssuedAt(ses.CreatedAt) {
		t.Fatal("pre-change session must be rejected via password_changed_at")
	}
	if !u3.RejectsCredentialIssuedAt(ot.CreatedAt) {
		t.Fatal("pre-change oauth must be rejected via password_changed_at")
	}
	ses3, err := st.Sessions().GetByID(ctx, ses.ID)
	if err != nil || ses3.RevokedAt != nil {
		t.Fatalf("cleanup skipped: session should stay unrevoked: %v %+v", err, ses3)
	}
	ot2, err := st.OAuthTokens().GetByID(ctx, ot.ID)
	if err != nil || ot2.RevokedAt != nil {
		t.Fatalf("cleanup skipped: oauth should stay unrevoked: %v %+v", err, ot2)
	}
	// Sibling reset token created before change remains physically unused but
	// is invalid via password_changed_at (first was already used by ReplaceUnused).
	sibling := &store.PasswordResetToken{
		UserID: user.ID, TenantID: ten.ID, TokenHash: "h-sib-" + uuid.NewString(),
		ExpiresAt: now.Add(time.Hour), CreatedAt: now.Add(time.Second),
	}
	if err := st.PasswordResets().Create(ctx, sibling); err != nil {
		t.Fatal(err)
	}
	if !u3.RejectsCredentialIssuedAt(sibling.CreatedAt) {
		t.Fatal("reset token created before password_changed_at must be invalid")
	}

	st.ConfirmFailStep = ""
	fourth := &store.PasswordResetToken{
		UserID: user.ID, TenantID: ten.ID, TokenHash: "h4-" + uuid.NewString(),
		ExpiresAt: confirmAt.Add(time.Hour), CreatedAt: confirmAt.Add(time.Second),
	}
	if err := st.PasswordResets().Create(ctx, fourth); err != nil {
		t.Fatal(err)
	}
	sesNew := &store.Session{
		UserID: user.ID, TenantID: ten.ID, Hash: "ses2-" + uuid.NewString(),
		ExpiresAt: confirmAt.Add(time.Hour), CreatedAt: confirmAt.Add(time.Second),
	}
	if err := st.Sessions().Create(ctx, sesNew); err != nil {
		t.Fatal(err)
	}
	otNew := &store.OAuthToken{
		Kind: store.OAuthTokenKindAccess, Hash: "oa2-" + uuid.NewString(), Prefix: "dj_oat_yy",
		ClientID: "c", UserID: user.ID, TenantID: ten.ID,
		ExpiresAt: confirmAt.Add(time.Hour), CreatedAt: confirmAt.Add(time.Second),
	}
	if err := st.OAuthTokens().Create(ctx, otNew); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: fourth.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "newer-hash", At: confirmAt.Add(2 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	sesRev, err := st.Sessions().GetByID(ctx, sesNew.ID)
	if err != nil || sesRev.RevokedAt == nil {
		t.Fatalf("best-effort session revoke: %v %+v", err, sesRev)
	}
	otRev, err := st.OAuthTokens().GetByID(ctx, otNew.ID)
	if err != nil || otRev.RevokedAt == nil {
		t.Fatalf("best-effort oauth revoke: %v %+v", err, otRev)
	}
	if err := st.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID: fourth.ID, UserID: user.ID, TenantID: ten.ID,
		NewPasswordHash: "x", At: confirmAt.Add(3 * time.Second),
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
	if err := st.PasswordResets().UnmarkUsed(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.PasswordResets().UnmarkUsed(ctx, other.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("double unmark: %v", err)
	}
	if err := st.Users().UpdatePasswordHash(ctx, "missing", "missing", "x", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	if err := st.Sessions().RevokeAllForUser(ctx, "nobody", now); err != nil {
		t.Fatal(err)
	}
	if err := st.OAuthTokens().RevokeAllForUser(ctx, "nobody", now); err != nil {
		t.Fatal(err)
	}
}

func TestUserRejectsCredentialIssuedAt(t *testing.T) {
	t.Parallel()
	changed := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	u := &store.User{PasswordChangedAt: &changed}
	if !u.RejectsCredentialIssuedAt(changed.Add(-time.Second)) {
		t.Fatal("before")
	}
	if !u.RejectsCredentialIssuedAt(changed) {
		t.Fatal("equal")
	}
	if u.RejectsCredentialIssuedAt(changed.Add(time.Second)) {
		t.Fatal("after")
	}
	if (&store.User{}).RejectsCredentialIssuedAt(changed) {
		t.Fatal("nil cutoff")
	}
	if got := u.CredentialIssueTime(changed); !got.After(changed) {
		t.Fatalf("CredentialIssueTime must be after cutoff, got %v", got)
	}
	later := changed.Add(time.Second)
	if got := u.CredentialIssueTime(later); !got.Equal(later) {
		t.Fatalf("CredentialIssueTime later: got %v want %v", got, later)
	}
}
