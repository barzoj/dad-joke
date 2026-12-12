package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/store/memory"
)

func TestOAuthStores_CodeMarkUsedAndTokenFamily(t *testing.T) {
	t.Parallel()
	st := memory.New()
	ctx := context.Background()
	now := time.Now().UTC()

	client := &store.OAuthClient{
		ID: "c1", Name: "n", RedirectURIs: []string{"http://127.0.0.1/cb"},
		GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
		TokenEndpointAuthMethod: "none", CreatedAt: now,
	}
	if err := st.OAuthClients().Create(ctx, client); err != nil {
		t.Fatal(err)
	}
	got, err := st.OAuthClients().GetByID(ctx, "c1")
	if err != nil || got.Name != "n" {
		t.Fatalf("get client: %v %#v", err, got)
	}

	code := &store.OAuthAuthCode{
		Hash: "h1", ClientID: "c1", UserID: "u", TenantID: "t",
		RedirectURI: "http://127.0.0.1/cb", CodeChallenge: "ch", CodeChallengeMethod: "S256",
		Resource: "http://example/mcp", ExpiresAt: now.Add(time.Minute), CreatedAt: now,
	}
	if err := st.OAuthAuthCodes().Create(ctx, code); err != nil {
		t.Fatal(err)
	}
	if err := st.OAuthAuthCodes().MarkUsed(ctx, code.ID, now, "refresh-1"); err != nil {
		t.Fatal(err)
	}
	gotCode, err := st.OAuthAuthCodes().GetByHash(ctx, "h1")
	if err != nil || gotCode.IssuedRefreshID != "refresh-1" {
		t.Fatalf("issued refresh bind: %v %#v", err, gotCode)
	}
	if err := st.OAuthAuthCodes().MarkUsed(ctx, code.ID, now, "refresh-2"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second mark: %v", err)
	}

	refresh := &store.OAuthToken{
		Kind: store.OAuthTokenKindRefresh, Hash: "rh", Prefix: "dj_ort_xx",
		ClientID: "c1", UserID: "u", TenantID: "t", Resource: "http://example/mcp",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(ctx, refresh); err != nil {
		t.Fatal(err)
	}
	access := &store.OAuthToken{
		Kind: store.OAuthTokenKindAccess, Hash: "ah", Prefix: "dj_oat_xx",
		ClientID: "c1", UserID: "u", TenantID: "t", Resource: "http://example/mcp",
		RefreshTokenID: refresh.ID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(ctx, access); err != nil {
		t.Fatal(err)
	}
	child := &store.OAuthToken{
		Kind: store.OAuthTokenKindRefresh, Hash: "rh2", Prefix: "dj_ort_yy",
		ClientID: "c1", UserID: "u", TenantID: "t", Resource: "http://example/mcp",
		ParentRefreshID: refresh.ID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := st.OAuthTokens().Create(ctx, child); err != nil {
		t.Fatal(err)
	}
	if err := st.OAuthTokens().RevokeIfActive(ctx, refresh.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := st.OAuthTokens().RevokeIfActive(ctx, refresh.ID, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second RevokeIfActive: %v", err)
	}
	if err := st.OAuthTokens().RevokeFamily(ctx, refresh.ID, now); err != nil {
		t.Fatal(err)
	}
	a2, err := st.OAuthTokens().GetByID(ctx, access.ID)
	if err != nil || a2.RevokedAt == nil {
		t.Fatalf("access revoke: %v %#v", err, a2)
	}
	r2, err := st.OAuthTokens().GetByID(ctx, refresh.ID)
	if err != nil || r2.RevokedAt == nil {
		t.Fatalf("refresh revoke: %v %#v", err, r2)
	}
	c2, err := st.OAuthTokens().GetByID(ctx, child.ID)
	if err != nil || c2.RevokedAt == nil {
		t.Fatalf("child refresh revoke: %v %#v", err, c2)
	}

	later := now.Add(48 * time.Hour)
	if err := st.OAuthTokens().RetainUntil(ctx, refresh.ID, later); err != nil {
		t.Fatal(err)
	}
	r3, err := st.OAuthTokens().GetByID(ctx, refresh.ID)
	if err != nil || !r3.ExpiresAt.Equal(later) {
		t.Fatalf("retain until: %v %#v", err, r3)
	}
	if err := st.OAuthTokens().RetainUntil(ctx, refresh.ID, later.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	r4, err := st.OAuthTokens().GetByID(ctx, refresh.ID)
	if err != nil || !r4.ExpiresAt.Equal(later) {
		t.Fatalf("retain must not shorten: %v %#v", err, r4)
	}
}
