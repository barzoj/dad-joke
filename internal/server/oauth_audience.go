package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tokenhash"
)

func checkOAuthAccessAudience(ctx context.Context, st store.Store, raw, expectedResource string, clock func() time.Time) error {
	if st == nil || raw == "" || expectedResource == "" {
		return fmt.Errorf("oauth access check misconfigured")
	}
	if !tokenhash.IsOAuthAccess(raw) {
		return fmt.Errorf("not an oauth access token")
	}
	tok, err := st.OAuthTokens().GetByHash(ctx, store.OAuthTokenKindAccess, tokenhash.Hash(raw))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("unknown oauth access token")
		}
		return err
	}
	now := clock().UTC()
	if tok.RevokedAt != nil || !tok.ExpiresAt.After(now) || !tokenhash.EqualHash(tok.Hash, raw) {
		return fmt.Errorf("oauth access token unusable")
	}
	got := strings.TrimRight(tok.Resource, "/")
	want := strings.TrimRight(expectedResource, "/")
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("oauth access token audience mismatch")
	}
	return nil
}
