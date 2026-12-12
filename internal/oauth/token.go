package oauth

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tokenhash"
	"github.com/google/uuid"
)

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	grant := strings.TrimSpace(r.FormValue("grant_type"))
	switch grant {
	case "authorization_code":
		s.tokenAuthorizationCode(w, r)
	case "refresh_token":
		s.tokenRefresh(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

func (s *Server) tokenAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	rawCode := strings.TrimSpace(r.FormValue("code"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	verifier := strings.TrimSpace(r.FormValue("code_verifier"))
	resource := strings.TrimSpace(r.FormValue("resource"))

	if rawCode == "" || redirectURI == "" || clientID == "" || verifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing required parameters")
		return
	}
	client, err := s.store.OAuthClients().GetByID(r.Context(), clientID)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	if client.TokenEndpointAuthMethod != "none" && client.TokenEndpointAuthMethod != "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication required")
		return
	}

	code, err := s.store.OAuthAuthCodes().GetByHash(r.Context(), tokenhash.Hash(rawCode))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
		return
	}
	now := s.now()
	if code.UsedAt != nil || !code.ExpiresAt.After(now) {
		s.revokeIssuedRefresh(r, code)
		_ = s.store.OAuthAuthCodes().MarkUsed(r.Context(), code.ID, now, "")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code expired or already used")
		return
	}
	if code.ClientID != clientID || code.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code does not match client or redirect_uri")
		return
	}
	if code.CodeChallengeMethod != "S256" || !verifyPKCES256(verifier, code.CodeChallenge) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	wantResource := code.Resource
	if wantResource == "" {
		wantResource = s.MCPResource()
	}
	if resource != "" && !resourceEqual(resource, wantResource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource mismatch")
		return
	}
	user, err := s.store.Users().GetByID(r.Context(), code.TenantID, code.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
			return
		}
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "authentication unavailable")
		return
	}
	if user.RejectsCredentialIssuedAt(code.CreatedAt) {
		_ = s.store.OAuthAuthCodes().MarkUsed(r.Context(), code.ID, now, "")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
		return
	}

	// Pre-allocate refresh id and bind it atomically with MarkUsed so a concurrent
	// replay can always revoke the winning grant's family.
	refreshID := uuid.NewString()
	if err := s.store.OAuthAuthCodes().MarkUsed(r.Context(), code.ID, now, refreshID); err != nil {
		if errors.Is(err, store.ErrConflict) {
			if again, gerr := s.store.OAuthAuthCodes().GetByHash(r.Context(), tokenhash.Hash(rawCode)); gerr == nil {
				s.revokeIssuedRefresh(r, again)
			}
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code already used")
			return
		}
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "code consume failed")
		return
	}

	resp, err := s.issueTokenPair(r, clientID, code.UserID, code.TenantID, wantResource, code.Scope, "", refreshID)
	if err != nil {
		s.logf("oauth issue tokens: %v", err)
		_ = s.store.OAuthTokens().RevokeFamily(r.Context(), refreshID, now)
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "token issue failed")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) revokeIssuedRefresh(r *http.Request, code *store.OAuthAuthCode) {
	if code == nil || code.IssuedRefreshID == "" {
		return
	}
	_ = s.store.OAuthTokens().RevokeFamily(r.Context(), code.IssuedRefreshID, s.now())
}

func (s *Server) tokenRefresh(w http.ResponseWriter, r *http.Request) {
	rawRefresh := strings.TrimSpace(r.FormValue("refresh_token"))
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	resource := strings.TrimSpace(r.FormValue("resource"))
	if rawRefresh == "" || clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing required parameters")
		return
	}
	if !tokenhash.IsOAuthRefresh(rawRefresh) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return
	}
	if _, err := s.store.OAuthClients().GetByID(r.Context(), clientID); err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}
	old, err := s.store.OAuthTokens().GetByHash(r.Context(), store.OAuthTokenKindRefresh, tokenhash.Hash(rawRefresh))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return
	}
	now := s.now()
	if old.ClientID != clientID || !old.ExpiresAt.After(now) {
		_ = s.store.OAuthTokens().RevokeFamily(r.Context(), old.ID, now)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token revoked or expired")
		return
	}
	if old.RevokedAt != nil {
		// Reuse of a rotated refresh token: kill the whole rotation chain.
		_ = s.store.OAuthTokens().RevokeFamily(r.Context(), old.ID, now)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token revoked or expired")
		return
	}
	user, err := s.store.Users().GetByID(r.Context(), old.TenantID, old.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = s.store.OAuthTokens().RevokeFamily(r.Context(), old.ID, now)
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token revoked or expired")
			return
		}
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "authentication unavailable")
		return
	}
	if user.RejectsCredentialIssuedAt(old.CreatedAt) {
		_ = s.store.OAuthTokens().RevokeFamily(r.Context(), old.ID, now)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token revoked or expired")
		return
	}
	wantResource := old.Resource
	if resource != "" && !resourceEqual(resource, wantResource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource mismatch")
		return
	}
	// Atomic consume: only one concurrent refresh wins.
	if err := s.store.OAuthTokens().RevokeIfActive(r.Context(), old.ID, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token revoked or expired")
			return
		}
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "refresh revoke failed")
		return
	}
	_ = s.store.OAuthTokens().RevokeFamily(r.Context(), old.ID, now)

	resp, err := s.issueTokenPair(r, clientID, old.UserID, old.TenantID, wantResource, old.Scope, old.ID, "")
	if err != nil {
		s.logf("oauth refresh issue: %v", err)
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "token issue failed")
		return
	}
	// Keep the just-revoked refresh until the new grant's expiry so TTL cannot
	// erase reuse-detection evidence for that token. Only the immediate parent
	// is retained (not the whole ancestor chain) so hourly rotation cannot
	// grow unbounded tombstones or store round-trips.
	if old != nil {
		_ = s.store.OAuthTokens().RetainUntil(r.Context(), old.ID, now.Add(refreshTokenTTL))
	}
	writeJSON(w, http.StatusOK, resp)
}

// issueTokenPair creates refresh+access. refreshID, when non-empty, is the
// predetermined refresh document id (auth-code binding). parentRefreshID links
// rotation.
func (s *Server) issueTokenPair(r *http.Request, clientID, userID, tenantID, resource, scope, parentRefreshID, refreshID string) (*tokenResponse, error) {
	now := s.now()
	if scope == "" {
		scope = defaultScope
	}
	rawRefresh, refreshPrefix, refreshHash, err := tokenhash.GenerateOAuthRefresh()
	if err != nil {
		return nil, err
	}
	if refreshID == "" {
		refreshID = uuid.NewString()
	}
	refresh := &store.OAuthToken{
		ID:              refreshID,
		Kind:            store.OAuthTokenKindRefresh,
		Hash:            refreshHash,
		Prefix:          refreshPrefix,
		ClientID:        clientID,
		UserID:          userID,
		TenantID:        tenantID,
		Resource:        resource,
		Scope:           scope,
		ParentRefreshID: parentRefreshID,
		ExpiresAt:       now.Add(refreshTokenTTL),
		CreatedAt:       now,
	}
	if err := s.store.OAuthTokens().Create(r.Context(), refresh); err != nil {
		return nil, err
	}

	rawAccess, accessPrefix, accessHash, err := tokenhash.GenerateOAuthAccess()
	if err != nil {
		return nil, err
	}
	access := &store.OAuthToken{
		ID:             uuid.NewString(),
		Kind:           store.OAuthTokenKindAccess,
		Hash:           accessHash,
		Prefix:         accessPrefix,
		ClientID:       clientID,
		UserID:         userID,
		TenantID:       tenantID,
		Resource:       resource,
		Scope:          scope,
		RefreshTokenID: refresh.ID,
		ExpiresAt:      now.Add(accessTokenTTL),
		CreatedAt:      now,
	}
	if err := s.store.OAuthTokens().Create(r.Context(), access); err != nil {
		return nil, err
	}
	return &tokenResponse{
		AccessToken:  rawAccess,
		TokenType:    "Bearer",
		ExpiresIn:    int64(accessTokenTTL / time.Second),
		RefreshToken: rawRefresh,
		Scope:        scope,
	}, nil
}
