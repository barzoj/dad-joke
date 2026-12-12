package oauth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

type registerRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
}

type registerResponse struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.registrations != nil {
		ipKey := "oauthdcr:ip:" + clientIP(r)
		if retry, ok := s.registrations.Allow(ipKey); !ok {
			writeOAuthErrorRetryAfter(w, retry, "temporarily_unavailable", "too many registration attempts")
			return
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "cannot read body")
		return
	}
	var req registerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris required")
		return
	}
	if len(req.RedirectURIs) > maxRedirectURIsPerClient {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "too many redirect_uris")
		return
	}
	for _, ru := range req.RedirectURIs {
		if utf8.RuneCountInString(ru) > maxRedirectURILen {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri too long")
			return
		}
		if err := validateRedirectURI(ru); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}

	authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if utf8.RuneCountInString(authMethod) > 64 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "token_endpoint_auth_method too long")
		return
	}
	if authMethod == "" {
		authMethod = "none"
	}
	if authMethod != "none" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "only token_endpoint_auth_method=none is supported")
		return
	}

	grantTypes := req.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code", "refresh_token"}
	}
	if len(grantTypes) > 8 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "too many grant_types")
		return
	}
	for _, g := range grantTypes {
		if utf8.RuneCountInString(g) > 64 || (g != "authorization_code" && g != "refresh_token") {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported grant_type")
			return
		}
	}
	responseTypes := req.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	if len(responseTypes) > 8 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "too many response_types")
		return
	}
	for _, rt := range responseTypes {
		if utf8.RuneCountInString(rt) > 64 || rt != "code" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported response_type")
			return
		}
	}

	if scope := strings.TrimSpace(req.Scope); scope != "" {
		if utf8.RuneCountInString(scope) > maxScopeLen {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "scope too long")
			return
		}
		for _, sc := range strings.Fields(scope) {
			if sc != defaultScope {
				writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported scope")
				return
			}
		}
	}

	name := strings.TrimSpace(req.ClientName)
	if utf8.RuneCountInString(name) > maxClientNameLen {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "client_name too long")
		return
	}
	if name == "" {
		name = "MCP client"
	}
	now := s.now()
	client := &store.OAuthClient{
		ID:                      uuid.NewString(),
		Name:                    name,
		RedirectURIs:            append([]string(nil), req.RedirectURIs...),
		GrantTypes:              append([]string(nil), grantTypes...),
		ResponseTypes:           append([]string(nil), responseTypes...),
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               now,
	}
	if err := s.store.OAuthClients().Create(r.Context(), client); err != nil {
		s.logf("oauth register: %v", err)
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "registration unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, registerResponse{
		ClientID:                client.ID,
		ClientName:              client.Name,
		RedirectURIs:            client.RedirectURIs,
		GrantTypes:              client.GrantTypes,
		ResponseTypes:           client.ResponseTypes,
		TokenEndpointAuthMethod: client.TokenEndpointAuthMethod,
		ClientIDIssuedAt:        now.Unix(),
	})
}

func validateRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
		return errInvalidRedirect
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		return errInvalidRedirect
	default:
		return errInvalidRedirect
	}
}

var errInvalidRedirect = errString("redirect_uri must be https or http loopback")

type errString string

func (e errString) Error() string { return string(e) }
