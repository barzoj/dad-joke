package oauth

import (
	"encoding/json"
	"net/http"
)

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body := map[string]any{
		"resource":                 s.MCPResource(),
		"authorization_servers":    []string{s.Issuer()},
		"scopes_supported":         []string{defaultScope},
		"bearer_methods_supported": []string{"header"},
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body := map[string]any{
		"issuer":                                 s.Issuer(),
		"authorization_endpoint":                 s.abs("/oauth/authorize"),
		"token_endpoint":                         s.abs("/oauth/token"),
		"registration_endpoint":                  s.abs("/oauth/register"),
		"response_types_supported":               []string{"code"},
		"grant_types_supported":                  []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":       []string{"S256"},
		"token_endpoint_auth_methods_supported":  []string{"none"},
		"scopes_supported":                       []string{defaultScope},
		"resource_indicator_parameter_supported": true,
		// RFC 9207: every authorization response redirect includes iss.
		"authorization_response_iss_parameter_supported": true,
		// MCP / draft-ietf-oauth-client-id-metadata-document: HTTPS URL client_ids.
		"client_id_metadata_document_supported": true,
	}
	writeJSON(w, http.StatusOK, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
