// Package oauth implements Dad Joke as an OAuth 2.1 authorization server for
// remote MCP clients (RFC 8414 / 7591 / 8707 / 9207 / 9728 + PKCE, and
// Client ID Metadata Documents per draft-ietf-oauth-client-id-metadata-document).
//
// When PublicBaseURL is configured, the server exposes protected-resource and
// authorization-server metadata (including
// client_id_metadata_document_supported), dynamic client registration, CIMD
// URL client_ids (https fetch with SSRF guards + TTL cache), authorize +
// login/consent (Allow or Deny), optional HTML signup (ALLOW_SIGNUP), optional
// forgot/reset password HTML (when email delivery is configured), and token
// endpoints. Every authorization response redirect includes RFC 9207 iss equal
// to the configured issuer. Access tokens are opaque dj_oat_… credentials
// bound to the MCP resource audience. Bearer PAT / session auth on /mcp remains
// unchanged.
package oauth
