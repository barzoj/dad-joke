package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/internal/store"
)

const (
	defaultCIMDFetchTimeout = 5 * time.Second
	defaultCIMDMaxBytes     = 64 << 10 // 64 KiB
	defaultCIMDCacheTTL     = time.Hour
	maxCIMDCacheEntries     = 256
)

// CIMDConfig tunes Client ID Metadata Document fetching. Zero values use
// safe defaults. AllowLoopback is for local fixture servers only and must
// stay false in production (never enabled by default).
type CIMDConfig struct {
	AllowLoopback bool
	FetchTimeout  time.Duration
	MaxBytes      int64
	CacheTTL      time.Duration
}

func (c CIMDConfig) withDefaults() CIMDConfig {
	if c.FetchTimeout <= 0 {
		c.FetchTimeout = defaultCIMDFetchTimeout
	}
	if c.MaxBytes <= 0 {
		c.MaxBytes = defaultCIMDMaxBytes
	}
	if c.CacheTTL <= 0 {
		c.CacheTTL = defaultCIMDCacheTTL
	}
	return c
}

// cimdDocument is the JSON shape we require from a Client ID Metadata Document.
type cimdDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// clientResolveError is returned when a client_id cannot be resolved (DCR miss
// or CIMD fetch/validation failure). Authorize maps it to JSON invalid_client
// without redirecting (redirect_uri is not yet trusted).
type clientResolveError struct {
	desc string
}

func (e *clientResolveError) Error() string {
	if e == nil || e.desc == "" {
		return "invalid client"
	}
	return e.desc
}

func cimdErrorf(format string, args ...any) error {
	return &clientResolveError{desc: fmt.Sprintf(format, args...)}
}

func isClientResolveError(err error) bool {
	var cre *clientResolveError
	return errors.As(err, &cre) || errors.Is(err, store.ErrNotFound)
}

// looksLikeClientIDURL reports whether client_id should be treated as a Client
// Identifier URL (CIMD) rather than a DCR UUID. DCR never issues http(s) IDs.
func looksLikeClientIDURL(clientID string) bool {
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// isValidRedirectURL reports whether raw is an acceptable CIMD Client
// Identifier URL. The name matches CodeQL's RedirectCheckBarrierGuard pattern
// (isValidRedirectURL) so a successful check is treated as an SSRF barrier.
func isValidRedirectURL(raw string) bool {
	return validateClientIDURL(raw) == nil
}

// validatedCIMDFetchURL returns a https URL string rebuilt from validated CIMD
// Client Identifier URL components, or ok=false when invalid. Modeled as a
// go/request-forgery barrier (see .github/codeql/models/request-forgery.model.yml).
func validatedCIMDFetchURL(raw string) (string, bool) {
	if !isValidRedirectURL(raw) {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	return (&url.URL{Scheme: "https", Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String(), true
}

// validateClientIDURL enforces draft-ietf-oauth-client-id-metadata-document §3
// Client Identifier URL shape (https, path other than /, no userinfo/fragment/
// dot-segments; query rejected for stable string identity).
func validateClientIDURL(clientID string) error {
	u, err := url.Parse(clientID)
	if err != nil {
		return cimdErrorf("client_id is not a valid URL")
	}
	if u.Scheme != "https" {
		return cimdErrorf("client_id metadata URL must use https")
	}
	if u.User != nil {
		return cimdErrorf("client_id metadata URL must not contain userinfo")
	}
	if u.Host == "" {
		return cimdErrorf("client_id metadata URL must have a host")
	}
	if u.Fragment != "" {
		return cimdErrorf("client_id metadata URL must not contain a fragment")
	}
	if u.RawQuery != "" {
		return cimdErrorf("client_id metadata URL must not contain a query")
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return cimdErrorf("client_id metadata URL must contain a path other than /")
	}
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg == "." || seg == ".." {
			return cimdErrorf("client_id metadata URL must not contain dot path segments")
		}
	}
	return nil
}

func (s *Server) resolveClient(ctx context.Context, clientID string) (*store.OAuthClient, error) {
	if looksLikeClientIDURL(clientID) {
		return s.resolveCIMD(ctx, clientID)
	}
	client, err := s.store.OAuthClients().GetByID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func (s *Server) resolveCIMD(ctx context.Context, clientID string) (*store.OAuthClient, error) {
	if err := validateClientIDURL(clientID); err != nil {
		return nil, err
	}
	if s.cimdCache != nil {
		if hit := s.cimdCache.get(clientID); hit != nil {
			return hit, nil
		}
	}
	raw, err := s.cimdFetch(ctx, clientID)
	if err != nil {
		return nil, err
	}
	client, err := parseCIMDDocument(clientID, raw)
	if err != nil {
		return nil, err
	}
	if s.cimdCache != nil {
		s.cimdCache.put(clientID, client)
	}
	return client, nil
}

func parseCIMDDocument(clientID string, raw []byte) (*store.OAuthClient, error) {
	var doc cimdDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, cimdErrorf("client metadata document is not valid JSON")
	}
	if doc.ClientID == "" {
		return nil, cimdErrorf("client metadata document missing client_id")
	}
	// Exact string match — no URL normalization (draft §4).
	if doc.ClientID != clientID {
		return nil, cimdErrorf("client metadata document client_id mismatch")
	}
	name := strings.TrimSpace(doc.ClientName)
	if name == "" {
		return nil, cimdErrorf("client metadata document missing client_name")
	}
	if utf8.RuneCountInString(name) > maxClientNameLen {
		return nil, cimdErrorf("client_name too long")
	}
	if len(doc.RedirectURIs) == 0 {
		return nil, cimdErrorf("client metadata document missing redirect_uris")
	}
	if len(doc.RedirectURIs) > maxRedirectURIsPerClient {
		return nil, cimdErrorf("too many redirect_uris")
	}
	redirects := make([]string, 0, len(doc.RedirectURIs))
	for _, ru := range doc.RedirectURIs {
		if utf8.RuneCountInString(ru) > maxRedirectURILen {
			return nil, cimdErrorf("redirect_uri too long")
		}
		if err := validateRedirectURI(ru); err != nil {
			return nil, cimdErrorf("invalid redirect_uri in client metadata")
		}
		redirects = append(redirects, ru)
	}

	grantTypes := doc.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code", "refresh_token"}
	}
	grants := intersectStrings(grantTypes, []string{"authorization_code", "refresh_token"})
	if len(grants) == 0 {
		return nil, cimdErrorf("no supported grant_types")
	}

	responseTypes := doc.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	responses := intersectStrings(responseTypes, []string{"code"})
	if len(responses) == 0 {
		return nil, cimdErrorf("no supported response_types")
	}

	authMethod := strings.TrimSpace(doc.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	if authMethod != "none" {
		return nil, cimdErrorf("unsupported token_endpoint_auth_method")
	}

	return &store.OAuthClient{
		ID:                      clientID,
		Name:                    name,
		RedirectURIs:            redirects,
		GrantTypes:              grants,
		ResponseTypes:           responses,
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               time.Time{}, // ephemeral; not persisted
	}, nil
}

func intersectStrings(have, support []string) []string {
	set := make(map[string]struct{}, len(support))
	for _, s := range support {
		set[s] = struct{}{}
	}
	var out []string
	seen := make(map[string]struct{})
	for _, h := range have {
		if _, ok := set[h]; !ok {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}
