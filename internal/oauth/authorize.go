package oauth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/password"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tokenhash"
)

type authorizeParams struct {
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	Scope               string
}

func (s *Server) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	p, client, errResp := s.loadAuthorizeParams(r, r.URL.Query())
	if errResp != nil {
		s.writeAuthorizeError(w, r, errResp)
		return
	}
	csrf, err := newCSRF()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "csrf failed")
		return
	}
	http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
	s.renderLogin(w, loginViewFromParams(client, p, csrf, "", s.allowSignup, s.passwordResetEnabled()))
}

func (s *Server) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	if !s.checkCSRF(r) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "csrf mismatch")
		return
	}

	p, client, errResp := s.loadAuthorizeParams(r, r.Form)
	if errResp != nil {
		s.writeAuthorizeError(w, r, errResp)
		return
	}

	// Deny consent: trusted redirect with access_denied (RFC 6749) + iss (RFC 9207).
	if strings.EqualFold(strings.TrimSpace(r.FormValue("decision")), "deny") {
		http.SetCookie(w, s.clearCSRFCookie())
		s.writeAuthorizeError(w, r, &authorizeError{
			status:      http.StatusFound,
			code:        "access_denied",
			desc:        "the resource owner denied the request",
			redirectURI: p.RedirectURI,
			state:       p.State,
		})
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	pass := r.FormValue("password")
	ip := clientIP(r)
	ipKey := "oauthloginfail:ip:" + ip
	emailKey := "oauthloginfail:email:" + email
	if s.loginFailures != nil {
		if _, exceeded := s.loginFailures.Exceeded(ipKey); exceeded {
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			s.renderLogin(w, loginViewFromParams(client, p, csrf, "too many login attempts", s.allowSignup, s.passwordResetEnabled()))
			return
		}
		if email != "" {
			if _, exceeded := s.loginFailures.Exceeded(emailKey); exceeded {
				csrf, _ := newCSRF()
				http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
				s.renderLogin(w, loginViewFromParams(client, p, csrf, "too many login attempts", s.allowSignup, s.passwordResetEnabled()))
				return
			}
		}
	}

	user, err := s.store.Users().GetByEmail(r.Context(), email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "authentication unavailable")
		return
	}
	hash := ""
	if user != nil {
		hash = user.PasswordHash
	}
	if !password.VerifyOrDummy(hash, pass) {
		if s.loginFailures != nil {
			s.loginFailures.Record(ipKey)
			if email != "" {
				s.loginFailures.Record(emailKey)
			}
		}
		csrf, _ := newCSRF()
		http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
		s.renderLogin(w, loginViewFromParams(client, p, csrf, "invalid email or password", s.allowSignup, s.passwordResetEnabled()))
		return
	}

	// Re-load after verify so a concurrent password reset cannot issue an auth
	// code from the old hash with created_at after password_changed_at.
	fresh, err := s.store.Users().GetByID(r.Context(), user.TenantID, user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			s.renderLogin(w, loginViewFromParams(client, p, csrf, "invalid email or password", s.allowSignup, s.passwordResetEnabled()))
			return
		}
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "authentication unavailable")
		return
	}
	if fresh.PasswordHash != hash {
		csrf, _ := newCSRF()
		http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
		s.renderLogin(w, loginViewFromParams(client, p, csrf, "invalid email or password", s.allowSignup, s.passwordResetEnabled()))
		return
	}
	user = fresh

	s.issueAuthCodeAndRedirect(w, r, client, p, user, hash)
}

// issueAuthCodeAndRedirect stores a one-time auth code and 302s to the trusted redirect_uri.
// verifiedHash is the password hash that passed VerifyOrDummy; if a concurrent
// reset changed it after Create, the code is burned and the login fails closed.
func (s *Server) issueAuthCodeAndRedirect(w http.ResponseWriter, r *http.Request, client *store.OAuthClient, p authorizeParams, user *store.User, verifiedHash string) {
	rawCode, codeHash, err := tokenhash.GenerateAuthCode()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "code issue failed")
		return
	}
	now := user.CredentialIssueTime(s.now())
	scope := p.Scope
	if scope == "" {
		scope = defaultScope
	}
	code := &store.OAuthAuthCode{
		Hash:                codeHash,
		ClientID:            p.ClientID,
		UserID:              user.ID,
		TenantID:            user.TenantID,
		RedirectURI:         p.RedirectURI,
		CodeChallenge:       p.CodeChallenge,
		CodeChallengeMethod: p.CodeChallengeMethod,
		Resource:            p.Resource,
		Scope:               scope,
		ExpiresAt:           now.Add(authCodeTTL),
		CreatedAt:           now,
	}
	if err := s.store.OAuthAuthCodes().Create(r.Context(), code); err != nil {
		s.logf("oauth auth code: %v", err)
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "code store failed")
		return
	}
	again, aerr := s.store.Users().GetByID(r.Context(), user.TenantID, user.ID)
	if aerr != nil {
		_ = s.store.OAuthAuthCodes().MarkUsed(r.Context(), code.ID, now, "")
		if errors.Is(aerr, store.ErrNotFound) {
			csrf, _ := newCSRF()
			http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
			s.renderLogin(w, loginViewFromParams(client, p, csrf, "invalid email or password", s.allowSignup, s.passwordResetEnabled()))
			return
		}
		writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "authentication unavailable")
		return
	}
	if again.PasswordHash != verifiedHash {
		_ = s.store.OAuthAuthCodes().MarkUsed(r.Context(), code.ID, now, "")
		csrf, _ := newCSRF()
		http.SetCookie(w, s.csrfCookie(csrf, s.now().Add(csrfTTL)))
		s.renderLogin(w, loginViewFromParams(client, p, csrf, "invalid email or password", s.allowSignup, s.passwordResetEnabled()))
		return
	}

	trusted, ok := matchRedirectURI(client, p.RedirectURI)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri mismatch")
		return
	}
	http.SetCookie(w, s.clearCSRFCookie())
	s.redirectWithQuery(w, r, trusted, map[string]string{
		"code":  rawCode,
		"state": p.State,
	})
}

type authorizeError struct {
	status      int
	code        string
	desc        string
	redirectURI string // when set and trusted, redirect with error=
	state       string
}

func (s *Server) writeAuthorizeError(w http.ResponseWriter, r *http.Request, e *authorizeError) {
	if e.redirectURI != "" {
		q := map[string]string{"error": e.code}
		if e.desc != "" {
			q["error_description"] = e.desc
		}
		if e.state != "" {
			q["state"] = e.state
		}
		if s.redirectWithQuery(w, r, e.redirectURI, q) {
			return
		}
	}
	writeOAuthError(w, e.status, e.code, e.desc)
}

// redirectWithQuery sends a 302 to baseURI (must already be an exact registered
// client redirect_uri) with the given query parameters plus RFC 9207 iss set to
// the configured issuer (overwriting any pre-existing iss on the redirect_uri).
// Returns false if baseURI is not a valid absolute URL.
func (s *Server) redirectWithQuery(w http.ResponseWriter, r *http.Request, baseURI string, params map[string]string) bool {
	ru, err := url.Parse(baseURI)
	if err != nil || ru.Scheme == "" || ru.Host == "" {
		return false
	}
	q := ru.Query()
	for k, v := range params {
		if v == "" {
			continue
		}
		q.Set(k, v)
	}
	// Always last so authorization responses cannot omit or spoof iss.
	q.Set("iss", s.Issuer())
	ru.RawQuery = q.Encode()
	// Location is derived from an exact-matched registered redirect_uri.
	http.Redirect(w, r, ru.String(), http.StatusFound) // #nosec G710 -- allowlisted redirect_uri
	return true
}

func (s *Server) loadAuthorizeParams(r *http.Request, values interface {
	Get(string) string
}) (authorizeParams, *store.OAuthClient, *authorizeError) {
	p := authorizeParams{
		ClientID:            strings.TrimSpace(values.Get("client_id")),
		RedirectURI:         strings.TrimSpace(values.Get("redirect_uri")),
		State:               values.Get("state"),
		CodeChallenge:       strings.TrimSpace(values.Get("code_challenge")),
		CodeChallengeMethod: strings.TrimSpace(values.Get("code_challenge_method")),
		Resource:            strings.TrimSpace(values.Get("resource")),
		Scope:               strings.TrimSpace(values.Get("scope")),
	}
	if rt := values.Get("response_type"); rt != "" && rt != "code" {
		return p, nil, &authorizeError{status: http.StatusBadRequest, code: "unsupported_response_type", desc: "response_type must be code"}
	}
	if p.ClientID == "" {
		return p, nil, &authorizeError{status: http.StatusBadRequest, code: "invalid_request", desc: "client_id required"}
	}
	client, err := s.resolveClient(r.Context(), p.ClientID)
	if err != nil {
		if isClientResolveError(err) {
			desc := "unknown client_id"
			var cre *clientResolveError
			if errors.As(err, &cre) && cre.desc != "" {
				desc = cre.desc
			}
			// Never redirect: redirect_uri is not trusted until the client
			// (DCR or CIMD) is resolved and the URI exact-matches.
			return p, nil, &authorizeError{status: http.StatusBadRequest, code: "invalid_client", desc: desc}
		}
		return p, nil, &authorizeError{status: http.StatusServiceUnavailable, code: "server_error", desc: "client lookup failed"}
	}
	trustedRedirect, ok := matchRedirectURI(client, p.RedirectURI)
	if p.RedirectURI == "" || !ok {
		// Do not redirect to an untrusted URI.
		return p, nil, &authorizeError{status: http.StatusBadRequest, code: "invalid_request", desc: "redirect_uri mismatch"}
	}
	// Prefer the registered string so redirects are not data-dependent on raw input.
	p.RedirectURI = trustedRedirect
	if p.CodeChallenge == "" || p.CodeChallengeMethod != "S256" {
		return p, nil, &authorizeError{
			status: http.StatusBadRequest, code: "invalid_request", desc: "PKCE S256 required",
			redirectURI: trustedRedirect, state: p.State,
		}
	}
	wantResource := s.MCPResource()
	if p.Resource == "" {
		p.Resource = wantResource
	}
	if !resourceEqual(p.Resource, wantResource) {
		return p, nil, &authorizeError{
			status: http.StatusBadRequest, code: "invalid_target", desc: "resource must be the MCP endpoint",
			redirectURI: trustedRedirect, state: p.State,
		}
	}
	p.Resource = wantResource
	if p.Scope != "" {
		for _, sc := range strings.Fields(p.Scope) {
			if sc != defaultScope {
				return p, nil, &authorizeError{
					status: http.StatusBadRequest, code: "invalid_scope", desc: "unsupported scope",
					redirectURI: trustedRedirect, state: p.State,
				}
			}
		}
	}
	return p, client, nil
}

// matchRedirectURI returns the registered redirect URI string when uri exactly
// matches a client registration entry (OAuth exact-match, no open redirect).
func matchRedirectURI(c *store.OAuthClient, uri string) (string, bool) {
	for _, u := range c.RedirectURIs {
		if u == uri {
			return u, true
		}
	}
	return "", false
}

func resourceEqual(a, b string) bool {
	na := strings.TrimRight(a, "/")
	nb := strings.TrimRight(b, "/")
	return strings.EqualFold(na, nb)
}

func redirectHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Host
}

func newCSRF() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *Server) csrfCookie(value string, expires time.Time) *http.Cookie {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	// Secure follows CookieSecure (false only for local HTTP installs).
	return &http.Cookie{ // #nosec G124 -- Secure gated by CookieSecure / local HTTP
		Name:     csrfCookieName,
		Value:    value,
		Path:     "/oauth",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cookieSecure,
		Expires:  expires,
		MaxAge:   maxAge,
	}
}

func (s *Server) clearCSRFCookie() *http.Cookie {
	return &http.Cookie{ // #nosec G124 -- Secure gated by CookieSecure / local HTTP
		Name:     csrfCookieName,
		Value:    "",
		Path:     "/oauth",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cookieSecure,
		MaxAge:   -1,
	}
}

func (s *Server) checkCSRF(r *http.Request) bool {
	c, err := r.Cookie(csrfCookieName)
	if err != nil || c == nil || c.Value == "" {
		return false
	}
	form := r.FormValue("csrf")
	if form == "" || len(form) != len(c.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(form), []byte(c.Value)) == 1
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
