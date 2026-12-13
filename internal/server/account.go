package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tokenhash"
)

const (
	accountLoginPath  = "/account/login"
	accountTokensPath = "/account/tokens"
	accountRevokePath = "/account/tokens/revoke"

	accountCSRFCookie = "dj_account_csrf"
	accountCSRFTTL    = 30 * time.Minute

	// ApiKeyNameMaxLen is the max UTF-8 rune count for PAT / API key labels.
	ApiKeyNameMaxLen = 128
)

// MountAccountPages registers parent HTML account routes (login + PAT page).
func (c *ControlAPI) MountAccountPages(mux *http.ServeMux) {
	if c == nil || mux == nil {
		return
	}
	mux.HandleFunc("GET "+accountLoginPath, c.handleAccountLoginGet)
	mux.HandleFunc("POST "+accountLoginPath, c.handleAccountLoginPost)
	mux.HandleFunc("GET "+accountTokensPath, c.handleAccountTokensGet)
	mux.HandleFunc("POST "+accountTokensPath, c.handleAccountTokensCreate)
	mux.HandleFunc("POST "+accountRevokePath, c.handleAccountTokensRevoke)
}

func validateApiKeyName(name string) (string, string) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", "name is required"
	}
	if utf8.RuneCountInString(trimmed) > ApiKeyNameMaxLen {
		return "", "name is too long"
	}
	return trimmed, ""
}

func safeAccountNext(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return accountTokensPath
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return accountTokensPath
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, " \t\r\n\\") {
		return accountTokensPath
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host != "" || u.User != nil || u.Scheme != "" {
		return accountTokensPath
	}
	path := u.EscapedPath()
	if path != accountTokensPath && path != accountLoginPath {
		// Allow only known account paths (plus query is dropped).
		if !strings.HasPrefix(path, "/account/") {
			return accountTokensPath
		}
	}
	if path == accountLoginPath {
		return accountTokensPath
	}
	return path
}

func (c *ControlAPI) requireAccountSession(w http.ResponseWriter, r *http.Request) (*store.Session, *store.User, bool) {
	ses, user, err := c.loadAccountSession(r)
	if err != nil || ses == nil || user == nil {
		next := r.URL.RequestURI()
		if r.Method != http.MethodGet {
			next = accountTokensPath
		}
		http.Redirect(w, r, accountLoginPath+"?next="+url.QueryEscape(safeAccountNext(next)), http.StatusFound)
		return nil, nil, false
	}
	return ses, user, true
}

func (c *ControlAPI) loadAccountSession(r *http.Request) (*store.Session, *store.User, error) {
	raw, fromCookie := sessionOrBearer(r)
	if raw == "" {
		return nil, nil, store.ErrNotFound
	}
	// Account pages require a parent session — never a PAT or agent token.
	if !tokenhash.IsSession(raw) && !fromCookie {
		return nil, nil, store.ErrNotFound
	}
	if fromCookie && !tokenhash.IsSession(raw) {
		return nil, nil, store.ErrNotFound
	}
	hash := tokenhash.Hash(raw)
	ses, err := c.Store.Sessions().GetByHash(r.Context(), hash)
	if err != nil {
		return nil, nil, err
	}
	now := c.now()
	if ses == nil || !tokenhash.EqualHash(ses.Hash, raw) || !sessionUsable(ses, now) {
		return nil, nil, store.ErrNotFound
	}
	user, err := c.Store.Users().GetByID(r.Context(), ses.TenantID, ses.UserID)
	if err != nil {
		return nil, nil, err
	}
	if user.RejectsCredentialIssuedAt(ses.CreatedAt) {
		return nil, nil, store.ErrNotFound
	}
	return ses, user, nil
}

func (c *ControlAPI) withAccountAuth(r *http.Request, ses *store.Session) *http.Request {
	ctx := authctx.WithUser(r.Context(), ses.TenantID, ses.UserID, ses.ID)
	return r.WithContext(ctx)
}

func newAccountCSRF() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (c *ControlAPI) accountCSRFCookie(value string, expires time.Time) *http.Cookie {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	return &http.Cookie{ // #nosec G124 -- Secure gated by CookieSecure / local HTTP
		Name:     accountCSRFCookie,
		Value:    value,
		Path:     "/account",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   c.CookieSecure,
		Expires:  expires,
		MaxAge:   maxAge,
	}
}

func (c *ControlAPI) clearAccountCSRFCookie() *http.Cookie {
	return &http.Cookie{ // #nosec G124 -- Secure gated by CookieSecure / local HTTP
		Name:     accountCSRFCookie,
		Value:    "",
		Path:     "/account",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   c.CookieSecure,
		MaxAge:   -1,
	}
}

func (c *ControlAPI) checkAccountCSRF(r *http.Request) bool {
	ck, err := r.Cookie(accountCSRFCookie)
	if err != nil || ck == nil || ck.Value == "" {
		return false
	}
	form := r.FormValue("csrf")
	if form == "" || len(form) != len(ck.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(form), []byte(ck.Value)) == 1
}

func writeAccountCSRFError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "invalid_request",
		"error_description": "csrf mismatch",
	})
}

func (c *ControlAPI) httpSessionCookie(raw string, expires time.Time) *http.Cookie {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	return &http.Cookie{ // #nosec G124 -- Secure gated by CookieSecure / local HTTP
		Name:     sessionCookieName,
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   c.CookieSecure,
		Expires:  expires,
		MaxAge:   maxAge,
	}
}
