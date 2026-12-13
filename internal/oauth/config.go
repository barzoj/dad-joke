package oauth

import (
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/ratelimit"
	"github.com/barzoj/dad-joke/internal/store"
)

const (
	defaultScope = "mcp"
	authCodeTTL  = 5 * time.Minute
	// AccessTokenTTL is the opaque OAuth access-token lifetime (docs/CI pin).
	AccessTokenTTL = time.Hour
	// RefreshTokenTTL is the opaque OAuth refresh-token lifetime (docs/CI pin).
	RefreshTokenTTL          = 30 * 24 * time.Hour
	csrfCookieName           = "dj_oauth_csrf"
	csrfTTL                  = 30 * time.Minute
	maxRedirectURIsPerClient = 16
	maxClientNameLen         = 128
	maxRedirectURILen        = 2048
	maxScopeLen              = 64
)

// Unexported aliases keep existing call sites readable.
const (
	accessTokenTTL  = AccessTokenTTL
	refreshTokenTTL = RefreshTokenTTL
)

// Config configures the OAuth authorization server.
type Config struct {
	Store         store.Store
	PublicBaseURL string // absolute http(s) origin (scheme+host[+port]); empty disables OAuth
	CookieSecure  bool
	Clock         func() time.Time
	LoginFailures *ratelimit.Limiter
	// Registrations rate-limits POST /oauth/register and HTML signup per client IP.
	Registrations *ratelimit.Limiter
	// PasswordResetLimits rate-limits HTML forgot-password posts per client IP.
	PasswordResetLimits *ratelimit.Limiter
	// AllowSignup gates GET|POST /oauth/signup and the login-page signup link.
	AllowSignup bool
	Log         *log.Logger
	// CIMD configures Client ID Metadata Document fetch/cache. Zero value is
	// safe (https-only, no loopback). AllowLoopback is test-only.
	CIMD CIMDConfig
}

// NormalizePublicBaseURL validates and canonicalizes a public origin URL.
// Only scheme + host [+ port] are accepted (RFC 8414 issuer as origin); a
// non-empty path is rejected.
func NormalizePublicBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("oauth: PublicBaseURL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("oauth: PublicBaseURL must be http or https")
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("oauth: PublicBaseURL must be an absolute origin (scheme://host[:port])")
	}
	if path := strings.TrimRight(u.Path, "/"); path != "" {
		return "", fmt.Errorf("oauth: PublicBaseURL must be an origin only (no path); got %q", u.Path)
	}
	u.Path = ""
	u.RawPath = ""
	return u.String(), nil
}

func (c Config) clock() func() time.Time {
	if c.Clock != nil {
		return c.Clock
	}
	return time.Now
}
