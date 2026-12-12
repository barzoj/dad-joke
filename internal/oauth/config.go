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
	defaultScope           = "mcp"
	authCodeTTL            = 5 * time.Minute
	accessTokenTTL         = time.Hour
	refreshTokenTTL        = 30 * 24 * time.Hour
	csrfCookieName         = "dj_oauth_csrf"
	csrfTTL                = 30 * time.Minute
	maxRedirectURIsPerClient = 16
)

// Config configures the OAuth authorization server.
type Config struct {
	Store         store.Store
	PublicBaseURL string // absolute http(s) base, no trailing slash; empty disables OAuth
	CookieSecure  bool
	Clock         func() time.Time
	LoginFailures *ratelimit.Limiter
	Log           *log.Logger
}

// NormalizePublicBaseURL validates and canonicalizes a public base URL.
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
		return "", fmt.Errorf("oauth: PublicBaseURL must be an absolute origin (optional path)")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

func (c Config) clock() func() time.Time {
	if c.Clock != nil {
		return c.Clock
	}
	return time.Now
}
