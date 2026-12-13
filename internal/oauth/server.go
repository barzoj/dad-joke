package oauth

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/pwreset"
	"github.com/barzoj/dad-joke/internal/ratelimit"
	"github.com/barzoj/dad-joke/internal/store"
)

// Server is the OAuth 2.1 authorization server + protected-resource metadata.
type Server struct {
	store         store.Store
	baseURL       string
	cookieSecure  bool
	clock         func() time.Time
	loginFailures *ratelimit.Limiter
	registrations *ratelimit.Limiter
	pwresetLimit  *ratelimit.Limiter
	allowSignup   bool
	pwreset       *pwreset.Service
	log           *log.Logger
	cimd          CIMDConfig
	cimdCache     *cimdCache
}

// New builds an OAuth server. An empty PublicBaseURL disables OAuth (Enabled=false).
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("oauth: Store is required")
	}
	base, err := NormalizePublicBaseURL(cfg.PublicBaseURL)
	if err != nil {
		return nil, err
	}
	logger := cfg.Log
	if logger == nil {
		logger = log.Default()
	}
	cimd := cfg.CIMD.withDefaults()
	clock := cfg.clock()
	return &Server{
		store:         cfg.Store,
		baseURL:       base,
		cookieSecure:  cfg.CookieSecure,
		clock:         clock,
		loginFailures: cfg.LoginFailures,
		registrations: cfg.Registrations,
		pwresetLimit:  cfg.PasswordResetLimits,
		allowSignup:   cfg.AllowSignup,
		log:           logger,
		cimd:          cimd,
		cimdCache:     newCIMDCache(cimd.CacheTTL, clock),
	}, nil
}

// Enabled reports whether OAuth endpoints are active.
func (s *Server) Enabled() bool {
	return s != nil && s.baseURL != ""
}

// PublicBaseURL returns the configured public base (empty when disabled).
func (s *Server) PublicBaseURL() string {
	if s == nil {
		return ""
	}
	return s.baseURL
}

// MCPResource returns the canonical MCP resource URI (base + "/mcp").
func (s *Server) MCPResource() string {
	if !s.Enabled() {
		return ""
	}
	return s.baseURL + "/mcp"
}

// ResourceMetadataURL is the RFC 9728 well-known URL for the MCP resource.
func (s *Server) ResourceMetadataURL() string {
	if !s.Enabled() {
		return ""
	}
	return s.baseURL + "/.well-known/oauth-protected-resource"
}

// Issuer returns the authorization server issuer (the public base URL).
func (s *Server) Issuer() string {
	return s.baseURL
}

// SetPasswordReset attaches the password-reset service (may be nil/disabled).
func (s *Server) SetPasswordReset(svc *pwreset.Service) {
	if s == nil {
		return
	}
	s.pwreset = svc
}

// Mount registers OAuth routes on mux. No-op when disabled.
func (s *Server) Mount(mux *http.ServeMux) {
	if !s.Enabled() {
		return
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.handleProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleAuthorizationServerMetadata)
	mux.HandleFunc("POST /oauth/register", s.handleRegister)
	mux.HandleFunc("GET /oauth/authorize", s.handleAuthorizeGet)
	mux.HandleFunc("POST /oauth/authorize", s.handleAuthorizePost)
	mux.HandleFunc("GET /oauth/signup", s.handleSignupGet)
	mux.HandleFunc("POST /oauth/signup", s.handleSignupPost)
	mux.HandleFunc("GET /oauth/forgot-password", s.handleForgotGet)
	mux.HandleFunc("POST /oauth/forgot-password", s.handleForgotPost)
	mux.HandleFunc("GET /oauth/reset-password", s.handleResetGet)
	mux.HandleFunc("POST /oauth/reset-password", s.handleResetPost)
	mux.HandleFunc("POST /oauth/token", s.handleToken)
}

func (s *Server) now() time.Time {
	return s.clock().UTC()
}

func (s *Server) abs(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return s.baseURL + path
}

func (s *Server) logf(format string, args ...any) {
	if s.log == nil {
		return
	}
	s.log.Printf(format, args...)
}
