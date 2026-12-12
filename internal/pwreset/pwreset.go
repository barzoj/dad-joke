// Package pwreset implements tokenized password reset with pluggable email delivery.
package pwreset

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/password"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tokenhash"
)

const (
	// DefaultTokenTTL is used when Config.TokenTTL is zero.
	DefaultTokenTTL = 45 * time.Minute
	// MinTokenTTL / MaxTokenTTL bound operator-configured expiry.
	MinTokenTTL = 5 * time.Minute
	MaxTokenTTL = 24 * time.Hour
)

// Sentinel errors for HTTP mapping.
var (
	ErrDisabled         = errors.New("password reset is disabled")
	ErrInvalidToken     = errors.New("invalid or expired reset token")
	ErrPasswordMismatch = errors.New("passwords do not match")
	ErrInvalidEmail     = createuser.ErrInvalidEmail
	ErrPasswordTooShort = createuser.ErrPasswordTooShort
)

// Service issues and consumes password-reset tokens.
type Service struct {
	Store         store.Store
	Mailer        mailer.Mailer
	PublicBaseURL string // absolute origin; required to build reset links
	TokenTTL      time.Duration
	Clock         func() time.Time
	// Log receives operational failures that must not change the client response
	// (anti-enumeration). Optional.
	Log func(format string, args ...any)
	// GenerateToken overrides token minting (tests). Optional.
	GenerateToken func() (raw, hash string, err error)
}

// Enabled reports whether reset requests can be served.
func (s *Service) Enabled() bool {
	return s != nil && s.Store != nil && s.Mailer != nil && strings.TrimSpace(s.PublicBaseURL) != ""
}

func (s *Service) now() time.Time {
	if s.Clock != nil {
		return s.Clock().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) ttl() time.Duration {
	ttl := s.TokenTTL
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	if ttl < MinTokenTTL {
		ttl = MinTokenTTL
	}
	if ttl > MaxTokenTTL {
		ttl = MaxTokenTTL
	}
	return ttl
}

func (s *Service) logf(format string, args ...any) {
	if s != nil && s.Log != nil {
		s.Log(format, args...)
	}
}

func (s *Service) mintToken() (raw, hash string, err error) {
	if s.GenerateToken != nil {
		return s.GenerateToken()
	}
	return generateToken()
}

// ResetURL builds the HTML set-password URL for rawToken.
// Optional extra query values (already validated by the caller, e.g. pending
// OAuth authorize params) are appended after token; "token" in extra is ignored.
// token is always the first query key so long authorize fields cannot push it
// past SMTP line-length truncations.
func (s *Service) ResetURL(rawToken string, extra ...url.Values) string {
	base := strings.TrimRight(strings.TrimSpace(s.PublicBaseURL), "/")
	link := base + "/oauth/reset-password?token=" + url.QueryEscape(rawToken)
	if len(extra) == 0 || len(extra[0]) == 0 {
		return link
	}
	eq := url.Values{}
	for k, vs := range extra[0] {
		if k == "token" {
			continue
		}
		for _, v := range vs {
			eq.Add(k, v)
		}
	}
	if enc := eq.Encode(); enc != "" {
		link += "&" + enc
	}
	return link
}

// Request starts a reset for email. Response must not reveal whether email exists
// or whether delivery/store succeeded after a valid email shape.
// When the email is registered, a single-use token is emailed.
// Optional extraQuery (validated authorize params) is threaded into the reset link.
func (s *Service) Request(ctx context.Context, email string, extraQuery ...url.Values) error {
	if !s.Enabled() {
		return ErrDisabled
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return ErrInvalidEmail
	}

	// Always mint (hash) a token so unknown-email timing matches the known path.
	raw, hash, err := s.mintToken()
	if err != nil {
		s.logf("pwreset: mint token: %v", err)
		return nil
	}

	user, err := s.Store.Users().GetByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // identical success path (dummy work already done)
		}
		s.logf("pwreset: lookup: %v", err)
		return nil
	}

	now := s.now()
	tok := &store.PasswordResetToken{
		UserID:    user.ID,
		TenantID:  user.TenantID,
		TokenHash: hash,
		ExpiresAt: now.Add(s.ttl()),
		CreatedAt: now,
	}
	// Atomic invalidate-prior + create avoids concurrent requests killing each other's tokens.
	if err := s.Store.PasswordResets().ReplaceUnused(ctx, tok); err != nil {
		s.logf("pwreset: store token: %v", err)
		return nil
	}

	var extra url.Values
	if len(extraQuery) > 0 {
		extra = extraQuery[0]
	}
	link := s.ResetURL(raw, extra)
	subject := "Dad Joke password reset"
	body := "Use this link to set a new password. It expires soon and can be used once.\r\n\r\n" +
		link + "\r\n\r\nIf you did not request this, you can ignore this email.\r\n"
	if err := s.Mailer.Send(ctx, user.Email, subject, body); err != nil {
		s.logf("pwreset: send: %v", err)
		return nil
	}
	return nil
}

// Confirm validates token + new password and commits via Store.ConfirmPasswordReset.
// The password hash and password_changed_at are written in one user-document
// update; sessions and OAuth tokens issued at or before that instant are
// rejected at auth time (PATs and agent tokens unchanged). Physical session/OAuth
// cleanup is best-effort. Password hashing runs before any durable consume so a
// hash failure leaves the token usable.
func (s *Service) Confirm(ctx context.Context, rawToken, pass, confirm string) error {
	if !s.Enabled() {
		return ErrDisabled
	}
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return ErrInvalidToken
	}
	if pass != confirm {
		return ErrPasswordMismatch
	}
	if len(pass) < createuser.MinPasswordLen {
		return ErrPasswordTooShort
	}

	hash := tokenhash.Hash(rawToken)
	tok, err := s.Store.PasswordResets().GetByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidToken
		}
		return fmt.Errorf("pwreset: load token: %w", err)
	}
	now := s.now()
	if tok.UsedAt != nil || !now.Before(tok.ExpiresAt) {
		return ErrInvalidToken
	}

	user, err := s.Store.Users().GetByID(ctx, tok.TenantID, tok.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidToken
		}
		return fmt.Errorf("pwreset: load user: %w", err)
	}
	// Tokens minted at or before a prior password change are dead (atomic with
	// that change); physical invalidate of siblings is best-effort only.
	if user.RejectsCredentialIssuedAt(tok.CreatedAt) {
		return ErrInvalidToken
	}

	newHash, err := password.Hash(pass)
	if err != nil {
		return fmt.Errorf("pwreset: hash password: %w", err)
	}

	// Stamp password_changed_at at commit time (after hashing) so the cutoff is
	// as late as possible relative to concurrent logins.
	at := s.now()
	err = s.Store.ConfirmPasswordReset(ctx, store.PasswordResetConfirm{
		TokenID:         tok.ID,
		UserID:          user.ID,
		TenantID:        user.TenantID,
		NewPasswordHash: newHash,
		At:              at,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
			return ErrInvalidToken
		}
		return fmt.Errorf("pwreset: confirm: %w", err)
	}
	return nil
}

func generateToken() (raw, hash string, err error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("pwreset: rand: %w", err)
	}
	raw = hex.EncodeToString(buf[:])
	return raw, tokenhash.Hash(raw), nil
}

// ParseTokenTTL parses a duration env value (e.g. "45m", "1h"). Empty → default.
func ParseTokenTTL(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultTokenTTL, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("pwreset: token TTL: %w", err)
	}
	if d < MinTokenTTL || d > MaxTokenTTL {
		return 0, fmt.Errorf("pwreset: token TTL must be between %s and %s", MinTokenTTL, MaxTokenTTL)
	}
	return d, nil
}
