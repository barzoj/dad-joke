// Package pwreset implements tokenized password reset with pluggable email delivery.
package pwreset

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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
	ErrDisabled       = errors.New("password reset is disabled")
	ErrInvalidToken   = errors.New("invalid or expired reset token")
	ErrPasswordMismatch = errors.New("passwords do not match")
	ErrInvalidEmail   = createuser.ErrInvalidEmail
	ErrPasswordTooShort = createuser.ErrPasswordTooShort
)

// Service issues and consumes password-reset tokens.
type Service struct {
	Store         store.Store
	Mailer        mailer.Mailer
	PublicBaseURL string // absolute origin; required to build reset links
	TokenTTL      time.Duration
	Clock         func() time.Time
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

// ResetURL builds the HTML set-password URL for rawToken.
func (s *Service) ResetURL(rawToken string) string {
	base := strings.TrimRight(strings.TrimSpace(s.PublicBaseURL), "/")
	return base + "/oauth/reset-password?token=" + rawToken
}

// Request starts a reset for email. Response must not reveal whether email exists.
// When the email is registered, a single-use token is emailed.
func (s *Service) Request(ctx context.Context, email string) error {
	if !s.Enabled() {
		return ErrDisabled
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return ErrInvalidEmail
	}

	user, err := s.Store.Users().GetByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // identical success path
		}
		return fmt.Errorf("pwreset: lookup: %w", err)
	}

	raw, hash, err := generateToken()
	if err != nil {
		return err
	}
	now := s.now()
	if err := s.Store.PasswordResets().InvalidateUnusedForUser(ctx, user.ID, now); err != nil {
		return fmt.Errorf("pwreset: invalidate prior: %w", err)
	}
	tok := &store.PasswordResetToken{
		UserID:    user.ID,
		TenantID:  user.TenantID,
		TokenHash: hash,
		ExpiresAt: now.Add(s.ttl()),
		CreatedAt: now,
	}
	if err := s.Store.PasswordResets().Create(ctx, tok); err != nil {
		return fmt.Errorf("pwreset: store token: %w", err)
	}

	link := s.ResetURL(raw)
	subject := "Dad Joke password reset"
	body := "Use this link to set a new password. It expires soon and can be used once.\r\n\r\n" +
		link + "\r\n\r\nIf you did not request this, you can ignore this email.\r\n"
	if err := s.Mailer.Send(ctx, user.Email, subject, body); err != nil {
		return fmt.Errorf("pwreset: send: %w", err)
	}
	return nil
}

// Confirm validates token + new password, updates the hash, and revokes web
// sessions plus OAuth access/refresh tokens. PATs and agent tokens are unchanged.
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

	newHash, err := password.Hash(pass)
	if err != nil {
		return fmt.Errorf("pwreset: hash password: %w", err)
	}

	if err := s.Store.PasswordResets().MarkUsed(ctx, tok.ID, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return ErrInvalidToken
		}
		return fmt.Errorf("pwreset: mark used: %w", err)
	}

	if err := s.Store.Users().UpdatePasswordHash(ctx, user.TenantID, user.ID, newHash); err != nil {
		return fmt.Errorf("pwreset: update password: %w", err)
	}
	if err := s.Store.Sessions().RevokeAllForUser(ctx, user.ID, now); err != nil {
		return fmt.Errorf("pwreset: revoke sessions: %w", err)
	}
	if err := s.Store.OAuthTokens().RevokeAllForUser(ctx, user.ID, now); err != nil {
		return fmt.Errorf("pwreset: revoke oauth: %w", err)
	}
	// Invalidate any other outstanding reset tokens for this user.
	_ = s.Store.PasswordResets().InvalidateUnusedForUser(ctx, user.ID, now)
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
