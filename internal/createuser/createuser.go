// Package createuser creates a tenant + email/password user (CLI / ops / HTTP register).
package createuser

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/password"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tokenhash"
)

const (
	// MinPasswordLen matches ControlAPI register / login validation.
	MinPasswordLen = 8
	// SessionTTL is the interactive user session lifetime.
	SessionTTL = 7 * 24 * time.Hour
)

// Sentinel errors for HTTP mapping (same messages as POST /v1/auth/register).
var (
	ErrInvalidEmail     = errors.New("email is required")
	ErrPasswordTooShort = errors.New("password too short")
	ErrEmailTaken       = errors.New("email already registered")
	ErrTenantNameTaken  = errors.New("tenant name already exists")
)

// Result is returned after a successful create-user.
type Result struct {
	TenantID string
	UserID   string
	Email    string
}

// Run creates a tenant and user with an argon2id password hash.
// Works even when HTTP ALLOW_SIGNUP is false.
func Run(ctx context.Context, s store.Store, email, pass, tenantName string) (*Result, error) {
	user, err := CreateParent(ctx, s, email, pass, tenantName, time.Now().UTC())
	if err != nil {
		if errors.Is(err, ErrEmailTaken) || errors.Is(err, ErrTenantNameTaken) {
			return nil, fmt.Errorf("createuser: %w", store.ErrConflict)
		}
		return nil, fmt.Errorf("createuser: %w", err)
	}
	return &Result{TenantID: user.TenantID, UserID: user.ID, Email: user.Email}, nil
}

// CreateParent atomically creates a tenant + parent user (argon2id).
// On email conflict the new tenant is deleted (no orphan). Callers that gate
// HTTP signup must check ALLOW_SIGNUP before calling.
func CreateParent(ctx context.Context, s store.Store, email, pass, tenantName string, now time.Time) (*store.User, error) {
	if s == nil {
		return nil, fmt.Errorf("store is required")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return nil, ErrInvalidEmail
	}
	if len(pass) < MinPasswordLen {
		return nil, ErrPasswordTooShort
	}
	name := strings.TrimSpace(tenantName)
	if name == "" {
		name = email
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	hash, err := password.Hash(pass)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	ten := &store.Tenant{Name: name, CreatedAt: now}
	if err := s.Tenants().Create(ctx, ten); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, ErrTenantNameTaken
		}
		return nil, fmt.Errorf("create tenant: %w", err)
	}

	user := &store.User{
		TenantID:     ten.ID,
		Email:        email,
		PasswordHash: hash,
		CreatedAt:    now,
	}
	if err := s.Users().Create(ctx, user); err != nil {
		_ = s.Tenants().Delete(ctx, ten.ID) // compensating rollback — no orphan tenant
		if errors.Is(err, store.ErrConflict) {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// RollbackParent deletes user then tenant after a failed post-create step
// (e.g. session issue) so the email can be registered again.
func RollbackParent(ctx context.Context, s store.Store, user *store.User) {
	if s == nil || user == nil {
		return
	}
	_ = s.Users().Delete(ctx, user.TenantID, user.ID)
	_ = s.Tenants().Delete(ctx, user.TenantID)
}

// IssueSession creates a revocable dj_ses_… session for user.
func IssueSession(ctx context.Context, s store.Store, user *store.User, now time.Time, ttl time.Duration) (*store.Session, string, error) {
	if s == nil || user == nil {
		return nil, "", fmt.Errorf("store and user are required")
	}
	if ttl <= 0 {
		ttl = SessionTTL
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	raw, hash, err := tokenhash.GenerateSession()
	if err != nil {
		return nil, "", err
	}
	ses := &store.Session{
		UserID:    user.ID,
		TenantID:  user.TenantID,
		Hash:      hash,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if err := s.Sessions().Create(ctx, ses); err != nil {
		return nil, "", err
	}
	return ses, raw, nil
}
