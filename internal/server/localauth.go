package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/barzoj/dad-joke/internal/authctx"
	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/password"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

const sessionCookieName = "dj_session"

// Register creates a tenant + user (argon2id) and returns a working session.
func (c *ControlAPI) Register(ctx context.Context, req controlapi.RegisterRequestObject) (controlapi.RegisterResponseObject, error) {
	reqID := uuid.NewString()
	if !c.AllowSignup {
		return controlapi.Register403JSONResponse{
			Code: "forbidden", Message: "signups are disabled", RequestId: reqID,
		}, nil
	}
	if req.Body == nil {
		return controlapi.Register400JSONResponse{
			Code: "bad_request", Message: "missing body", RequestId: reqID,
		}, nil
	}
	email := normalizeEmail(string(req.Body.Email))
	tenantName := ""
	if req.Body.TenantName != nil {
		tenantName = strings.TrimSpace(*req.Body.TenantName)
	}

	user, err := createuser.CreateParent(ctx, c.Store, email, req.Body.Password, tenantName, c.now())
	if err != nil {
		switch {
		case errors.Is(err, createuser.ErrInvalidEmail):
			return controlapi.Register400JSONResponse{
				Code: "bad_request", Message: createuser.ErrInvalidEmail.Error(), RequestId: reqID,
			}, nil
		case errors.Is(err, createuser.ErrPasswordTooShort):
			return controlapi.Register400JSONResponse{
				Code: "bad_request", Message: createuser.ErrPasswordTooShort.Error(), RequestId: reqID,
			}, nil
		case errors.Is(err, createuser.ErrTenantNameTaken):
			return controlapi.Register409JSONResponse{
				Code: "conflict", Message: createuser.ErrTenantNameTaken.Error(), RequestId: reqID,
			}, nil
		case errors.Is(err, createuser.ErrEmailTaken):
			return controlapi.Register409JSONResponse{
				Code: "conflict", Message: createuser.ErrEmailTaken.Error(), RequestId: reqID,
			}, nil
		case strings.Contains(err.Error(), "hash password"):
			return controlapi.Register500JSONResponse{
				Code: "internal_error", Message: "password hash failed", RequestId: reqID,
			}, nil
		default:
			return controlapi.Register503JSONResponse{
				Code: "unavailable", Message: "registration backend unavailable", RequestId: reqID,
			}, nil
		}
	}

	sess, raw, err := c.issueSession(ctx, user)
	if err != nil {
		createuser.RollbackParent(ctx, c.Store, user)
		return controlapi.Register500JSONResponse{
			Code: "internal_error", Message: "session create failed", RequestId: reqID,
		}, nil
	}
	body, err := toAuthSession(user, raw, sess.ExpiresAt)
	if err != nil {
		_ = c.Store.Sessions().Revoke(ctx, sess.ID, c.now())
		createuser.RollbackParent(ctx, c.Store, user)
		return controlapi.Register500JSONResponse{
			Code: "internal_error", Message: "session encode failed", RequestId: reqID,
		}, nil
	}
	return controlapi.Register201JSONResponse{
		Body: body,
		Headers: controlapi.Register201ResponseHeaders{
			SetCookie: c.sessionCookie(raw, sess.ExpiresAt),
		},
	}, nil
}

// Login authenticates email/password and returns a working session.
func (c *ControlAPI) Login(ctx context.Context, req controlapi.LoginRequestObject) (controlapi.LoginResponseObject, error) {
	reqID := uuid.NewString()
	if req.Body == nil {
		return controlapi.Login400JSONResponse{
			Code: "bad_request", Message: "missing body", RequestId: reqID,
		}, nil
	}
	email := normalizeEmail(string(req.Body.Email))
	ip := clientIPFromContext(ctx)

	ipKey := "loginfail:ip:" + ip
	emailKey := "loginfail:email:" + email
	if c.LoginFailures != nil {
		if retry, exceeded := c.LoginFailures.Exceeded(ipKey); exceeded {
			return loginTooMany(reqID, retry), nil
		}
		if email != "" {
			if retry, exceeded := c.LoginFailures.Exceeded(emailKey); exceeded {
				return loginTooMany(reqID, retry), nil
			}
		}
	}

	user, err := c.Store.Users().GetByEmail(ctx, email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// Store/infra blip: fail closed without burning login-failure budget.
		return controlapi.Login503JSONResponse{
			Code: "unavailable", Message: "authentication backend unavailable", RequestId: reqID,
		}, nil
	}

	hash := ""
	if user != nil {
		hash = user.PasswordHash
	}
	if !password.VerifyOrDummy(hash, req.Body.Password) {
		c.recordLoginFailure(ipKey, emailKey)
		if c.LoginFailures != nil {
			if retry, exceeded := c.LoginFailures.Exceeded(ipKey); exceeded {
				return loginTooMany(reqID, retry), nil
			}
			if email != "" {
				if retry, exceeded := c.LoginFailures.Exceeded(emailKey); exceeded {
					return loginTooMany(reqID, retry), nil
				}
			}
		}
		// Identical 401 for unknown email and wrong password (no enumeration).
		return controlapi.Login401JSONResponse{
			Code: "unauthorized", Message: "invalid email or password", RequestId: reqID,
		}, nil
	}

	// Re-load after verify so a concurrent password reset cannot leave a session
	// minted from the old hash with created_at after password_changed_at.
	fresh, err := c.Store.Users().GetByID(ctx, user.TenantID, user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return controlapi.Login401JSONResponse{
				Code: "unauthorized", Message: "invalid email or password", RequestId: reqID,
			}, nil
		}
		return controlapi.Login503JSONResponse{
			Code: "unavailable", Message: "authentication backend unavailable", RequestId: reqID,
		}, nil
	}
	if fresh.PasswordHash != hash {
		return controlapi.Login401JSONResponse{
			Code: "unauthorized", Message: "invalid email or password", RequestId: reqID,
		}, nil
	}
	user = fresh

	sess, raw, err := c.issueSession(ctx, user)
	if err != nil {
		return controlapi.Login500JSONResponse{
			Code: "internal_error", Message: "session create failed", RequestId: reqID,
		}, nil
	}
	// Post-mint re-check must fail closed: a lookup blip would otherwise leave a
	// credential that can outrun password_changed_at if confirm commits next.
	again, aerr := c.Store.Users().GetByID(ctx, user.TenantID, user.ID)
	if aerr != nil {
		_ = c.Store.Sessions().Revoke(ctx, sess.ID, c.now())
		if errors.Is(aerr, store.ErrNotFound) {
			return controlapi.Login401JSONResponse{
				Code: "unauthorized", Message: "invalid email or password", RequestId: reqID,
			}, nil
		}
		return controlapi.Login503JSONResponse{
			Code: "unavailable", Message: "authentication backend unavailable", RequestId: reqID,
		}, nil
	}
	if again.PasswordHash != hash {
		_ = c.Store.Sessions().Revoke(ctx, sess.ID, c.now())
		return controlapi.Login401JSONResponse{
			Code: "unauthorized", Message: "invalid email or password", RequestId: reqID,
		}, nil
	}
	body, err := toAuthSession(user, raw, sess.ExpiresAt)
	if err != nil {
		return controlapi.Login500JSONResponse{
			Code: "internal_error", Message: "session encode failed", RequestId: reqID,
		}, nil
	}
	return controlapi.Login200JSONResponse{
		Body: body,
		Headers: controlapi.Login200ResponseHeaders{
			SetCookie: c.sessionCookie(raw, sess.ExpiresAt),
		},
	}, nil
}

// Logout revokes the current user session (or OAuth access-token family).
func (c *ControlAPI) Logout(ctx context.Context, _ controlapi.LogoutRequestObject) (controlapi.LogoutResponseObject, error) {
	reqID := uuid.NewString()
	sid, err := authctx.SessionID(ctx)
	if err != nil {
		return controlapi.Logout401JSONResponse{
			Code: "unauthorized", Message: "session required", RequestId: reqID,
		}, nil
	}
	now := c.now()
	if err := c.Store.Sessions().Revoke(ctx, sid, now); err != nil && !errors.Is(err, store.ErrNotFound) {
		return controlapi.Logout500JSONResponse{
			Code: "internal_error", Message: "logout failed", RequestId: reqID,
		}, nil
	} else if errors.Is(err, store.ErrNotFound) {
		// OAuth access tokens reuse authctx.WithUser with the access-token id.
		if tok, terr := c.Store.OAuthTokens().GetByID(ctx, sid); terr == nil && tok != nil && tok.Kind == store.OAuthTokenKindAccess {
			if tok.RefreshTokenID != "" {
				_ = c.Store.OAuthTokens().RevokeFamily(ctx, tok.RefreshTokenID, now)
			} else {
				_ = c.Store.OAuthTokens().Revoke(ctx, tok.ID, now)
			}
		}
	}
	return controlapi.Logout204Response{
		Headers: controlapi.Logout204ResponseHeaders{
			SetCookie: c.clearSessionCookie(),
		},
	}, nil
}

// GetMe returns the authenticated user profile (session) or 401 for PAT-only.
func (c *ControlAPI) GetMe(ctx context.Context, _ controlapi.GetMeRequestObject) (controlapi.GetMeResponseObject, error) {
	reqID := uuid.NewString()
	tenantID, err := authctx.TenantID(ctx)
	if err != nil {
		return controlapi.GetMe401JSONResponse{
			Code: "unauthorized", Message: "missing auth context", RequestId: reqID,
		}, nil
	}
	userID, err := authctx.UserID(ctx)
	if err != nil {
		return controlapi.GetMe401JSONResponse{
			Code: "unauthorized", Message: "user session required", RequestId: reqID,
		}, nil
	}
	user, err := c.Store.Users().GetByID(ctx, tenantID, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return controlapi.GetMe401JSONResponse{
				Code: "unauthorized", Message: "user not found", RequestId: reqID,
			}, nil
		}
		return controlapi.GetMe503JSONResponse{
			Code: "unavailable", Message: "authentication backend unavailable", RequestId: reqID,
		}, nil
	}
	me, err := toUserMe(user)
	if err != nil {
		return controlapi.GetMe500JSONResponse{
			Code: "internal_error", Message: "user encode failed", RequestId: reqID,
		}, nil
	}
	return controlapi.GetMe200JSONResponse(me), nil
}

func (c *ControlAPI) issueSession(ctx context.Context, user *store.User) (*store.Session, string, error) {
	return createuser.IssueSession(ctx, c.Store, user, user.CredentialIssueTime(c.now()), createuser.SessionTTL)
}

func (c *ControlAPI) recordLoginFailure(keys ...string) {
	if c.LoginFailures == nil {
		return
	}
	for _, k := range keys {
		if k != "" && !strings.HasSuffix(k, ":") {
			c.LoginFailures.Record(k)
		}
	}
}

func (c *ControlAPI) sessionCookie(raw string, expires time.Time) string {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	parts := []string{
		sessionCookieName + "=" + raw,
		"Path=/",
		"HttpOnly",
		"SameSite=Lax",
		"Max-Age=" + strconv.Itoa(maxAge),
	}
	if c.CookieSecure {
		parts = append(parts, "Secure")
	}
	return strings.Join(parts, "; ")
}

func (c *ControlAPI) clearSessionCookie() string {
	parts := []string{
		sessionCookieName + "=",
		"Path=/",
		"HttpOnly",
		"SameSite=Lax",
		"Max-Age=0",
	}
	if c.CookieSecure {
		parts = append(parts, "Secure")
	}
	return strings.Join(parts, "; ")
}

func loginTooMany(reqID string, retry time.Duration) controlapi.Login429JSONResponse {
	secs := int(retry / time.Second)
	if secs < 1 {
		secs = 1
	}
	return controlapi.Login429JSONResponse{
		Body: controlapi.ErrorResponse{
			Code: "rate_limited", Message: "too many login attempts", RequestId: reqID,
		},
		Headers: controlapi.Login429ResponseHeaders{RetryAfter: strconv.Itoa(secs)},
	}
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func toUserMe(user *store.User) (controlapi.UserMe, error) {
	uid, err := uuid.Parse(user.ID)
	if err != nil {
		return controlapi.UserMe{}, fmt.Errorf("user id: %w", err)
	}
	tid, err := uuid.Parse(user.TenantID)
	if err != nil {
		return controlapi.UserMe{}, fmt.Errorf("tenant id: %w", err)
	}
	return controlapi.UserMe{
		Id:       uid,
		Email:    openapi_types.Email(user.Email),
		TenantId: tid,
	}, nil
}

func toAuthSession(user *store.User, raw string, expires time.Time) (controlapi.AuthSession, error) {
	me, err := toUserMe(user)
	if err != nil {
		return controlapi.AuthSession{}, err
	}
	return controlapi.AuthSession{
		AccessToken: raw,
		TokenType:   controlapi.Bearer,
		ExpiresAt:   expires,
		User:        me,
	}, nil
}

type ctxClientIPKey struct{}

func withClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, ctxClientIPKey{}, ip)
}

func clientIPFromContext(ctx context.Context) string {
	ip, _ := ctx.Value(ctxClientIPKey{}).(string)
	if ip == "" {
		return "unknown"
	}
	return ip
}

// injectClientIP is middleware that stashes RemoteAddr IP for login rate-limits.
func injectClientIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(withClientIP(r.Context(), clientIP(r))))
	})
}
