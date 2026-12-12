package server

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/barzoj/dad-joke/gen/go/controlapi"
	"github.com/barzoj/dad-joke/internal/pwreset"
	"github.com/google/uuid"
)

// RequestPasswordReset starts a tokenized reset email (anti-enumeration).
func (c *ControlAPI) RequestPasswordReset(ctx context.Context, req controlapi.RequestPasswordResetRequestObject) (controlapi.RequestPasswordResetResponseObject, error) {
	reqID := uuid.NewString()
	if c.PasswordReset == nil || !c.PasswordReset.Enabled() {
		return controlapi.RequestPasswordReset403JSONResponse{
			Code: "forbidden", Message: "password reset is disabled", RequestId: reqID,
		}, nil
	}
	if req.Body == nil {
		return controlapi.RequestPasswordReset400JSONResponse{
			Code: "bad_request", Message: "missing body", RequestId: reqID,
		}, nil
	}

	ip := clientIPFromContext(ctx)
	ipKey := "pwreset:ip:" + ip
	if c.PasswordResets != nil {
		if retry, ok := c.PasswordResets.Allow(ipKey); !ok {
			return passwordResetTooMany(reqID, retry), nil
		}
	}

	email := normalizeEmail(string(req.Body.Email))
	err := c.PasswordReset.Request(ctx, email)
	if err != nil {
		switch {
		case errors.Is(err, pwreset.ErrInvalidEmail):
			return controlapi.RequestPasswordReset400JSONResponse{
				Code: "bad_request", Message: pwreset.ErrInvalidEmail.Error(), RequestId: reqID,
			}, nil
		case errors.Is(err, pwreset.ErrDisabled):
			return controlapi.RequestPasswordReset403JSONResponse{
				Code: "forbidden", Message: "password reset is disabled", RequestId: reqID,
			}, nil
		default:
			return controlapi.RequestPasswordReset503JSONResponse{
				Code: "unavailable", Message: "password reset unavailable", RequestId: reqID,
			}, nil
		}
	}
	return controlapi.RequestPasswordReset200JSONResponse{Ok: controlapi.True}, nil
}

// ConfirmPasswordReset sets a new password from a single-use token.
func (c *ControlAPI) ConfirmPasswordReset(ctx context.Context, req controlapi.ConfirmPasswordResetRequestObject) (controlapi.ConfirmPasswordResetResponseObject, error) {
	reqID := uuid.NewString()
	if c.PasswordReset == nil || !c.PasswordReset.Enabled() {
		return controlapi.ConfirmPasswordReset403JSONResponse{
			Code: "forbidden", Message: "password reset is disabled", RequestId: reqID,
		}, nil
	}
	if req.Body == nil {
		return controlapi.ConfirmPasswordReset400JSONResponse{
			Code: "bad_request", Message: "missing body", RequestId: reqID,
		}, nil
	}

	err := c.PasswordReset.Confirm(ctx, req.Body.Token, req.Body.Password, req.Body.PasswordConfirm)
	if err != nil {
		switch {
		case errors.Is(err, pwreset.ErrInvalidToken):
			return controlapi.ConfirmPasswordReset400JSONResponse{
				Code: "bad_request", Message: pwreset.ErrInvalidToken.Error(), RequestId: reqID,
			}, nil
		case errors.Is(err, pwreset.ErrPasswordMismatch):
			return controlapi.ConfirmPasswordReset400JSONResponse{
				Code: "bad_request", Message: pwreset.ErrPasswordMismatch.Error(), RequestId: reqID,
			}, nil
		case errors.Is(err, pwreset.ErrPasswordTooShort):
			return controlapi.ConfirmPasswordReset400JSONResponse{
				Code: "bad_request", Message: pwreset.ErrPasswordTooShort.Error(), RequestId: reqID,
			}, nil
		case errors.Is(err, pwreset.ErrDisabled):
			return controlapi.ConfirmPasswordReset403JSONResponse{
				Code: "forbidden", Message: "password reset is disabled", RequestId: reqID,
			}, nil
		default:
			return controlapi.ConfirmPasswordReset503JSONResponse{
				Code: "unavailable", Message: "password reset unavailable", RequestId: reqID,
			}, nil
		}
	}
	return controlapi.ConfirmPasswordReset204Response{}, nil
}

func passwordResetTooMany(reqID string, retry time.Duration) controlapi.RequestPasswordReset429JSONResponse {
	secs := int(retry / time.Second)
	if secs < 1 {
		secs = 1
	}
	return controlapi.RequestPasswordReset429JSONResponse{
		Body: controlapi.ErrorResponse{
			Code: "rate_limited", Message: "too many reset requests", RequestId: reqID,
		},
		Headers: controlapi.RequestPasswordReset429ResponseHeaders{RetryAfter: strconv.Itoa(secs)},
	}
}
