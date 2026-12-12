package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ConfirmPasswordReset claims the reset token, then writes password_hash and
// password_changed_at in one single-document user update. Session/OAuth
// revocation is implicit via password_changed_at at auth time; physical cleanup
// is best-effort. No multi-document transaction or compensating rollback.
func (s *Store) ConfirmPasswordReset(ctx context.Context, c store.PasswordResetConfirm) error {
	if c.TokenID == "" || c.UserID == "" || c.TenantID == "" || strings.TrimSpace(c.NewPasswordHash) == "" {
		return store.ErrInvalid
	}
	at := c.At.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}

	if err := s.claimPasswordResetToken(ctx, c, at); err != nil {
		return err
	}

	ures, err := s.coll(collUsers).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: c.UserID},
			{Key: "tenant_id", Value: c.TenantID},
		},
		bson.D{{Key: "$set", Value: bson.D{
			{Key: "password_hash", Value: c.NewPasswordHash},
			{Key: "password_changed_at", Value: at},
		}}},
	)
	if err != nil {
		if rerr := s.PasswordResets().UnmarkUsed(ctx, c.TokenID); rerr != nil {
			return fmt.Errorf("password update failed (%v); token release failed: %w", err, rerr)
		}
		return err
	}
	if ures.MatchedCount == 0 {
		if rerr := s.PasswordResets().UnmarkUsed(ctx, c.TokenID); rerr != nil {
			return fmt.Errorf("password update failed (%v); token release failed: %w", store.ErrNotFound, rerr)
		}
		return store.ErrNotFound
	}

	// Best-effort physical cleanup; correctness does not depend on these writes.
	_, _ = s.coll(collPasswordResets).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: c.UserID},
			{Key: "_id", Value: bson.D{{Key: "$ne", Value: c.TokenID}}},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at}}}},
	)
	_, _ = s.coll(collSessions).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: c.UserID},
			{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at}}}},
	)
	_, _ = s.coll(collOAuthTokens).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: c.UserID},
			{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at}}}},
	)
	return nil
}

func (s *Store) claimPasswordResetToken(ctx context.Context, c store.PasswordResetConfirm, at time.Time) error {
	res, err := s.coll(collPasswordResets).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: c.TokenID},
			{Key: "user_id", Value: c.UserID},
			{Key: "tenant_id", Value: c.TenantID},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
			{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: at}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 1 {
		return nil
	}
	var d passwordResetDoc
	err = s.coll(collPasswordResets).FindOne(ctx, bson.D{{Key: "_id", Value: c.TokenID}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	return store.ErrConflict
}
