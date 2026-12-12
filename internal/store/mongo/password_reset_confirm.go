package mongo

import (
	"context"
	"errors"
	"strings"

	"github.com/barzoj/dad-joke/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ConfirmPasswordReset atomically consumes a reset token, updates the password,
// invalidates other unused tokens, and revokes sessions + OAuth tokens.
// Uses a multi-document transaction when the deployment allows it; otherwise
// falls back to ordered writes with compensating rollback.
func (s *Store) ConfirmPasswordReset(ctx context.Context, c store.PasswordResetConfirm) error {
	if c.TokenID == "" || c.UserID == "" || c.TenantID == "" || strings.TrimSpace(c.NewPasswordHash) == "" {
		return store.ErrInvalid
	}
	sess, err := s.client.StartSession()
	if err != nil {
		return err
	}
	defer sess.EndSession(ctx)

	_, err = sess.WithTransaction(ctx, func(sc context.Context) (any, error) {
		return nil, s.confirmPasswordResetOps(sc, c)
	})
	if err == nil {
		return nil
	}
	if isTransactionUnsupported(err) {
		return s.confirmPasswordResetCompensating(ctx, c)
	}
	return err
}

func (s *Store) confirmPasswordResetOps(ctx context.Context, c store.PasswordResetConfirm) error {
	at := c.At.UTC()

	res, err := s.coll(collPasswordResets).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: c.TokenID},
			{Key: "user_id", Value: c.UserID},
			{Key: "tenant_id", Value: c.TenantID},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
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

	ures, err := s.coll(collUsers).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: c.UserID},
			{Key: "tenant_id", Value: c.TenantID},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "password_hash", Value: c.NewPasswordHash}}}},
	)
	if err != nil {
		return err
	}
	if ures.MatchedCount == 0 {
		return store.ErrNotFound
	}

	_, err = s.coll(collPasswordResets).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: c.UserID},
			{Key: "_id", Value: bson.D{{Key: "$ne", Value: c.TokenID}}},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at}}}},
	)
	if err != nil {
		return err
	}

	_, err = s.coll(collSessions).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: c.UserID},
			{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at}}}},
	)
	if err != nil {
		return err
	}

	_, err = s.coll(collOAuthTokens).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: c.UserID},
			{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at}}}},
	)
	return err
}

func (s *Store) confirmPasswordResetCompensating(ctx context.Context, c store.PasswordResetConfirm) error {
	// Load current password so we can restore it if a later step fails.
	user, err := s.Users().GetByID(ctx, c.TenantID, c.UserID)
	if err != nil {
		return err
	}
	oldHash := user.PasswordHash

	// Track other tokens we invalidate so we can restore UsedAt.
	type tokRef struct {
		ID string
	}
	var invalidated []tokRef
	cur, err := s.coll(collPasswordResets).Find(ctx, bson.D{
		{Key: "user_id", Value: c.UserID},
		{Key: "_id", Value: bson.D{{Key: "$ne", Value: c.TokenID}}},
		{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
	})
	if err != nil {
		return err
	}
	for cur.Next(ctx) {
		var d passwordResetDoc
		if err := cur.Decode(&d); err != nil {
			_ = cur.Close(ctx)
			return err
		}
		invalidated = append(invalidated, tokRef{ID: d.ID})
	}
	if err := cur.Close(ctx); err != nil {
		return err
	}

	type idRef struct{ ID string }
	var revokedSessions []idRef
	sesCur, err := s.coll(collSessions).Find(ctx, bson.D{
		{Key: "user_id", Value: c.UserID},
		{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
	})
	if err != nil {
		return err
	}
	for sesCur.Next(ctx) {
		var d sessionDoc
		if err := sesCur.Decode(&d); err != nil {
			_ = sesCur.Close(ctx)
			return err
		}
		revokedSessions = append(revokedSessions, idRef{ID: d.ID})
	}
	if err := sesCur.Close(ctx); err != nil {
		return err
	}

	var revokedOAuth []idRef
	oCur, err := s.coll(collOAuthTokens).Find(ctx, bson.D{
		{Key: "user_id", Value: c.UserID},
		{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
	})
	if err != nil {
		return err
	}
	for oCur.Next(ctx) {
		var d oauthTokenDoc
		if err := oCur.Decode(&d); err != nil {
			_ = oCur.Close(ctx)
			return err
		}
		revokedOAuth = append(revokedOAuth, idRef{ID: d.ID})
	}
	if err := oCur.Close(ctx); err != nil {
		return err
	}

	rollback := func() {
		_ = s.Users().UpdatePasswordHash(ctx, c.TenantID, c.UserID, oldHash)
		_, _ = s.coll(collPasswordResets).UpdateOne(ctx,
			bson.D{{Key: "_id", Value: c.TokenID}},
			bson.D{{Key: "$unset", Value: bson.D{{Key: "used_at", Value: ""}}}},
		)
		for _, t := range invalidated {
			_, _ = s.coll(collPasswordResets).UpdateOne(ctx,
				bson.D{{Key: "_id", Value: t.ID}},
				bson.D{{Key: "$unset", Value: bson.D{{Key: "used_at", Value: ""}}}},
			)
		}
		for _, id := range revokedSessions {
			_, _ = s.coll(collSessions).UpdateOne(ctx,
				bson.D{{Key: "_id", Value: id.ID}},
				bson.D{{Key: "$unset", Value: bson.D{{Key: "revoked_at", Value: ""}}}},
			)
		}
		for _, id := range revokedOAuth {
			_, _ = s.coll(collOAuthTokens).UpdateOne(ctx,
				bson.D{{Key: "_id", Value: id.ID}},
				bson.D{{Key: "$unset", Value: bson.D{{Key: "revoked_at", Value: ""}}}},
			)
		}
	}

	if err := s.confirmPasswordResetOps(ctx, c); err != nil {
		rollback()
		return err
	}
	return nil
}

func isTransactionUnsupported(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "transaction numbers are only allowed") {
		return true
	}
	if strings.Contains(msg, "replica set") && strings.Contains(msg, "transaction") {
		return true
	}
	var cmdErr mongo.CommandError
	if errors.As(err, &cmdErr) && cmdErr.Code == 20 { // IllegalOperation on standalone
		return true
	}
	return false
}
