package mongo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ConfirmPasswordReset atomically consumes a reset token, updates the password,
// invalidates other unused tokens, and revokes sessions + OAuth tokens.
// Uses a multi-document transaction when the deployment allows it; otherwise
// falls back to ordered writes with compensating rollback of THIS attempt only.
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

	if err := s.claimPasswordResetToken(ctx, c, at); err != nil {
		return err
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

func (s *Store) claimPasswordResetToken(ctx context.Context, c store.PasswordResetConfirm, at time.Time) error {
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

func (s *Store) confirmPasswordResetCompensating(ctx context.Context, c store.PasswordResetConfirm) error {
	at := c.At.UTC()

	// Claim first. Conflict/not-found means another writer won or token is gone —
	// do not roll anything back (that would undo the winner).
	if err := s.claimPasswordResetToken(ctx, c, at); err != nil {
		return err
	}

	user, err := s.Users().GetByID(ctx, c.TenantID, c.UserID)
	if err != nil {
		s.unclaimPasswordResetToken(ctx, c.TokenID)
		return err
	}
	oldHash := user.PasswordHash

	type idRef struct{ ID string }
	var toInvalidate []idRef
	cur, err := s.coll(collPasswordResets).Find(ctx, bson.D{
		{Key: "user_id", Value: c.UserID},
		{Key: "_id", Value: bson.D{{Key: "$ne", Value: c.TokenID}}},
		{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
	})
	if err != nil {
		s.unclaimPasswordResetToken(ctx, c.TokenID)
		return err
	}
	for cur.Next(ctx) {
		var d passwordResetDoc
		if err := cur.Decode(&d); err != nil {
			_ = cur.Close(ctx)
			s.unclaimPasswordResetToken(ctx, c.TokenID)
			return err
		}
		toInvalidate = append(toInvalidate, idRef{ID: d.ID})
	}
	if err := cur.Close(ctx); err != nil {
		s.unclaimPasswordResetToken(ctx, c.TokenID)
		return err
	}

	var sessions []idRef
	sesCur, err := s.coll(collSessions).Find(ctx, bson.D{
		{Key: "user_id", Value: c.UserID},
		{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
	})
	if err != nil {
		s.unclaimPasswordResetToken(ctx, c.TokenID)
		return err
	}
	for sesCur.Next(ctx) {
		var d sessionDoc
		if err := sesCur.Decode(&d); err != nil {
			_ = sesCur.Close(ctx)
			s.unclaimPasswordResetToken(ctx, c.TokenID)
			return err
		}
		sessions = append(sessions, idRef{ID: d.ID})
	}
	if err := sesCur.Close(ctx); err != nil {
		s.unclaimPasswordResetToken(ctx, c.TokenID)
		return err
	}

	var oauth []idRef
	oCur, err := s.coll(collOAuthTokens).Find(ctx, bson.D{
		{Key: "user_id", Value: c.UserID},
		{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
	})
	if err != nil {
		s.unclaimPasswordResetToken(ctx, c.TokenID)
		return err
	}
	for oCur.Next(ctx) {
		var d oauthTokenDoc
		if err := oCur.Decode(&d); err != nil {
			_ = oCur.Close(ctx)
			s.unclaimPasswordResetToken(ctx, c.TokenID)
			return err
		}
		oauth = append(oauth, idRef{ID: d.ID})
	}
	if err := oCur.Close(ctx); err != nil {
		s.unclaimPasswordResetToken(ctx, c.TokenID)
		return err
	}

	passwordUpdated := false
	invalidated := false
	sessionsRevoked := false
	oauthRevoked := false

	rollback := func() {
		if passwordUpdated {
			_ = s.Users().UpdatePasswordHash(ctx, c.TenantID, c.UserID, oldHash)
		}
		if invalidated {
			for _, t := range toInvalidate {
				_, _ = s.coll(collPasswordResets).UpdateOne(ctx,
					bson.D{{Key: "_id", Value: t.ID}},
					bson.D{{Key: "$unset", Value: bson.D{{Key: "used_at", Value: ""}}}},
				)
			}
		}
		if sessionsRevoked {
			for _, id := range sessions {
				_, _ = s.coll(collSessions).UpdateOne(ctx,
					bson.D{{Key: "_id", Value: id.ID}},
					bson.D{{Key: "$unset", Value: bson.D{{Key: "revoked_at", Value: ""}}}},
				)
			}
		}
		if oauthRevoked {
			for _, id := range oauth {
				_, _ = s.coll(collOAuthTokens).UpdateOne(ctx,
					bson.D{{Key: "_id", Value: id.ID}},
					bson.D{{Key: "$unset", Value: bson.D{{Key: "revoked_at", Value: ""}}}},
				)
			}
		}
		s.unclaimPasswordResetToken(ctx, c.TokenID)
	}

	if err := s.Users().UpdatePasswordHash(ctx, c.TenantID, c.UserID, c.NewPasswordHash); err != nil {
		rollback()
		return err
	}
	passwordUpdated = true

	if len(toInvalidate) > 0 {
		ids := make([]string, len(toInvalidate))
		for i, t := range toInvalidate {
			ids[i] = t.ID
		}
		_, err = s.coll(collPasswordResets).UpdateMany(ctx,
			bson.D{
				{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}},
				{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
			},
			bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at}}}},
		)
		if err != nil {
			rollback()
			return err
		}
		invalidated = true
	}

	if len(sessions) > 0 {
		ids := make([]string, len(sessions))
		for i, id := range sessions {
			ids[i] = id.ID
		}
		_, err = s.coll(collSessions).UpdateMany(ctx,
			bson.D{
				{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}},
				{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
			},
			bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at}}}},
		)
		if err != nil {
			rollback()
			return err
		}
		sessionsRevoked = true
	}

	if len(oauth) > 0 {
		ids := make([]string, len(oauth))
		for i, id := range oauth {
			ids[i] = id.ID
		}
		_, err = s.coll(collOAuthTokens).UpdateMany(ctx,
			bson.D{
				{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}},
				{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
			},
			bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at}}}},
		)
		if err != nil {
			rollback()
			return err
		}
		oauthRevoked = true
	}
	return nil
}

func (s *Store) unclaimPasswordResetToken(ctx context.Context, tokenID string) {
	_, _ = s.coll(collPasswordResets).UpdateOne(ctx,
		bson.D{{Key: "_id", Value: tokenID}},
		bson.D{{Key: "$unset", Value: bson.D{{Key: "used_at", Value: ""}}}},
	)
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
