package mongo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type passwordResetStore struct{ s *Store }

func (p passwordResetStore) Create(ctx context.Context, t *store.PasswordResetToken) error {
	if t == nil || t.UserID == "" || t.TenantID == "" || t.TokenHash == "" {
		return store.ErrInvalid
	}
	cp := *t
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	_, err := p.s.coll(collPasswordResets).InsertOne(ctx, passwordResetToDoc(&cp))
	if err != nil {
		return mapWriteError(err)
	}
	*t = cp
	return nil
}

func (p passwordResetStore) GetByHash(ctx context.Context, hash string) (*store.PasswordResetToken, error) {
	var d passwordResetDoc
	err := p.s.coll(collPasswordResets).FindOne(ctx, bson.D{{Key: "token_hash", Value: hash}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return passwordResetFromDoc(d), nil
}

func (p passwordResetStore) MarkUsed(ctx context.Context, id string, at time.Time) error {
	res, err := p.s.coll(collPasswordResets).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: id},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at.UTC()}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 1 {
		return nil
	}
	var d passwordResetDoc
	err = p.s.coll(collPasswordResets).FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	return store.ErrConflict
}

func (p passwordResetStore) UnmarkUsed(ctx context.Context, id string) error {
	res, err := p.s.coll(collPasswordResets).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: id},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: true}}},
		},
		bson.D{{Key: "$unset", Value: bson.D{{Key: "used_at", Value: ""}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 1 {
		return nil
	}
	var d passwordResetDoc
	err = p.s.coll(collPasswordResets).FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	return store.ErrConflict
}

func (p passwordResetStore) InvalidateUnusedForUser(ctx context.Context, userID string, at time.Time, exceptID string) error {
	if userID == "" {
		return store.ErrInvalid
	}
	filter := bson.D{
		{Key: "user_id", Value: userID},
		{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
	}
	if exceptID != "" {
		filter = append(filter, bson.E{Key: "_id", Value: bson.D{{Key: "$ne", Value: exceptID}}})
	}
	_, err := p.s.coll(collPasswordResets).UpdateMany(ctx, filter,
		bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at.UTC()}}}},
	)
	return err
}

func (p passwordResetStore) ReplaceUnused(ctx context.Context, t *store.PasswordResetToken) error {
	if t == nil || t.UserID == "" || t.TenantID == "" || t.TokenHash == "" {
		return store.ErrInvalid
	}
	cp, err := preparePasswordResetToken(t)
	if err != nil {
		return err
	}
	sess, err := p.s.client.StartSession()
	if err != nil {
		return err
	}
	defer sess.EndSession(ctx)

	_, err = sess.WithTransaction(ctx, func(sc context.Context) (any, error) {
		// Atomic: burn priors then insert.
		if err := p.InvalidateUnusedForUser(sc, cp.UserID, cp.CreatedAt, ""); err != nil {
			return nil, err
		}
		if _, err := p.s.coll(collPasswordResets).InsertOne(sc, passwordResetToDoc(&cp)); err != nil {
			return nil, mapWriteError(err)
		}
		return nil, nil
	})
	if err == nil {
		*t = cp
		return nil
	}
	if isTransactionUnsupported(err) {
		// Standalone: insert first so a failed insert leaves prior tokens usable,
		// then invalidate only strictly older tokens (avoids concurrent mutual-kill).
		return p.replaceUnusedOrdered(ctx, t, cp)
	}
	return err
}

func preparePasswordResetToken(t *store.PasswordResetToken) (store.PasswordResetToken, error) {
	if t == nil {
		return store.PasswordResetToken{}, store.ErrInvalid
	}
	cp := *t
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	} else {
		cp.CreatedAt = cp.CreatedAt.UTC()
	}
	return cp, nil
}

func (p passwordResetStore) replaceUnusedOrdered(ctx context.Context, t *store.PasswordResetToken, cp store.PasswordResetToken) error {
	_, err := p.s.coll(collPasswordResets).InsertOne(ctx, passwordResetToDoc(&cp))
	if err != nil {
		return mapWriteError(err)
	}
	// Only burn tokens with strictly earlier created_at. Same-millisecond peers
	// are left usable (no UUID/_id ordering): concurrent requests in one ms may
	// both work; the next later request invalidates them.
	if err := p.invalidateUnusedOlderThan(ctx, cp.UserID, cp.ID, cp.CreatedAt, cp.CreatedAt); err != nil {
		// New token is already stored; recovery is the next Request.
		return err
	}
	*t = cp
	return nil
}

// invalidateUnusedOlderThan marks unused tokens for userID with created_at
// strictly before createdAt (exceptID is also excluded). No _id tie-break:
// Mongo Date times are ms-precision and UUID order is not request order.
func (p passwordResetStore) invalidateUnusedOlderThan(ctx context.Context, userID, exceptID string, createdAt, at time.Time) error {
	if userID == "" || exceptID == "" {
		return store.ErrInvalid
	}
	createdAt = createdAt.UTC()
	at = at.UTC()
	_, err := p.s.coll(collPasswordResets).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: userID},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
			{Key: "_id", Value: bson.D{{Key: "$ne", Value: exceptID}}},
			{Key: "created_at", Value: bson.D{{Key: "$lt", Value: createdAt}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "used_at", Value: at}}}},
	)
	return err
}

// isTransactionUnsupported reports whether err means multi-document transactions
// are unavailable (standalone Mongo). Used by ReplaceUnused fallback.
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
