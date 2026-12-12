package mongo

import (
	"context"
	"errors"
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
	sess, err := p.s.client.StartSession()
	if err != nil {
		return err
	}
	defer sess.EndSession(ctx)

	_, err = sess.WithTransaction(ctx, func(sc context.Context) (any, error) {
		return nil, p.replaceUnusedOps(sc, t)
	})
	if err == nil {
		return nil
	}
	if isTransactionUnsupported(err) {
		// Ordered fallback: invalidate then create. Concurrent callers may both
		// succeed (two live tokens) but cannot mutually kill each other's inserts.
		return p.replaceUnusedOps(ctx, t)
	}
	return err
}

func (p passwordResetStore) replaceUnusedOps(ctx context.Context, t *store.PasswordResetToken) error {
	cp := *t
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	at := cp.CreatedAt.UTC()
	if err := p.InvalidateUnusedForUser(ctx, cp.UserID, at, ""); err != nil {
		return err
	}
	_, err := p.s.coll(collPasswordResets).InsertOne(ctx, passwordResetToDoc(&cp))
	if err != nil {
		return mapWriteError(err)
	}
	*t = cp
	return nil
}
