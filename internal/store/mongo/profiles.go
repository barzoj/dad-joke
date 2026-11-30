package mongo

import (
	"context"
	"errors"
	"strings"

	"github.com/barzoj/dad-joke/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type profileStore struct{ s *Store }

func (p profileStore) Upsert(ctx context.Context, prof *store.Profile) error {
	if prof == nil || strings.TrimSpace(prof.ID) == "" {
		return store.ErrInvalid
	}
	cp := *prof
	cp.ID = strings.TrimSpace(prof.ID)

	var existing profileDoc
	err := p.s.coll(collProfiles).FindOne(ctx, bson.D{{Key: "id", Value: cp.ID}}).Decode(&existing)
	if err == nil && existing.ImportRev == cp.ImportRev {
		return nil
	}
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}

	doc := profileToDoc(&cp)
	_, err = p.s.coll(collProfiles).ReplaceOne(
		ctx,
		bson.D{{Key: "id", Value: cp.ID}},
		doc,
		options.Replace().SetUpsert(true),
	)
	if err != nil {
		return mapWriteError(err)
	}
	return nil
}

func (p profileStore) Get(ctx context.Context, id string) (*store.Profile, error) {
	var doc profileDoc
	err := p.s.coll(collProfiles).FindOne(ctx, bson.D{{Key: "id", Value: id}}).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return profileFromDoc(doc), nil
}

func (p profileStore) List(ctx context.Context) ([]store.Profile, error) {
	cur, err := p.s.coll(collProfiles).Find(ctx, bson.D{}, options.Find().SetSort(bson.D{{Key: "id", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer func() { _ = cur.Close(ctx) }()
	var out []store.Profile
	for cur.Next(ctx) {
		var doc profileDoc
		if err := cur.Decode(&doc); err != nil {
			return nil, err
		}
		out = append(out, *profileFromDoc(doc))
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []store.Profile{}
	}
	return out, nil
}

func (p profileStore) Delete(ctx context.Context, id string) error {
	var doc profileDoc
	err := p.s.coll(collProfiles).FindOne(ctx, bson.D{{Key: "id", Value: id}}).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if doc.Source == store.ProfileSourceBuiltin {
		return store.ErrConflict
	}
	res, err := p.s.coll(collProfiles).DeleteOne(ctx, bson.D{{Key: "id", Value: id}})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return store.ErrNotFound
	}
	return nil
}
