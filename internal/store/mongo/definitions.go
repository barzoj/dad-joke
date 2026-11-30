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

type definitionStore struct{ s *Store }

func (d definitionStore) Upsert(ctx context.Context, def *store.PolicyDefinition) error {
	if def == nil || strings.TrimSpace(def.ID) == "" {
		return store.ErrInvalid
	}
	cp := *def
	cp.ID = strings.TrimSpace(def.ID)

	// Idempotent seed: same id + same import_rev → no-op (do not rewrite).
	var existing definitionDoc
	err := d.s.coll(collPolicyDefinitions).FindOne(ctx, bson.D{{Key: "id", Value: cp.ID}}).Decode(&existing)
	if err == nil && existing.ImportRev == cp.ImportRev {
		return nil
	}
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}

	doc := definitionToDoc(&cp)
	_, err = d.s.coll(collPolicyDefinitions).ReplaceOne(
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

func (d definitionStore) Get(ctx context.Context, id string) (*store.PolicyDefinition, error) {
	var doc definitionDoc
	err := d.s.coll(collPolicyDefinitions).FindOne(ctx, bson.D{{Key: "id", Value: id}}).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return definitionFromDoc(doc), nil
}

func (d definitionStore) List(ctx context.Context) ([]store.PolicyDefinition, error) {
	cur, err := d.s.coll(collPolicyDefinitions).Find(ctx, bson.D{}, options.Find().SetSort(bson.D{{Key: "id", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer func() { _ = cur.Close(ctx) }()
	var out []store.PolicyDefinition
	for cur.Next(ctx) {
		var doc definitionDoc
		if err := cur.Decode(&doc); err != nil {
			return nil, err
		}
		out = append(out, *definitionFromDoc(doc))
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []store.PolicyDefinition{}
	}
	return out, nil
}

func (d definitionStore) Search(ctx context.Context, q string) ([]store.PolicyDefinition, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return d.List(ctx)
	}
	all, err := d.List(ctx)
	if err != nil {
		return nil, err
	}
	needle := strings.ToLower(q)
	out := make([]store.PolicyDefinition, 0)
	for _, def := range all {
		if strings.Contains(strings.ToLower(def.ID), needle) ||
			strings.Contains(strings.ToLower(def.DisplayName), needle) ||
			strings.Contains(strings.ToLower(def.Explain), needle) {
			out = append(out, def)
		}
	}
	return out, nil
}
