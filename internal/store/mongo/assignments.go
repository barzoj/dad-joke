package mongo

import (
	"context"
	"errors"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type assignmentStore struct{ s *Store }

func (a assignmentStore) Get(ctx context.Context, tenantID, machineID string) (*store.Assignment, error) {
	var d assignmentDoc
	err := a.s.coll(collAssignments).FindOne(ctx, bson.D{
		{Key: "tenant_id", Value: tenantID},
		{Key: "machine_id", Value: machineID},
	}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return assignmentFromDoc(d), nil
}

func (a assignmentStore) Put(ctx context.Context, as *store.Assignment, expectedVersion int32) error {
	if as == nil || as.TenantID == "" || as.MachineID == "" {
		return store.ErrInvalid
	}
	now := time.Now().UTC()
	if expectedVersion == 0 {
		cp := *as
		cp.Version = 1
		if cp.UpdatedAt.IsZero() {
			cp.UpdatedAt = now
		}
		_, err := a.s.coll(collAssignments).InsertOne(ctx, assignmentToDoc(&cp))
		if err != nil {
			return mapWriteError(err)
		}
		*as = cp
		return nil
	}

	cp := *as
	cp.Version = expectedVersion + 1
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = now
	}
	res, err := a.s.coll(collAssignments).ReplaceOne(ctx,
		bson.D{
			{Key: "tenant_id", Value: cp.TenantID},
			{Key: "machine_id", Value: cp.MachineID},
			{Key: "version", Value: expectedVersion},
		},
		assignmentToDoc(&cp),
		options.Replace(),
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return store.ErrConflict
	}
	*as = cp
	return nil
}

func (a assignmentStore) ListAll(ctx context.Context) ([]store.Assignment, error) {
	cur, err := a.s.coll(collAssignments).Find(ctx, bson.D{},
		options.Find().SetSort(bson.D{
			{Key: "tenant_id", Value: 1},
			{Key: "machine_id", Value: 1},
		}),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cur.Close(ctx) }()
	var out []store.Assignment
	for cur.Next(ctx) {
		var d assignmentDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		out = append(out, *assignmentFromDoc(d))
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []store.Assignment{}
	}
	return out, nil
}

func (a assignmentStore) ListByProfile(ctx context.Context, profileID string) ([]store.Assignment, error) {
	cur, err := a.s.coll(collAssignments).Find(ctx,
		bson.D{{Key: "profile_ids", Value: profileID}},
		options.Find().SetSort(bson.D{
			{Key: "tenant_id", Value: 1},
			{Key: "machine_id", Value: 1},
		}),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cur.Close(ctx) }()
	var out []store.Assignment
	for cur.Next(ctx) {
		var d assignmentDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		out = append(out, *assignmentFromDoc(d))
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []store.Assignment{}
	}
	return out, nil
}
