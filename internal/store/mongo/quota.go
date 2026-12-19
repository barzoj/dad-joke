package mongo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type quotaStateDoc struct {
	ID          string    `bson:"_id"`
	TenantID    string    `bson:"tenant_id"`
	MachineID   string    `bson:"machine_id"`
	SID         string    `bson:"sid"`
	BlockedDate string    `bson:"blocked_date,omitempty"`
	WarnDate    string    `bson:"warn_date,omitempty"`
	Version     int64     `bson:"version"`
	UpdatedAt   time.Time `bson:"updated_at"`
}

func quotaStateID(tenantID, machineID, sid string) string {
	return tenantID + "|" + machineID + "|" + sid
}

func quotaStateToDoc(q *store.QuotaState) quotaStateDoc {
	return quotaStateDoc{
		ID:          quotaStateID(q.TenantID, q.MachineID, q.SID),
		TenantID:    q.TenantID,
		MachineID:   q.MachineID,
		SID:         q.SID,
		BlockedDate: q.BlockedDate,
		WarnDate:    q.WarnDate,
		Version:     q.Version,
		UpdatedAt:   q.UpdatedAt.UTC(),
	}
}

func quotaStateFromDoc(d quotaStateDoc) *store.QuotaState {
	return &store.QuotaState{
		TenantID:    d.TenantID,
		MachineID:   d.MachineID,
		SID:         d.SID,
		BlockedDate: d.BlockedDate,
		WarnDate:    d.WarnDate,
		Version:     d.Version,
		UpdatedAt:   d.UpdatedAt.UTC(),
	}
}

type quotaStateStore struct{ s *Store }

func (q quotaStateStore) Get(ctx context.Context, tenantID, machineID, sid string) (*store.QuotaState, error) {
	sid = strings.TrimSpace(sid)
	if tenantID == "" || machineID == "" || sid == "" {
		return nil, store.ErrInvalid
	}
	var d quotaStateDoc
	err := q.s.coll(collQuotaStates).FindOne(ctx, bson.D{
		{Key: "_id", Value: quotaStateID(tenantID, machineID, sid)},
	}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return quotaStateFromDoc(d), nil
}

func (q quotaStateStore) ListByMachine(ctx context.Context, tenantID, machineID string) ([]store.QuotaState, error) {
	if tenantID == "" || machineID == "" {
		return nil, store.ErrInvalid
	}
	cur, err := q.s.coll(collQuotaStates).Find(ctx,
		bson.D{
			{Key: "tenant_id", Value: tenantID},
			{Key: "machine_id", Value: machineID},
		},
		options.Find().SetSort(bson.D{{Key: "sid", Value: 1}}),
	)
	if err != nil {
		return nil, err
	}
	defer closeCursor(ctx, cur)

	out := make([]store.QuotaState, 0)
	for cur.Next(ctx) {
		var d quotaStateDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		out = append(out, *quotaStateFromDoc(d))
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (q quotaStateStore) Put(ctx context.Context, row *store.QuotaState) error {
	if row == nil || row.TenantID == "" || row.MachineID == "" || strings.TrimSpace(row.SID) == "" {
		return store.ErrInvalid
	}
	cp := *row
	cp.SID = strings.TrimSpace(cp.SID)
	cp.BlockedDate = strings.TrimSpace(cp.BlockedDate)
	cp.WarnDate = strings.TrimSpace(cp.WarnDate)
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	} else {
		cp.UpdatedAt = cp.UpdatedAt.UTC()
	}
	var prev quotaStateDoc
	err := q.s.coll(collQuotaStates).FindOne(ctx, bson.D{{Key: "_id", Value: quotaStateID(cp.TenantID, cp.MachineID, cp.SID)}}).Decode(&prev)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}
	if err == nil {
		cp.Version = prev.Version + 1
	} else if cp.Version <= 0 {
		cp.Version = 1
	}
	doc := quotaStateToDoc(&cp)
	_, err = q.s.coll(collQuotaStates).ReplaceOne(ctx,
		bson.D{{Key: "_id", Value: doc.ID}},
		doc,
		options.Replace().SetUpsert(true),
	)
	if err != nil {
		return mapWriteError(err)
	}
	*row = cp
	return nil
}

func (q quotaStateStore) CompareAndSwap(ctx context.Context, row *store.QuotaState, expectedVersion int64) error {
	if row == nil || row.TenantID == "" || row.MachineID == "" || strings.TrimSpace(row.SID) == "" {
		return store.ErrInvalid
	}
	cp := *row
	cp.SID = strings.TrimSpace(cp.SID)
	cp.BlockedDate = strings.TrimSpace(cp.BlockedDate)
	cp.WarnDate = strings.TrimSpace(cp.WarnDate)
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	} else {
		cp.UpdatedAt = cp.UpdatedAt.UTC()
	}
	id := quotaStateID(cp.TenantID, cp.MachineID, cp.SID)
	if expectedVersion == 0 {
		cp.Version = 1
		doc := quotaStateToDoc(&cp)
		_, err := q.s.coll(collQuotaStates).InsertOne(ctx, doc)
		if err == nil {
			*row = cp
			return nil
		}
		if !mongo.IsDuplicateKeyError(err) {
			return mapWriteError(err)
		}
		// Legacy rows written before version existed decode as version 0.
		res, uerr := q.s.coll(collQuotaStates).ReplaceOne(ctx,
			bson.D{
				{Key: "_id", Value: id},
				{Key: "$or", Value: bson.A{
					bson.D{{Key: "version", Value: 0}},
					bson.D{{Key: "version", Value: bson.D{{Key: "$exists", Value: false}}}},
				}},
			},
			doc,
		)
		if uerr != nil {
			return mapWriteError(uerr)
		}
		if res.MatchedCount == 0 {
			return store.ErrConflict
		}
		*row = cp
		return nil
	}
	cp.Version = expectedVersion + 1
	doc := quotaStateToDoc(&cp)
	res, err := q.s.coll(collQuotaStates).ReplaceOne(ctx,
		bson.D{
			{Key: "_id", Value: id},
			{Key: "version", Value: expectedVersion},
		},
		doc,
	)
	if err != nil {
		return mapWriteError(err)
	}
	if res.MatchedCount == 0 {
		return store.ErrConflict
	}
	*row = cp
	return nil
}

func (q quotaStateStore) DeleteIfVersion(ctx context.Context, tenantID, machineID, sid string, expectedVersion int64) error {
	sid = strings.TrimSpace(sid)
	if tenantID == "" || machineID == "" || sid == "" {
		return store.ErrInvalid
	}
	id := quotaStateID(tenantID, machineID, sid)
	filter := bson.D{{Key: "_id", Value: id}}
	if expectedVersion == 0 {
		filter = append(filter, bson.E{Key: "$or", Value: bson.A{
			bson.D{{Key: "version", Value: 0}},
			bson.D{{Key: "version", Value: bson.D{{Key: "$exists", Value: false}}}},
		}})
		res, err := q.s.coll(collQuotaStates).DeleteOne(ctx, filter)
		if err != nil {
			return err
		}
		if res.DeletedCount > 0 {
			return nil
		}
		n, err := q.s.coll(collQuotaStates).CountDocuments(ctx, bson.D{{Key: "_id", Value: id}})
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		return store.ErrConflict
	}
	res, err := q.s.coll(collQuotaStates).DeleteOne(ctx, bson.D{
		{Key: "_id", Value: id},
		{Key: "version", Value: expectedVersion},
	})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return store.ErrConflict
	}
	return nil
}

func (q quotaStateStore) Delete(ctx context.Context, tenantID, machineID, sid string) error {
	sid = strings.TrimSpace(sid)
	if tenantID == "" || machineID == "" || sid == "" {
		return store.ErrInvalid
	}
	_, err := q.s.coll(collQuotaStates).DeleteOne(ctx, bson.D{
		{Key: "_id", Value: quotaStateID(tenantID, machineID, sid)},
	})
	return err
}
