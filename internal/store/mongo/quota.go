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
	doc := quotaStateToDoc(&cp)
	_, err := q.s.coll(collQuotaStates).ReplaceOne(ctx,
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
