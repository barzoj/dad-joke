package mongo

import (
	"context"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type factStore struct{ s *Store }

func (f factStore) InsertBatch(ctx context.Context, facts []store.Fact) (int, error) {
	if len(facts) == 0 {
		return 0, nil
	}
	docs := make([]any, 0, len(facts))
	for i := range facts {
		ft := facts[i]
		if ft.TenantID == "" || ft.MachineID == "" || ft.StreamID == "" {
			return 0, store.ErrInvalid
		}
		if ft.ID == "" {
			ft.ID = uuid.NewString()
		}
		facts[i] = ft
		docs = append(docs, factToDoc(&ft))
	}
	res, err := f.s.coll(collFacts).InsertMany(ctx, docs, options.InsertMany().SetOrdered(false))
	if err != nil {
		if isOnlyDuplicateKeyBulkError(err) {
			// Count how many were actually inserted (total - dup failures).
			inserted := 0
			if res != nil {
				inserted = len(res.InsertedIDs)
			} else {
				// Driver may leave res nil; derive from write errors.
				inserted = len(docs) - countBulkDupErrors(err)
				if inserted < 0 {
					inserted = 0
				}
			}
			return inserted, nil
		}
		return 0, err
	}
	return len(res.InsertedIDs), nil
}

func (f factStore) List(ctx context.Context, q store.FactQuery) (store.FactPage, error) {
	if q.TenantID == "" || q.MachineID == "" {
		return store.FactPage{}, store.ErrInvalid
	}
	if q.From.IsZero() || q.To.IsZero() || !q.From.Before(q.To) {
		return store.FactPage{}, store.ErrInvalid
	}

	filter := bson.D{
		{Key: "tenant_id", Value: q.TenantID},
		{Key: "machine_id", Value: q.MachineID},
		{Key: "ts", Value: bson.D{
			{Key: "$gte", Value: q.From.UTC()},
			{Key: "$lt", Value: q.To.UTC()},
		}},
	}
	if q.Kind != "" {
		filter = append(filter, bson.E{Key: "kind", Value: q.Kind})
	}
	if q.MinTSServer != nil {
		filter = append(filter, bson.E{Key: "ts_server", Value: bson.D{
			{Key: "$gte", Value: q.MinTSServer.UTC()},
		}})
	}
	if q.Cursor != "" {
		cursorTS, cursorID, err := store.DecodeFactCursor(q.Cursor)
		if err != nil {
			return store.FactPage{}, err
		}
		filter = append(filter, bson.E{Key: "$or", Value: bson.A{
			bson.D{{Key: "ts", Value: bson.D{{Key: "$gt", Value: cursorTS}}}},
			bson.D{
				{Key: "ts", Value: cursorTS},
				{Key: "_id", Value: bson.D{{Key: "$gt", Value: cursorID}}},
			},
		}})
	}

	limit := q.Limit
	if limit <= 0 {
		limit = store.FactListDefaultLimit
	}
	fetch := int64(limit) + 1
	opts := options.Find().
		SetSort(bson.D{{Key: "ts", Value: 1}, {Key: "_id", Value: 1}}).
		SetLimit(fetch)

	cur, err := f.s.coll(collFacts).Find(ctx, filter, opts)
	if err != nil {
		return store.FactPage{}, err
	}
	defer closeCursor(ctx, cur)

	out := make([]store.Fact, 0, limit)
	for cur.Next(ctx) {
		var d factDoc
		if err := cur.Decode(&d); err != nil {
			return store.FactPage{}, err
		}
		out = append(out, *factFromDoc(d))
	}
	if err := cur.Err(); err != nil {
		return store.FactPage{}, err
	}

	page := store.FactPage{Facts: out}
	if len(out) > limit {
		last := out[limit-1]
		page.Facts = out[:limit]
		page.NextCursor = store.EncodeFactCursor(last.TS, last.ID)
	}
	return page, nil
}
