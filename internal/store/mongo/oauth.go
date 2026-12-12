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

type oauthClientDoc struct {
	ID                      string    `bson:"_id"`
	ClientSecretHash        string    `bson:"client_secret_hash,omitempty"`
	Name                    string    `bson:"name"`
	RedirectURIs            []string  `bson:"redirect_uris"`
	GrantTypes              []string  `bson:"grant_types"`
	ResponseTypes           []string  `bson:"response_types"`
	TokenEndpointAuthMethod string    `bson:"token_endpoint_auth_method"`
	CreatedAt               time.Time `bson:"created_at"`
}

func oauthClientToDoc(c *store.OAuthClient) oauthClientDoc {
	return oauthClientDoc{
		ID: c.ID, ClientSecretHash: c.ClientSecretHash, Name: c.Name,
		RedirectURIs: c.RedirectURIs, GrantTypes: c.GrantTypes, ResponseTypes: c.ResponseTypes,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod, CreatedAt: c.CreatedAt.UTC(),
	}
}

func oauthClientFromDoc(d oauthClientDoc) *store.OAuthClient {
	return &store.OAuthClient{
		ID: d.ID, ClientSecretHash: d.ClientSecretHash, Name: d.Name,
		RedirectURIs: d.RedirectURIs, GrantTypes: d.GrantTypes, ResponseTypes: d.ResponseTypes,
		TokenEndpointAuthMethod: d.TokenEndpointAuthMethod, CreatedAt: d.CreatedAt.UTC(),
	}
}

type oauthClientStore struct{ s *Store }

func (o oauthClientStore) Create(ctx context.Context, c *store.OAuthClient) error {
	if c == nil || c.ID == "" || len(c.RedirectURIs) == 0 {
		return store.ErrInvalid
	}
	cp := *c
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	_, err := o.s.coll(collOAuthClients).InsertOne(ctx, oauthClientToDoc(&cp))
	if err != nil {
		return mapWriteError(err)
	}
	*c = cp
	return nil
}

func (o oauthClientStore) GetByID(ctx context.Context, clientID string) (*store.OAuthClient, error) {
	var d oauthClientDoc
	err := o.s.coll(collOAuthClients).FindOne(ctx, bson.D{{Key: "_id", Value: clientID}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return oauthClientFromDoc(d), nil
}

type oauthAuthCodeDoc struct {
	ID                  string     `bson:"_id"`
	Hash                string     `bson:"hash"`
	ClientID            string     `bson:"client_id"`
	UserID              string     `bson:"user_id"`
	TenantID            string     `bson:"tenant_id"`
	RedirectURI         string     `bson:"redirect_uri"`
	CodeChallenge       string     `bson:"code_challenge"`
	CodeChallengeMethod string     `bson:"code_challenge_method"`
	Resource            string     `bson:"resource"`
	Scope               string     `bson:"scope"`
	ExpiresAt           time.Time  `bson:"expires_at"`
	UsedAt              *time.Time `bson:"used_at,omitempty"`
	IssuedRefreshID     string     `bson:"issued_refresh_id,omitempty"`
	CreatedAt           time.Time  `bson:"created_at"`
}

func oauthAuthCodeToDoc(c *store.OAuthAuthCode) oauthAuthCodeDoc {
	d := oauthAuthCodeDoc{
		ID: c.ID, Hash: c.Hash, ClientID: c.ClientID, UserID: c.UserID, TenantID: c.TenantID,
		RedirectURI: c.RedirectURI, CodeChallenge: c.CodeChallenge, CodeChallengeMethod: c.CodeChallengeMethod,
		Resource: c.Resource, Scope: c.Scope, ExpiresAt: c.ExpiresAt.UTC(),
		IssuedRefreshID: c.IssuedRefreshID, CreatedAt: c.CreatedAt.UTC(),
	}
	if c.UsedAt != nil {
		ts := c.UsedAt.UTC()
		d.UsedAt = &ts
	}
	return d
}

func oauthAuthCodeFromDoc(d oauthAuthCodeDoc) *store.OAuthAuthCode {
	c := &store.OAuthAuthCode{
		ID: d.ID, Hash: d.Hash, ClientID: d.ClientID, UserID: d.UserID, TenantID: d.TenantID,
		RedirectURI: d.RedirectURI, CodeChallenge: d.CodeChallenge, CodeChallengeMethod: d.CodeChallengeMethod,
		Resource: d.Resource, Scope: d.Scope, ExpiresAt: d.ExpiresAt.UTC(),
		IssuedRefreshID: d.IssuedRefreshID, CreatedAt: d.CreatedAt.UTC(),
	}
	if d.UsedAt != nil {
		ts := d.UsedAt.UTC()
		c.UsedAt = &ts
	}
	return c
}

type oauthAuthCodeStore struct{ s *Store }

func (o oauthAuthCodeStore) Create(ctx context.Context, c *store.OAuthAuthCode) error {
	if c == nil || c.Hash == "" || c.ClientID == "" || c.UserID == "" || c.TenantID == "" || c.RedirectURI == "" {
		return store.ErrInvalid
	}
	cp := *c
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	_, err := o.s.coll(collOAuthAuthCodes).InsertOne(ctx, oauthAuthCodeToDoc(&cp))
	if err != nil {
		return mapWriteError(err)
	}
	*c = cp
	return nil
}

func (o oauthAuthCodeStore) GetByHash(ctx context.Context, hash string) (*store.OAuthAuthCode, error) {
	var d oauthAuthCodeDoc
	err := o.s.coll(collOAuthAuthCodes).FindOne(ctx, bson.D{{Key: "hash", Value: hash}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return oauthAuthCodeFromDoc(d), nil
}

func (o oauthAuthCodeStore) MarkUsed(ctx context.Context, id string, at time.Time, issuedRefreshID string) error {
	set := bson.D{{Key: "used_at", Value: at.UTC()}}
	if issuedRefreshID != "" {
		set = append(set, bson.E{Key: "issued_refresh_id", Value: issuedRefreshID})
	}
	res, err := o.s.coll(collOAuthAuthCodes).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: id},
			{Key: "used_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: set}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 1 {
		return nil
	}
	var d oauthAuthCodeDoc
	findErr := o.s.coll(collOAuthAuthCodes).FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&d)
	if errors.Is(findErr, mongo.ErrNoDocuments) {
		return store.ErrNotFound
	}
	if findErr != nil {
		return findErr
	}
	return store.ErrConflict
}

type oauthTokenDoc struct {
	ID              string     `bson:"_id"`
	Kind            string     `bson:"kind"`
	Hash            string     `bson:"hash"`
	Prefix          string     `bson:"prefix"`
	ClientID        string     `bson:"client_id"`
	UserID          string     `bson:"user_id"`
	TenantID        string     `bson:"tenant_id"`
	Resource        string     `bson:"resource"`
	Scope           string     `bson:"scope"`
	RefreshTokenID  string     `bson:"refresh_token_id,omitempty"`
	ParentRefreshID string     `bson:"parent_refresh_id,omitempty"`
	ExpiresAt       time.Time  `bson:"expires_at"`
	RevokedAt       *time.Time `bson:"revoked_at,omitempty"`
	CreatedAt       time.Time  `bson:"created_at"`
}

func oauthTokenToDoc(t *store.OAuthToken) oauthTokenDoc {
	d := oauthTokenDoc{
		ID: t.ID, Kind: t.Kind, Hash: t.Hash, Prefix: t.Prefix, ClientID: t.ClientID,
		UserID: t.UserID, TenantID: t.TenantID, Resource: t.Resource, Scope: t.Scope,
		RefreshTokenID: t.RefreshTokenID, ParentRefreshID: t.ParentRefreshID,
		ExpiresAt: t.ExpiresAt.UTC(), CreatedAt: t.CreatedAt.UTC(),
	}
	if t.RevokedAt != nil {
		ts := t.RevokedAt.UTC()
		d.RevokedAt = &ts
	}
	return d
}

func oauthTokenFromDoc(d oauthTokenDoc) *store.OAuthToken {
	t := &store.OAuthToken{
		ID: d.ID, Kind: d.Kind, Hash: d.Hash, Prefix: d.Prefix, ClientID: d.ClientID,
		UserID: d.UserID, TenantID: d.TenantID, Resource: d.Resource, Scope: d.Scope,
		RefreshTokenID: d.RefreshTokenID, ParentRefreshID: d.ParentRefreshID,
		ExpiresAt: d.ExpiresAt.UTC(), CreatedAt: d.CreatedAt.UTC(),
	}
	if d.RevokedAt != nil {
		ts := d.RevokedAt.UTC()
		t.RevokedAt = &ts
	}
	return t
}

type oauthTokenStore struct{ s *Store }

func (o oauthTokenStore) Create(ctx context.Context, tok *store.OAuthToken) error {
	if tok == nil || tok.Hash == "" || tok.Kind == "" || tok.ClientID == "" || tok.UserID == "" || tok.TenantID == "" {
		return store.ErrInvalid
	}
	cp := *tok
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	_, err := o.s.coll(collOAuthTokens).InsertOne(ctx, oauthTokenToDoc(&cp))
	if err != nil {
		return mapWriteError(err)
	}
	*tok = cp
	return nil
}

func (o oauthTokenStore) GetByHash(ctx context.Context, kind, hash string) (*store.OAuthToken, error) {
	var d oauthTokenDoc
	err := o.s.coll(collOAuthTokens).FindOne(ctx, bson.D{
		{Key: "kind", Value: kind},
		{Key: "hash", Value: hash},
	}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return oauthTokenFromDoc(d), nil
}

func (o oauthTokenStore) GetByID(ctx context.Context, id string) (*store.OAuthToken, error) {
	var d oauthTokenDoc
	err := o.s.coll(collOAuthTokens).FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return oauthTokenFromDoc(d), nil
}

func (o oauthTokenStore) Revoke(ctx context.Context, id string, at time.Time) error {
	res, err := o.s.coll(collOAuthTokens).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: id},
			{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at.UTC()}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		_, err := o.GetByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return store.ErrNotFound
		}
		return err
	}
	return nil
}

func (o oauthTokenStore) RevokeIfActive(ctx context.Context, id string, at time.Time) error {
	res, err := o.s.coll(collOAuthTokens).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: id},
			{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at.UTC()}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 1 {
		return nil
	}
	_, err = o.GetByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	return store.ErrConflict
}

func (o oauthTokenStore) RevokeFamily(ctx context.Context, refreshID string, at time.Time) error {
	if refreshID == "" {
		return store.ErrInvalid
	}
	ids := map[string]struct{}{refreshID: {}}
	for {
		added := false
		filter := bson.D{{Key: "$or", Value: bson.A{
			bson.D{{Key: "parent_refresh_id", Value: bson.D{{Key: "$in", Value: keys(ids)}}}},
			bson.D{{Key: "refresh_token_id", Value: bson.D{{Key: "$in", Value: keys(ids)}}}},
			bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: keys(ids)}}}},
		}}}
		cur, err := o.s.coll(collOAuthTokens).Find(ctx, filter)
		if err != nil {
			return err
		}
		var docs []oauthTokenDoc
		if err := cur.All(ctx, &docs); err != nil {
			_ = cur.Close(ctx)
			return err
		}
		_ = cur.Close(ctx)
		for _, d := range docs {
			if _, ok := ids[d.ID]; !ok {
				ids[d.ID] = struct{}{}
				added = true
			}
		}
		if !added {
			break
		}
	}
	idList := keys(ids)
	res, err := o.s.coll(collOAuthTokens).UpdateMany(ctx,
		bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: idList}}}},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at.UTC()}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (o oauthTokenStore) RevokeAllForUser(ctx context.Context, userID string, at time.Time) error {
	if userID == "" {
		return store.ErrInvalid
	}
	_, err := o.s.coll(collOAuthTokens).UpdateMany(ctx,
		bson.D{
			{Key: "user_id", Value: userID},
			{Key: "revoked_at", Value: bson.D{{Key: "$exists", Value: false}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "revoked_at", Value: at.UTC()}}}},
	)
	return err
}

func (o oauthTokenStore) RetainUntil(ctx context.Context, id string, until time.Time) error {
	until = until.UTC()
	res, err := o.s.coll(collOAuthTokens).UpdateOne(ctx,
		bson.D{
			{Key: "_id", Value: id},
			{Key: "expires_at", Value: bson.D{{Key: "$lt", Value: until}}},
		},
		bson.D{{Key: "$set", Value: bson.D{{Key: "expires_at", Value: until}}}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 1 || res.ModifiedCount == 1 {
		return nil
	}
	_, err = o.GetByID(ctx, id)
	return err
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
