package mongo

import (
	"context"
	"fmt"

	"github.com/barzoj/dad-joke/internal/store"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// EnsureIndexes creates idempotent indexes required by the DAL contract.
func (s *Store) EnsureIndexes(ctx context.Context) error {
	specs := []struct {
		coll   string
		models []mongo.IndexModel
	}{
		{
			coll: collTenants,
			models: []mongo.IndexModel{{
				Keys:    bson.D{{Key: "name", Value: 1}},
				Options: options.Index().SetUnique(true).SetName("uniq_tenant_name"),
			}},
		},
		{
			coll: collUsers,
			models: []mongo.IndexModel{
				{
					Keys:    bson.D{{Key: "email", Value: 1}},
					Options: options.Index().SetUnique(true).SetName("uniq_user_email"),
				},
				{
					Keys:    bson.D{{Key: "tenant_id", Value: 1}},
					Options: options.Index().SetName("idx_users_tenant"),
				},
			},
		},
		{
			coll: collUserIdentities,
			models: []mongo.IndexModel{{
				Keys: bson.D{
					{Key: "provider", Value: 1},
					{Key: "subject", Value: 1},
				},
				Options: options.Index().SetUnique(true).SetName("uniq_identity_provider_subject"),
			}},
		},
		{
			coll: collSessions,
			models: []mongo.IndexModel{
				{
					Keys:    bson.D{{Key: "hash", Value: 1}},
					Options: options.Index().SetUnique(true).SetName("uniq_session_hash"),
				},
				{
					Keys:    bson.D{{Key: "user_id", Value: 1}},
					Options: options.Index().SetName("idx_sessions_user"),
				},
			},
		},
		{
			coll: collPasswordResets,
			models: []mongo.IndexModel{
				{
					Keys:    bson.D{{Key: "token_hash", Value: 1}},
					Options: options.Index().SetUnique(true).SetName("uniq_password_reset_hash"),
				},
				{
					Keys:    bson.D{{Key: "user_id", Value: 1}},
					Options: options.Index().SetName("idx_password_reset_user"),
				},
				{
					Keys:    bson.D{{Key: "expires_at", Value: 1}},
					Options: options.Index().SetExpireAfterSeconds(0).SetName("ttl_password_reset_tokens"),
				},
			},
		},
		{
			coll: collOAuthAuthCodes,
			models: []mongo.IndexModel{
				{
					Keys:    bson.D{{Key: "hash", Value: 1}},
					Options: options.Index().SetUnique(true).SetName("uniq_oauth_auth_code_hash"),
				},
				{
					Keys:    bson.D{{Key: "expires_at", Value: 1}},
					Options: options.Index().SetExpireAfterSeconds(0).SetName("ttl_oauth_auth_codes"),
				},
			},
		},
		{
			coll: collOAuthTokens,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{
						{Key: "kind", Value: 1},
						{Key: "hash", Value: 1},
					},
					Options: options.Index().SetUnique(true).SetName("uniq_oauth_token_kind_hash"),
				},
				{
					Keys:    bson.D{{Key: "refresh_token_id", Value: 1}},
					Options: options.Index().SetName("idx_oauth_token_refresh_id"),
				},
				{
					Keys:    bson.D{{Key: "parent_refresh_id", Value: 1}},
					Options: options.Index().SetName("idx_oauth_token_parent_refresh_id"),
				},
				{
					Keys:    bson.D{{Key: "user_id", Value: 1}},
					Options: options.Index().SetName("idx_oauth_token_user"),
				},
				// TTL index is created/reconciled separately (CreateMany cannot
				// change expireAfterSeconds on an existing index).
			},
		},
		{
			coll: collTokens,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{
						{Key: "kind", Value: 1},
						{Key: "hash", Value: 1},
					},
					Options: options.Index().SetUnique(true).SetName("uniq_token_kind_hash"),
				},
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "kind", Value: 1},
					},
					Options: options.Index().SetName("idx_tokens_tenant_kind"),
				},
			},
		},
		{
			coll: collMachines,
			models: []mongo.IndexModel{{
				Keys: bson.D{
					{Key: "tenant_id", Value: 1},
					{Key: "machine_id", Value: 1},
				},
				Options: options.Index().SetUnique(true).SetName("uniq_machine_tenant_machine"),
			}},
		},
		{
			coll: collPolicies,
			models: []mongo.IndexModel{{
				Keys: bson.D{
					{Key: "tenant_id", Value: 1},
					{Key: "machine_id", Value: 1},
				},
				Options: options.Index().SetUnique(true).SetName("uniq_policy_tenant_machine"),
			}},
		},
		{
			coll: collAssignments,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
					},
					Options: options.Index().SetUnique(true).SetName("uniq_assignment_tenant_machine"),
				},
				{
					Keys:    bson.D{{Key: "profile_ids", Value: 1}},
					Options: options.Index().SetName("idx_assignment_profile_ids"),
				},
			},
		},
		{
			coll: collPolicyDefinitions,
			models: []mongo.IndexModel{{
				Keys:    bson.D{{Key: "id", Value: 1}},
				Options: options.Index().SetUnique(true).SetName("uniq_policy_definition_id"),
			}},
		},
		{
			coll: collProfiles,
			models: []mongo.IndexModel{{
				Keys:    bson.D{{Key: "id", Value: 1}},
				Options: options.Index().SetUnique(true).SetName("uniq_profile_id"),
			}},
		},
		{
			coll: collJobs,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
						{Key: "status", Value: 1},
						{Key: "expires_at", Value: 1},
					},
					Options: options.Index().SetName("idx_jobs_pending"),
				},
			},
		},
		{
			coll: collEvents,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
						{Key: "event_id", Value: 1},
					},
					Options: options.Index().SetUnique(true).SetName("uniq_event_idempotency"),
				},
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
						{Key: "ts", Value: 1},
					},
					Options: options.Index().SetName("idx_events_tenant_machine_ts"),
				},
				{
					Keys:    bson.D{{Key: "ts", Value: 1}},
					Options: options.Index().SetExpireAfterSeconds(store.EventTTLSeconds).SetName("ttl_events_ts"),
				},
			},
		},
		{
			coll: collFacts,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
						{Key: "stream_id", Value: 1},
						{Key: "seq", Value: 1},
						{Key: "idx", Value: 1},
					},
					Options: options.Index().SetUnique(true).SetName("uniq_fact_idempotency"),
				},
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
						{Key: "ts_server", Value: 1},
					},
					Options: options.Index().SetName("idx_facts_tenant_machine_ts_server"),
				},
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
						{Key: "ts", Value: 1},
					},
					Options: options.Index().SetName("idx_facts_tenant_machine_ts"),
				},
				// TTL index is created/reconciled separately (CreateMany cannot
				// change expireAfterSeconds on an existing index).
			},
		},
		{
			coll: collUsageDaily,
			models: []mongo.IndexModel{{
				Keys: bson.D{
					{Key: "tenant_id", Value: 1},
					{Key: "machine_id", Value: 1},
					{Key: "date", Value: 1},
				},
				Options: options.Index().SetName("idx_usage_tenant_machine_date"),
			}},
		},
		{
			coll: collQuotaStates,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
						{Key: "sid", Value: 1},
					},
					Options: options.Index().SetUnique(true).SetName("uniq_quota_state_tenant_machine_sid"),
				},
				{
					Keys: bson.D{
						{Key: "tenant_id", Value: 1},
						{Key: "machine_id", Value: 1},
					},
					Options: options.Index().SetName("idx_quota_state_tenant_machine"),
				},
			},
		},
		{
			coll: collAuditLogs,
			models: []mongo.IndexModel{{
				Keys: bson.D{
					{Key: "tenant_id", Value: 1},
					{Key: "created_at", Value: 1},
				},
				Options: options.Index().SetName("idx_audit_tenant_created"),
			}},
		},
	}

	for _, spec := range specs {
		if _, err := s.coll(spec.coll).Indexes().CreateMany(ctx, spec.models); err != nil {
			return fmt.Errorf("mongo: EnsureIndexes %s: %w", spec.coll, err)
		}
	}
	if err := s.ensureFactsTTL(ctx, store.FactTTLSecondsFor(s.FactsRetentionDays())); err != nil {
		return err
	}
	if err := s.ensureOAuthTokensTTL(ctx); err != nil {
		return err
	}
	return nil
}

const oauthTokensTTLIndexName = "ttl_oauth_tok_expires_at" // #nosec G101 -- index name, not a credential

// ensureOAuthTokensTTL creates a TTL index on expires_at (expireAfterSeconds=0)
// or reconciles it via collMod when an existing index differs.
func (s *Store) ensureOAuthTokensTTL(ctx context.Context) error {
	const expireSecs int32 = 0
	cur, err := s.coll(collOAuthTokens).Indexes().List(ctx)
	if err != nil {
		return err
	}
	defer closeCursor(ctx, cur)

	found := false
	var currentExpire int32
	for cur.Next(ctx) {
		var idx bson.M
		if err := cur.Decode(&idx); err != nil {
			return err
		}
		name, _ := idx["name"].(string)
		if name != oauthTokensTTLIndexName {
			continue
		}
		found = true
		currentExpire = expireAfterSecondsFromBSON(idx["expireAfterSeconds"])
	}
	if err := cur.Err(); err != nil {
		return err
	}
	if !found {
		_, err := s.coll(collOAuthTokens).Indexes().CreateOne(ctx, mongo.IndexModel{
			Keys: bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().
				SetExpireAfterSeconds(expireSecs).
				SetName(oauthTokensTTLIndexName),
		})
		if err != nil {
			return fmt.Errorf("mongo: create oauth_tokens TTL: %w", err)
		}
		return nil
	}
	if currentExpire == expireSecs {
		return nil
	}
	cmd := bson.D{
		{Key: "collMod", Value: collOAuthTokens},
		{Key: "index", Value: bson.D{
			{Key: "name", Value: oauthTokensTTLIndexName},
			{Key: "expireAfterSeconds", Value: expireSecs},
		}},
	}
	if err := s.db.RunCommand(ctx, cmd).Err(); err != nil {
		return fmt.Errorf("mongo: collMod oauth_tokens TTL: %w", err)
	}
	return nil
}
