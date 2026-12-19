package store

import (
	"context"
	"errors"
	"time"
)

// Sentinel errors returned by store implementations.
var (
	ErrNotFound = errors.New("store: not found")
	ErrConflict = errors.New("store: conflict")
	ErrInvalid  = errors.New("store: invalid argument")
)

// Pinger reports datastore reachability for readiness checks.
type Pinger interface {
	Ping(ctx context.Context) error
}

// TenantStore persists tenants.
type TenantStore interface {
	Create(ctx context.Context, t *Tenant) error
	GetByID(ctx context.Context, id string) (*Tenant, error)
	GetByName(ctx context.Context, name string) (*Tenant, error)
	// Delete removes a tenant by id (compensating rollback for failed registration).
	Delete(ctx context.Context, id string) error
}

// UserStore persists users and external identities.
type UserStore interface {
	Create(ctx context.Context, u *User) error
	GetByID(ctx context.Context, tenantID, id string) (*User, error)
	GetByEmail(ctx context.Context, email string) (*User, error)
	// UpdatePasswordHash replaces the argon2id hash and sets password_changed_at
	// to changedAt in one single-document write. Missing user → ErrNotFound.
	UpdatePasswordHash(ctx context.Context, tenantID, id, passwordHash string, changedAt time.Time) error
	// Delete removes a user by tenant+id (compensating rollback for failed registration).
	Delete(ctx context.Context, tenantID, id string) error
	CreateIdentity(ctx context.Context, id *UserIdentity) error
	GetIdentity(ctx context.Context, provider, subject string) (*UserIdentity, error)
}

// SessionStore persists hashed user session credentials.
type SessionStore interface {
	Create(ctx context.Context, s *Session) error
	GetByHash(ctx context.Context, hash string) (*Session, error)
	GetByID(ctx context.Context, id string) (*Session, error)
	Revoke(ctx context.Context, id string, at time.Time) error
	// RevokeAllForUser revokes every unrevoked session for userID.
	RevokeAllForUser(ctx context.Context, userID string, at time.Time) error
}

// PasswordResetStore persists hashed single-use password-reset tokens.
type PasswordResetStore interface {
	Create(ctx context.Context, t *PasswordResetToken) error
	GetByHash(ctx context.Context, hash string) (*PasswordResetToken, error)
	// MarkUsed sets UsedAt when unused. Already used → ErrConflict; missing → ErrNotFound.
	MarkUsed(ctx context.Context, id string, at time.Time) error
	// UnmarkUsed clears UsedAt when currently used (release a failed claim).
	// Already unused → ErrConflict; missing → ErrNotFound.
	UnmarkUsed(ctx context.Context, id string) error
	// InvalidateUnusedForUser marks every unused token for userID as used (at).
	// When exceptID is non-empty that token is left unused.
	InvalidateUnusedForUser(ctx context.Context, userID string, at time.Time, exceptID string) error
	// ReplaceUnused invalidates every unused token for t.UserID, then creates t.
	// Implementations hold a lock / transaction so concurrent callers cannot
	// mutually invalidate each other's newly created tokens.
	ReplaceUnused(ctx context.Context, t *PasswordResetToken) error
}

// PasswordResetConfirm is the atomic password-reset commit payload.
type PasswordResetConfirm struct {
	TokenID         string
	UserID          string
	TenantID        string
	NewPasswordHash string
	At              time.Time
}

// OAuthClientStore persists OAuth client registrations (DCR / static).
type OAuthClientStore interface {
	Create(ctx context.Context, c *OAuthClient) error
	GetByID(ctx context.Context, clientID string) (*OAuthClient, error)
}

// OAuthAuthCodeStore persists single-use authorization codes.
type OAuthAuthCodeStore interface {
	Create(ctx context.Context, c *OAuthAuthCode) error
	GetByHash(ctx context.Context, hash string) (*OAuthAuthCode, error)
	// MarkUsed sets UsedAt when unused. When issuedRefreshID is non-empty it is
	// bound in the same update so a concurrent replay can revoke that family.
	// Already used → ErrConflict; missing → ErrNotFound.
	MarkUsed(ctx context.Context, id string, at time.Time, issuedRefreshID string) error
}

// OAuthTokenStore persists opaque OAuth access and refresh tokens.
type OAuthTokenStore interface {
	Create(ctx context.Context, t *OAuthToken) error
	GetByHash(ctx context.Context, kind, hash string) (*OAuthToken, error)
	GetByID(ctx context.Context, id string) (*OAuthToken, error)
	Revoke(ctx context.Context, id string, at time.Time) error
	// RevokeIfActive sets RevokedAt only when currently unrevoked.
	// Already revoked or missing → ErrConflict / ErrNotFound.
	RevokeIfActive(ctx context.Context, id string, at time.Time) error
	// RevokeFamily revokes a refresh token, its access tokens, and rotated
	// descendants (parent_refresh_id chain).
	RevokeFamily(ctx context.Context, refreshID string, at time.Time) error
	// RevokeAllForUser revokes every unrevoked OAuth access/refresh token for userID.
	RevokeAllForUser(ctx context.Context, userID string, at time.Time) error
	// RetainUntil raises ExpiresAt to until when until is later (keeps revoked
	// refresh tombstones alive for reuse detection under TTL cleanup).
	RetainUntil(ctx context.Context, id string, until time.Time) error
}

// TokenStore persists hashed agent tokens and control-plane PATs.
type TokenStore interface {
	Create(ctx context.Context, t *Token) error
	GetByID(ctx context.Context, tenantID, id string) (*Token, error)
	GetByHash(ctx context.Context, kind TokenKind, hash string) (*Token, error)
	ListByTenant(ctx context.Context, tenantID string, kind TokenKind) ([]Token, error)
	Revoke(ctx context.Context, tenantID, id string, at time.Time) error
	TouchLastUsed(ctx context.Context, tenantID, id string, at time.Time) error
}

// MachineStore persists enrolled machines.
type MachineStore interface {
	Upsert(ctx context.Context, m *Machine) error
	Get(ctx context.Context, tenantID, machineID string) (*Machine, error)
	ListByTenant(ctx context.Context, tenantID string) ([]Machine, error)
}

// PolicyStore persists versioned desired policy documents.
type PolicyStore interface {
	Get(ctx context.Context, tenantID, machineID string) (*Policy, error)
	// Put writes a policy. expectedVersion 0 creates version 1; otherwise the
	// stored version must equal expectedVersion or ErrConflict is returned.
	Put(ctx context.Context, p *Policy, expectedVersion int32) error
	// UpdateSourceRev updates source_rev (and updated_at) without bumping version.
	// Used when a recompile is a semantic no-op but provenance must stay fresh.
	// Missing policy → ErrNotFound.
	UpdateSourceRev(ctx context.Context, tenantID, machineID string, rev *PolicySourceRev, at time.Time) error
}

// AssignmentStore persists per-machine blueprint assignments.
type AssignmentStore interface {
	Get(ctx context.Context, tenantID, machineID string) (*Assignment, error)
	// Put writes an assignment. expectedVersion 0 creates version 1; otherwise
	// the stored version must equal expectedVersion or ErrConflict.
	Put(ctx context.Context, a *Assignment, expectedVersion int32) error
	// ListAll returns every assignment (all tenants). Used by startup reconcile.
	ListAll(ctx context.Context) ([]Assignment, error)
	// ListByProfile returns assignments whose profile_ids contain profileID.
	// Used by fan-out when a referenced profile definition changes on seed.
	ListByProfile(ctx context.Context, profileID string) ([]Assignment, error)
}

// PolicyDefinitionStore persists the product-global policy definition catalog.
// Definitions have no tenant_id; every authenticated caller sees the same set.
type PolicyDefinitionStore interface {
	// Upsert inserts or replaces by id. When an existing row has the same
	// import_rev the write is a no-op (idempotent seed). A higher/different
	// import_rev replaces the row.
	Upsert(ctx context.Context, d *PolicyDefinition) error
	Get(ctx context.Context, id string) (*PolicyDefinition, error)
	// List returns all definitions ordered by id ascending.
	List(ctx context.Context) ([]PolicyDefinition, error)
	// Search returns definitions whose id, display_name, or explain contain q
	// (case-insensitive). Empty q returns List().
	Search(ctx context.Context, q string) ([]PolicyDefinition, error)
}

// ProfileStore persists product-global policy profiles (blueprints).
// Builtin profiles have no tenant_id; every authenticated caller sees the
// same set. Tenant CRUD is out of scope while only builtins exist.
type ProfileStore interface {
	// Upsert inserts or replaces by id. Same import_rev → no-op (idempotent seed).
	Upsert(ctx context.Context, p *Profile) error
	Get(ctx context.Context, id string) (*Profile, error)
	// List returns all profiles ordered by id ascending.
	List(ctx context.Context) ([]Profile, error)
	// Delete removes a profile by id. Builtin profiles return ErrConflict
	// (immutable). Unknown id → ErrNotFound.
	Delete(ctx context.Context, id string) error
}

// JobIOMaxBytes is the hard cap for job payload and result stdout/stderr.
const JobIOMaxBytes = 64 * 1024

// JobResult is the terminal outcome of a claimed job.
type JobResult struct {
	Status     JobStatus
	ExitCode   *int32
	Stdout     string
	Stderr     string
	DurationMS *int64
	FinishedAt time.Time
}

// JobStore persists the one-shot job queue.
type JobStore interface {
	Create(ctx context.Context, j *Job) error
	Get(ctx context.Context, tenantID, id string) (*Job, error)
	ListByMachine(ctx context.Context, tenantID, machineID string) ([]Job, error)
	// Claim atomically moves pending → running for (tenantID, machineID, id).
	// Expired pending jobs transition to timed_out and return ErrConflict.
	// Wrong machine or missing/cross-tenant jobs return ErrNotFound.
	Claim(ctx context.Context, tenantID, machineID, id string, at time.Time) (*Job, error)
	// Complete writes a terminal result for a running job owned by machineID.
	Complete(ctx context.Context, tenantID, machineID, id string, result JobResult) error
	Cancel(ctx context.Context, tenantID, id string, at time.Time) error
	// ListPendingIDs returns non-expired pending job ids and transitions any
	// expired pending jobs for the machine to timed_out.
	ListPendingIDs(ctx context.Context, tenantID, machineID string, now time.Time) ([]string, error)
}

// Event ingest / listing hard limits (mirrored in api/common/events.tsp).
const (
	EventBatchMaxCount    = 100
	EventBatchMaxBytes    = 256 * 1024
	EventMaxFutureSkew    = 5 * time.Minute
	EventListDefaultLimit = 50
	EventListMinLimit     = 1
	EventListMaxLimit     = 100
	EventTTLSeconds       = 30 * 24 * 60 * 60 // 30 days
)

// Fact ingest hard limits (mirrored in api/common/facts.tsp).
const (
	FactBatchMaxCount        = 500
	FactBatchMaxBytes        = 256 * 1024
	FactDurMaxSeconds        = 300
	FactTitleMaxLen          = 256 // characters/runes, not bytes
	FactRetentionDaysDefault = 30
	FactRetentionDaysMin     = 1
	FactRetentionDaysMax     = 365
	FactTTLSeconds           = FactRetentionDaysDefault * 24 * 60 * 60 // default 30 days
	FactListDefaultLimit     = 50
	FactListMinLimit         = 1
	FactListMaxLimit         = 100
)

// FactTTLSecondsFor returns expireAfterSeconds for the given retention days.
// days is clamped to FactRetentionDaysMin..FactRetentionDaysMax so the product
// always fits in int32 (max 365*86400 = 31_536_000).
func FactTTLSecondsFor(days int) int32 {
	if days < FactRetentionDaysMin {
		days = FactRetentionDaysMin
	}
	if days > FactRetentionDaysMax {
		days = FactRetentionDaysMax
	}
	return int32(days * 24 * 60 * 60) // #nosec G115 -- days clamped to 1..365 above
}

// EventQuery filters control-plane event reads.
// Results are ordered by ts ascending, then event_id ascending (tie-breaker).
// Cursor resumes strictly after the encoded (ts, event_id) pair.
type EventQuery struct {
	TenantID  string
	MachineID string
	Type      string
	From      *time.Time
	To        *time.Time
	Limit     int
	Cursor    string // opaque; empty = start
}

// EventPage is a deterministic page of events plus an optional next cursor.
type EventPage struct {
	Events     []Event
	NextCursor string // empty when no further results
}

// EventStore persists agent telemetry with idempotent inserts.
//
// InsertBatch semantics:
//   - Callers must validate the batch (size, timestamps) before calling.
//   - Duplicate (tenant_id, machine_id, event_id) — within the batch or
//     against existing rows — are skipped idempotently (no error, no dup).
type EventStore interface {
	InsertBatch(ctx context.Context, events []Event) error
	List(ctx context.Context, q EventQuery) (EventPage, error)
}

// FactQuery filters control-plane fact reads.
// Results are ordered by ts ascending, then id ascending (tie-breaker).
// Cursor resumes strictly after the encoded (ts, id) pair.
// From/To bound agent-reported ts (from inclusive, to exclusive).
// MinTSServer, when set, excludes facts whose ts_server is strictly before it
// (retention floor).
type FactQuery struct {
	TenantID    string
	MachineID   string
	Kind        string
	From        time.Time
	To          time.Time
	MinTSServer *time.Time
	Limit       int
	Cursor      string // opaque; empty = start
}

// FactPage is a deterministic page of facts plus an optional next cursor.
type FactPage struct {
	Facts      []Fact
	NextCursor string // empty when no further results
}

// FactStore persists append-only agent facts. Insert only — no update/delete
// from application code (TTL may expire rows).
//
// InsertBatch semantics:
//   - Callers must validate the batch before calling.
//   - Unique (tenant_id, machine_id, stream_id, seq, idx); duplicate-key
//     errors are swallowed per document (like EventStore).
//   - Returns the number of newly inserted rows.
type FactStore interface {
	InsertBatch(ctx context.Context, facts []Fact) (inserted int, err error)
	List(ctx context.Context, q FactQuery) (FactPage, error)
}

// UsageStore maintains per-machine local-day × bucket aggregates.
//
// Apply uses a per-stream high-water mark so replays and out-of-order seq
// values never double-count. Returns the number of documents whose seconds
// were incremented (0 when every delta was already applied or empty).
type UsageStore interface {
	Apply(ctx context.Context, tenantID, machineID, streamID string, seq int64, deltas []UsageDelta) (updated int, err error)
	ListByMachine(ctx context.Context, tenantID, machineID, date string) ([]UsageDaily, error)
}

// QuotaStateStore persists durable daily-app-quota runtime stamps.
// Keyed by (tenant_id, machine_id, sid). Never bumps assignment version.
type QuotaStateStore interface {
	Get(ctx context.Context, tenantID, machineID, sid string) (*QuotaState, error)
	// ListByMachine returns every quota state for the machine (may be empty).
	ListByMachine(ctx context.Context, tenantID, machineID string) ([]QuotaState, error)
	// Put upserts the stamp row for (tenant, machine, sid) and bumps Version.
	Put(ctx context.Context, q *QuotaState) error
	// CompareAndSwap writes q when the stored version equals expectedVersion.
	// expectedVersion 0 inserts only when no row exists. Conflict → ErrConflict.
	CompareAndSwap(ctx context.Context, q *QuotaState, expectedVersion int64) error
	// Delete removes the stamp row. Missing → nil (idempotent).
	Delete(ctx context.Context, tenantID, machineID, sid string) error
	// DeleteIfVersion removes the row when stored version equals expectedVersion.
	// Missing with expectedVersion 0 → nil. Mismatch / missing otherwise → ErrConflict.
	DeleteIfVersion(ctx context.Context, tenantID, machineID, sid string, expectedVersion int64) error
}

// AuditStore appends sensitive-action audit records.
type AuditStore interface {
	Append(ctx context.Context, e *AuditEntry) error
	ListByTenant(ctx context.Context, tenantID string, limit int) ([]AuditEntry, error)
}

// Store is the DAL facade used by the control plane and agent HTTP surfaces.
type Store interface {
	Pinger
	EnsureIndexes(ctx context.Context) error
	Close(ctx context.Context) error

	Tenants() TenantStore
	Users() UserStore
	Sessions() SessionStore
	PasswordResets() PasswordResetStore
	OAuthClients() OAuthClientStore
	OAuthAuthCodes() OAuthAuthCodeStore
	OAuthTokens() OAuthTokenStore
	Tokens() TokenStore
	Machines() MachineStore
	Policies() PolicyStore
	Assignments() AssignmentStore
	PolicyDefinitions() PolicyDefinitionStore
	Profiles() ProfileStore
	Jobs() JobStore
	Events() EventStore
	Facts() FactStore
	Usage() UsageStore
	QuotaStates() QuotaStateStore
	Audits() AuditStore

	// ConfirmPasswordReset claims the reset token (conditional unused→used), then
	// writes the new password hash and password_changed_at in one single-document
	// update. Correctness rests on that write: sessions and OAuth tokens issued
	// at or before password_changed_at are rejected at auth time; other reset
	// tokens created at or before that instant are also invalid. New credentials
	// should use User.CredentialIssueTime so post-reset login clears the cutoff.
	// Physical cleanup is best-effort and never fails the confirm. If the
	// password write fails, the token is released with UnmarkUsed; if that
	// release also fails, an error is returned (password unchanged).
	ConfirmPasswordReset(ctx context.Context, c PasswordResetConfirm) error
}
