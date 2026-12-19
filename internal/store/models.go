package store

import (
	"encoding/json"
	"time"
)

// Tenant is an isolated customer/account boundary.
type Tenant struct {
	ID        string
	Name      string
	CreatedAt time.Time
}

// User is a control-plane login principal within a tenant.
type User struct {
	ID           string
	TenantID     string
	Email        string
	PasswordHash string `json:"-"` // never serialize; argon2id at rest
	// PasswordChangedAt is set whenever the password hash is replaced. Web
	// sessions and OAuth access/refresh tokens with CreatedAt at or before this
	// instant are rejected; PATs and agent tokens are unaffected. Nil means the
	// password has never been changed via UpdatePasswordHash.
	PasswordChangedAt *time.Time `json:"-"`
	CreatedAt         time.Time
}

// RejectsCredentialIssuedAt reports whether a web session or OAuth token
// created at issuedAt must be rejected because the password changed at or after
// that time (Mongo stores datetimes at ms precision). Reset tokens use the same
// cutoff. New credentials should be minted with CredentialIssueTime so a
// same-millisecond post-reset login still works.
func (u *User) RejectsCredentialIssuedAt(issuedAt time.Time) bool {
	if u == nil || u.PasswordChangedAt == nil {
		return false
	}
	changed := u.PasswordChangedAt.UTC()
	if changed.IsZero() {
		return false
	}
	return !issuedAt.UTC().After(changed)
}

// CredentialIssueTime returns a CreatedAt for a newly minted session/OAuth
// credential after a successful password verify: strictly after
// PasswordChangedAt when set (avoids Mongo ms-precision collisions with the
// cutoff), otherwise now.
func (u *User) CredentialIssueTime(now time.Time) time.Time {
	now = now.UTC()
	if u == nil || u.PasswordChangedAt == nil {
		return now
	}
	changed := u.PasswordChangedAt.UTC()
	if changed.IsZero() || now.After(changed) {
		return now
	}
	return changed.Add(time.Millisecond)
}

// Session is a revocable user login session. The raw secret is never persisted.
type Session struct {
	ID        string
	UserID    string
	TenantID  string
	Hash      string // SHA-256 hex of the raw dj_ses_... secret
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
}

// PasswordResetToken is a single-use, expiring password-reset credential.
// The raw token is never persisted — only TokenHash (SHA-256 hex).
type PasswordResetToken struct {
	ID        string
	UserID    string
	TenantID  string
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

// UserIdentity links an external IdP subject to a user (e.g. future Google OAuth).
type UserIdentity struct {
	ID        string
	UserID    string
	Provider  string
	Subject   string
	CreatedAt time.Time
}

// OAuth token kinds (opaque access / refresh credentials).
const (
	OAuthTokenKindAccess  = "access"
	OAuthTokenKindRefresh = "refresh"
)

// OAuthClient is a registered OAuth public (or confidential) client.
type OAuthClient struct {
	ID                      string
	ClientSecretHash        string // empty when TokenEndpointAuthMethod is "none"
	Name                    string
	RedirectURIs            []string
	GrantTypes              []string
	ResponseTypes           []string
	TokenEndpointAuthMethod string // "none" | "client_secret_post" | "client_secret_basic"
	CreatedAt               time.Time
}

// OAuthAuthCode is a single-use authorization code (hashed at rest).
type OAuthAuthCode struct {
	ID                  string
	Hash                string
	ClientID            string
	UserID              string
	TenantID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string // S256
	Resource            string // RFC 8707 resource indicator
	Scope               string
	ExpiresAt           time.Time
	UsedAt              *time.Time
	IssuedRefreshID     string // set after successful code→token exchange (for replay revoke)
	CreatedAt           time.Time
}

// OAuthToken is an opaque access or refresh token (hashed at rest).
type OAuthToken struct {
	ID              string
	Kind            string // access | refresh
	Hash            string
	Prefix          string
	ClientID        string
	UserID          string
	TenantID        string
	Resource        string
	Scope           string
	RefreshTokenID  string // access → owning refresh id; refresh → empty
	ParentRefreshID string // refresh rotation chain
	ExpiresAt       time.Time
	RevokedAt       *time.Time
	CreatedAt       time.Time
}

// TokenKind distinguishes agent credentials from control-plane PATs.
type TokenKind string

const (
	// TokenKindAgent is a dj_agt_... credential for AgentAPI.
	TokenKindAgent TokenKind = "agent"
	// TokenKindPAT is a dj_pat_... credential for ControlAPI / automation.
	TokenKindPAT TokenKind = "pat"
)

// Token is a hashed API credential. The raw secret is never persisted.
type Token struct {
	ID         string
	TenantID   string
	Kind       TokenKind
	Name       string
	Prefix     string // non-secret identifying prefix (includes dj_agt_/dj_pat_)
	Hash       string // SHA-256 hex of the raw secret
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	ExpiresAt  *time.Time
}

// Machine is an enrolled Windows agent endpoint.
type Machine struct {
	ID                   string // RFC 4122 UUIDv4 machine_id
	TenantID             string
	Hostname             string
	OSVersion            string
	AgentVersion         string
	LastSeenAt           time.Time
	AppliedPolicyVersion int32
	DesiredPolicyVersion int32
	TimeZone             string // IANA zone from latest heartbeat (may be empty)
}

// Fact is one append-only agent fact row (never updated/deleted by app code).
type Fact struct {
	ID        string // server-assigned UUID
	TenantID  string
	MachineID string
	StreamID  string
	Seq       int64
	Idx       int32 // index within the batch (0..n-1)
	TS        time.Time
	TSServer  time.Time
	Kind      string
	Plugin    string
	UserSID   string
	DurS      int32
	Data      json.RawMessage
	TimeZone  string
	SentAt    time.Time
}

// UsageDelta is one guarded increment applied to usage_daily.
type UsageDelta struct {
	Date     string // YYYY-MM-DD in the batch's time zone
	TimeZone string
	Bucket   string // "app:<exe>", "fg:<exe>", or enriched "fg:<exe>\x1f<path>\x1f<publisher>\x1f<sha256>"
	Seconds  int64
}

// UsageDaily is one per-(day,bucket) aggregate row.
type UsageDaily struct {
	TenantID  string
	MachineID string
	Date      string
	TimeZone  string
	Bucket    string
	Seconds   int64
}

// QuotaState holds durable daily-app-quota runtime stamps for one
// (tenant, machine, sid). Assignment version is never bumped when these change;
// stamps feed Resolve so ReconcileAll preserves blocked_date / warn_date.
type QuotaState struct {
	TenantID    string
	MachineID   string
	SID         string
	BlockedDate string // YYYY-MM-DD or ""
	WarnDate    string // YYYY-MM-DD or ""
	Version     int64  // optimistic concurrency; 0 on insert
	UpdatedAt   time.Time
}

// PolicySourceRev records which assignment and profile versions compiled
// the stored document.
type PolicySourceRev struct {
	AssignmentVersion int32
	ProfileVersions   map[string]int32 // profile_id → version
}

// Policy is the versioned desired-state document for one machine.
// The sole writer is the assignment resolver (not a raw document PUT).
type Policy struct {
	TenantID  string
	MachineID string
	Version   int32
	Document  json.RawMessage
	SourceRev *PolicySourceRev
	UpdatedAt time.Time
}

// AssignmentVars holds placeholder bindings for profile params.
// Keys use CHILD_SID / EXE_SHA256 (no $ prefix).
type AssignmentVars struct {
	ChildSID  string // CHILD_SID
	ExeSHA256 string // EXE_SHA256
}

// Assignment is the blueprint assignment for one machine.
type Assignment struct {
	TenantID   string
	MachineID  string
	Version    int32
	ProfileIDs []string
	Overrides  []ProfileSetting
	Vars       AssignmentVars
	UpdatedAt  time.Time
}

// PolicyDefinitionSource identifies who authored a catalog definition.
const (
	PolicyDefinitionSourceBuiltin = "builtin"
)

// PolicyDefinitionClass is the primary OS class a definition targets.
const (
	PolicyDefinitionClassMachine = "machine"
	PolicyDefinitionClassUser    = "user"
	PolicyDefinitionClassBoth    = "both"
)

// PolicyDefinition is a product-global catalog brick (no tenant_id).
type PolicyDefinition struct {
	ID           string
	Source       string // builtin
	Class        string // machine | user | both
	DisplayName  string
	Explain      string
	ParamsSchema json.RawMessage // JSON Schema object
	Emits        []string
	ImportRev    int32
}

// ProfileSource identifies who authored a profile (blueprint).
const (
	ProfileSourceBuiltin = "builtin"
)

// ProfileSettingState is enabled | disabled.
const (
	ProfileSettingEnabled  = "enabled"
	ProfileSettingDisabled = "disabled"
)

// ProfileSetting references a catalog definition_id only — no registry key.
type ProfileSetting struct {
	DefinitionID string         `json:"definition_id"`
	State        string         `json:"state"` // enabled | disabled
	Params       map[string]any `json:"params"`
}

// Profile is a product-global blueprint (no tenant_id for builtins).
type Profile struct {
	ID          string
	Source      string // builtin
	Name        string
	Description string
	Version     int32
	Settings    []ProfileSetting
	ImportRev   int32
}

// JobStatus is the job state machine.
type JobStatus string

const (
	JobPending   JobStatus = "pending"
	JobRunning   JobStatus = "running"
	JobSucceeded JobStatus = "succeeded"
	JobFailed    JobStatus = "failed"
	JobCanceled  JobStatus = "canceled"
	JobTimedOut  JobStatus = "timed_out"
)

// Supported job interpreter types (mirrored in api/common/jobs.tsp).
const (
	JobTypePowerShell = "powershell"
	JobTypeCmd        = "cmd"
)

// JobTimeoutDefaultSeconds / JobTimeoutMaxSeconds mirror the agent hard-timeout contract.
const (
	JobTimeoutDefaultSeconds = 60
	JobTimeoutMaxSeconds     = 300
)

// Job is a one-shot remote command/script assignment.
type Job struct {
	ID             string
	TenantID       string
	MachineID      string
	Status         JobStatus
	Type           string // powershell | cmd
	Payload        string
	TimeoutSeconds *int32
	ExitCode       *int32
	Stdout         string
	Stderr         string
	DurationMS     *int64
	CreatedAt      time.Time
	ExpiresAt      time.Time
	ClaimedAt      *time.Time
	FinishedAt     *time.Time
}

// Event is a compact agent telemetry record.
type Event struct {
	ID        string // server-assigned UUID
	TenantID  string
	MachineID string
	EventID   string // client-supplied idempotency key
	Type      string
	TS        time.Time
	Payload   json.RawMessage
}

// AuditEntry is an append-only sensitive-action record (never stores secrets).
type AuditEntry struct {
	ID        string
	TenantID  string
	Action    string
	ActorID   string
	Resource  string
	Details   map[string]string
	CreatedAt time.Time
}
