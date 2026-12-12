package mongo

import (
	"encoding/json"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
)

type tenantDoc struct {
	ID        string    `bson:"_id"`
	Name      string    `bson:"name"`
	CreatedAt time.Time `bson:"created_at"`
}

func tenantToDoc(t *store.Tenant) tenantDoc {
	return tenantDoc{ID: t.ID, Name: t.Name, CreatedAt: t.CreatedAt.UTC()}
}

func tenantFromDoc(d tenantDoc) *store.Tenant {
	return &store.Tenant{ID: d.ID, Name: d.Name, CreatedAt: d.CreatedAt.UTC()}
}

type userDoc struct {
	ID                string     `bson:"_id"`
	TenantID          string     `bson:"tenant_id"`
	Email             string     `bson:"email"`
	PasswordHash      string     `bson:"password_hash"`
	PasswordChangedAt *time.Time `bson:"password_changed_at,omitempty"`
	CreatedAt         time.Time  `bson:"created_at"`
}

func userToDoc(u *store.User) userDoc {
	d := userDoc{
		ID: u.ID, TenantID: u.TenantID, Email: u.Email,
		PasswordHash: u.PasswordHash, CreatedAt: u.CreatedAt.UTC(),
	}
	if u.PasswordChangedAt != nil {
		t := u.PasswordChangedAt.UTC()
		d.PasswordChangedAt = &t
	}
	return d
}

func userFromDoc(d userDoc) *store.User {
	u := &store.User{
		ID: d.ID, TenantID: d.TenantID, Email: d.Email,
		PasswordHash: d.PasswordHash, CreatedAt: d.CreatedAt.UTC(),
	}
	if d.PasswordChangedAt != nil {
		t := d.PasswordChangedAt.UTC()
		u.PasswordChangedAt = &t
	}
	return u
}

type userIdentityDoc struct {
	ID        string    `bson:"_id"`
	UserID    string    `bson:"user_id"`
	Provider  string    `bson:"provider"`
	Subject   string    `bson:"subject"`
	CreatedAt time.Time `bson:"created_at"`
}

func identityToDoc(id *store.UserIdentity) userIdentityDoc {
	return userIdentityDoc{
		ID: id.ID, UserID: id.UserID, Provider: id.Provider,
		Subject: id.Subject, CreatedAt: id.CreatedAt.UTC(),
	}
}

func identityFromDoc(d userIdentityDoc) *store.UserIdentity {
	return &store.UserIdentity{
		ID: d.ID, UserID: d.UserID, Provider: d.Provider,
		Subject: d.Subject, CreatedAt: d.CreatedAt.UTC(),
	}
}

type sessionDoc struct {
	ID        string     `bson:"_id"`
	UserID    string     `bson:"user_id"`
	TenantID  string     `bson:"tenant_id"`
	Hash      string     `bson:"hash"`
	CreatedAt time.Time  `bson:"created_at"`
	ExpiresAt time.Time  `bson:"expires_at"`
	RevokedAt *time.Time `bson:"revoked_at,omitempty"`
}

func sessionToDoc(s *store.Session) sessionDoc {
	d := sessionDoc{
		ID: s.ID, UserID: s.UserID, TenantID: s.TenantID, Hash: s.Hash,
		CreatedAt: s.CreatedAt.UTC(), ExpiresAt: s.ExpiresAt.UTC(),
	}
	if s.RevokedAt != nil {
		u := s.RevokedAt.UTC()
		d.RevokedAt = &u
	}
	return d
}

func sessionFromDoc(d sessionDoc) *store.Session {
	s := &store.Session{
		ID: d.ID, UserID: d.UserID, TenantID: d.TenantID, Hash: d.Hash,
		CreatedAt: d.CreatedAt.UTC(), ExpiresAt: d.ExpiresAt.UTC(),
	}
	if d.RevokedAt != nil {
		u := d.RevokedAt.UTC()
		s.RevokedAt = &u
	}
	return s
}

type passwordResetDoc struct {
	ID        string     `bson:"_id"`
	UserID    string     `bson:"user_id"`
	TenantID  string     `bson:"tenant_id"`
	TokenHash string     `bson:"token_hash"`
	ExpiresAt time.Time  `bson:"expires_at"`
	UsedAt    *time.Time `bson:"used_at,omitempty"`
	CreatedAt time.Time  `bson:"created_at"`
}

func passwordResetToDoc(t *store.PasswordResetToken) passwordResetDoc {
	d := passwordResetDoc{
		ID: t.ID, UserID: t.UserID, TenantID: t.TenantID, TokenHash: t.TokenHash,
		ExpiresAt: t.ExpiresAt.UTC(), CreatedAt: t.CreatedAt.UTC(),
	}
	if t.UsedAt != nil {
		u := t.UsedAt.UTC()
		d.UsedAt = &u
	}
	return d
}

func passwordResetFromDoc(d passwordResetDoc) *store.PasswordResetToken {
	t := &store.PasswordResetToken{
		ID: d.ID, UserID: d.UserID, TenantID: d.TenantID, TokenHash: d.TokenHash,
		ExpiresAt: d.ExpiresAt.UTC(), CreatedAt: d.CreatedAt.UTC(),
	}
	if d.UsedAt != nil {
		u := d.UsedAt.UTC()
		t.UsedAt = &u
	}
	return t
}

type tokenDoc struct {
	ID         string     `bson:"_id"`
	TenantID   string     `bson:"tenant_id"`
	Kind       string     `bson:"kind"`
	Name       string     `bson:"name"`
	Prefix     string     `bson:"prefix"`
	Hash       string     `bson:"hash"`
	CreatedAt  time.Time  `bson:"created_at"`
	LastUsedAt *time.Time `bson:"last_used_at,omitempty"`
	RevokedAt  *time.Time `bson:"revoked_at,omitempty"`
	ExpiresAt  *time.Time `bson:"expires_at,omitempty"`
}

func tokenToDoc(t *store.Token) tokenDoc {
	d := tokenDoc{
		ID: t.ID, TenantID: t.TenantID, Kind: string(t.Kind),
		Name: t.Name, Prefix: t.Prefix, Hash: t.Hash,
		CreatedAt: t.CreatedAt.UTC(),
	}
	if t.LastUsedAt != nil {
		u := t.LastUsedAt.UTC()
		d.LastUsedAt = &u
	}
	if t.RevokedAt != nil {
		u := t.RevokedAt.UTC()
		d.RevokedAt = &u
	}
	if t.ExpiresAt != nil {
		u := t.ExpiresAt.UTC()
		d.ExpiresAt = &u
	}
	return d
}

func tokenFromDoc(d tokenDoc) *store.Token {
	t := &store.Token{
		ID: d.ID, TenantID: d.TenantID, Kind: store.TokenKind(d.Kind),
		Name: d.Name, Prefix: d.Prefix, Hash: d.Hash,
		CreatedAt: d.CreatedAt.UTC(),
	}
	if d.LastUsedAt != nil {
		u := d.LastUsedAt.UTC()
		t.LastUsedAt = &u
	}
	if d.RevokedAt != nil {
		u := d.RevokedAt.UTC()
		t.RevokedAt = &u
	}
	if d.ExpiresAt != nil {
		u := d.ExpiresAt.UTC()
		t.ExpiresAt = &u
	}
	return t
}

type machineDoc struct {
	ID                   string    `bson:"_id"` // tenant_id|machine_id
	TenantID             string    `bson:"tenant_id"`
	MachineID            string    `bson:"machine_id"`
	Hostname             string    `bson:"hostname"`
	OSVersion            string    `bson:"os_version"`
	AgentVersion         string    `bson:"agent_version"`
	LastSeenAt           time.Time `bson:"last_seen_at"`
	AppliedPolicyVersion int32     `bson:"applied_policy_version"`
	DesiredPolicyVersion int32     `bson:"desired_policy_version"`
	TimeZone             string    `bson:"time_zone,omitempty"`
}

func machineKey(tenantID, machineID string) string {
	return tenantID + "|" + machineID
}

func machineToDoc(m *store.Machine) machineDoc {
	return machineDoc{
		ID: machineKey(m.TenantID, m.ID), TenantID: m.TenantID, MachineID: m.ID,
		Hostname: m.Hostname, OSVersion: m.OSVersion, AgentVersion: m.AgentVersion,
		LastSeenAt:           m.LastSeenAt.UTC(),
		AppliedPolicyVersion: m.AppliedPolicyVersion,
		DesiredPolicyVersion: m.DesiredPolicyVersion,
		TimeZone:             m.TimeZone,
	}
}

func machineFromDoc(d machineDoc) *store.Machine {
	return &store.Machine{
		ID: d.MachineID, TenantID: d.TenantID, Hostname: d.Hostname,
		OSVersion: d.OSVersion, AgentVersion: d.AgentVersion,
		LastSeenAt:           d.LastSeenAt.UTC(),
		AppliedPolicyVersion: d.AppliedPolicyVersion,
		DesiredPolicyVersion: d.DesiredPolicyVersion,
		TimeZone:             d.TimeZone,
	}
}

type factDoc struct {
	ID        string          `bson:"_id"`
	TenantID  string          `bson:"tenant_id"`
	MachineID string          `bson:"machine_id"`
	StreamID  string          `bson:"stream_id"`
	Seq       int64           `bson:"seq"`
	Idx       int32           `bson:"idx"`
	TS        time.Time       `bson:"ts"`
	TSServer  time.Time       `bson:"ts_server"`
	Kind      string          `bson:"kind"`
	Plugin    string          `bson:"plugin"`
	UserSID   string          `bson:"user_sid,omitempty"`
	DurS      int32           `bson:"dur_s"`
	Data      json.RawMessage `bson:"data,omitempty"`
	TimeZone  string          `bson:"time_zone"`
	SentAt    time.Time       `bson:"sent_at"`
}

func factToDoc(f *store.Fact) factDoc {
	data := json.RawMessage(nil)
	if f.Data != nil {
		data = append(json.RawMessage(nil), f.Data...)
	}
	return factDoc{
		ID: f.ID, TenantID: f.TenantID, MachineID: f.MachineID,
		StreamID: f.StreamID, Seq: f.Seq, Idx: f.Idx,
		TS: f.TS.UTC(), TSServer: f.TSServer.UTC(),
		Kind: f.Kind, Plugin: f.Plugin, UserSID: f.UserSID,
		DurS: f.DurS, Data: data, TimeZone: f.TimeZone, SentAt: f.SentAt.UTC(),
	}
}

func factFromDoc(d factDoc) *store.Fact {
	data := json.RawMessage(nil)
	if d.Data != nil {
		data = append(json.RawMessage(nil), d.Data...)
	}
	return &store.Fact{
		ID: d.ID, TenantID: d.TenantID, MachineID: d.MachineID,
		StreamID: d.StreamID, Seq: d.Seq, Idx: d.Idx,
		TS: d.TS.UTC(), TSServer: d.TSServer.UTC(),
		Kind: d.Kind, Plugin: d.Plugin, UserSID: d.UserSID,
		DurS: d.DurS, Data: data, TimeZone: d.TimeZone, SentAt: d.SentAt.UTC(),
	}
}

type usageDailyDoc struct {
	ID        string           `bson:"_id"`
	TenantID  string           `bson:"tenant_id"`
	MachineID string           `bson:"machine_id"`
	Date      string           `bson:"date"`
	TimeZone  string           `bson:"time_zone"`
	Bucket    string           `bson:"bucket"`
	Seconds   int64            `bson:"seconds"`
	HW        map[string]int64 `bson:"hw,omitempty"`
}

func usageFromDoc(d usageDailyDoc) store.UsageDaily {
	return store.UsageDaily{
		TenantID: d.TenantID, MachineID: d.MachineID,
		Date: d.Date, TimeZone: d.TimeZone, Bucket: d.Bucket, Seconds: d.Seconds,
	}
}

type policySourceRevDoc struct {
	AssignmentVersion int32            `bson:"assignment_version"`
	ProfileVersions   map[string]int32 `bson:"profile_versions"`
}

type policyDoc struct {
	ID        string              `bson:"_id"` // tenant_id|machine_id
	TenantID  string              `bson:"tenant_id"`
	MachineID string              `bson:"machine_id"`
	Version   int32               `bson:"version"`
	Document  json.RawMessage     `bson:"document"`
	SourceRev *policySourceRevDoc `bson:"source_rev,omitempty"`
	UpdatedAt time.Time           `bson:"updated_at"`
}

func policyKey(tenantID, machineID string) string {
	return machineKey(tenantID, machineID)
}

func policyToDoc(p *store.Policy) policyDoc {
	doc := json.RawMessage(nil)
	if p.Document != nil {
		doc = append(json.RawMessage(nil), p.Document...)
	}
	var rev *policySourceRevDoc
	if p.SourceRev != nil {
		pv := map[string]int32{}
		for k, v := range p.SourceRev.ProfileVersions {
			pv[k] = v
		}
		rev = &policySourceRevDoc{
			AssignmentVersion: p.SourceRev.AssignmentVersion,
			ProfileVersions:   pv,
		}
	}
	return policyDoc{
		ID:       policyKey(p.TenantID, p.MachineID),
		TenantID: p.TenantID, MachineID: p.MachineID,
		Version: p.Version, Document: doc, SourceRev: rev, UpdatedAt: p.UpdatedAt.UTC(),
	}
}

func policyFromDoc(d policyDoc) *store.Policy {
	doc := json.RawMessage(nil)
	if d.Document != nil {
		doc = append(json.RawMessage(nil), d.Document...)
	}
	var rev *store.PolicySourceRev
	if d.SourceRev != nil {
		pv := map[string]int32{}
		for k, v := range d.SourceRev.ProfileVersions {
			pv[k] = v
		}
		rev = &store.PolicySourceRev{
			AssignmentVersion: d.SourceRev.AssignmentVersion,
			ProfileVersions:   pv,
		}
	}
	return &store.Policy{
		TenantID: d.TenantID, MachineID: d.MachineID,
		Version: d.Version, Document: doc, SourceRev: rev, UpdatedAt: d.UpdatedAt.UTC(),
	}
}

type assignmentVarsDoc struct {
	ChildSID  string `bson:"CHILD_SID,omitempty"`
	ExeSHA256 string `bson:"EXE_SHA256,omitempty"`
}

type assignmentDoc struct {
	ID         string              `bson:"_id"` // tenant_id|machine_id
	TenantID   string              `bson:"tenant_id"`
	MachineID  string              `bson:"machine_id"`
	Version    int32               `bson:"version"`
	ProfileIDs []string            `bson:"profile_ids"`
	Overrides  []profileSettingDoc `bson:"overrides"`
	Vars       assignmentVarsDoc   `bson:"vars"`
	UpdatedAt  time.Time           `bson:"updated_at"`
}

func assignmentToDoc(a *store.Assignment) assignmentDoc {
	overrides := make([]profileSettingDoc, 0, len(a.Overrides))
	for _, s := range a.Overrides {
		params := map[string]any{}
		if s.Params != nil {
			raw, err := json.Marshal(s.Params)
			if err == nil {
				_ = json.Unmarshal(raw, &params)
			} else {
				params = s.Params
			}
		}
		overrides = append(overrides, profileSettingDoc{
			DefinitionID: s.DefinitionID,
			State:        s.State,
			Params:       params,
		})
	}
	ids := a.ProfileIDs
	if ids == nil {
		ids = []string{}
	}
	return assignmentDoc{
		ID: policyKey(a.TenantID, a.MachineID),
		TenantID: a.TenantID, MachineID: a.MachineID,
		Version: a.Version, ProfileIDs: ids, Overrides: overrides,
		Vars: assignmentVarsDoc{ChildSID: a.Vars.ChildSID, ExeSHA256: a.Vars.ExeSHA256},
		UpdatedAt: a.UpdatedAt.UTC(),
	}
}

func assignmentFromDoc(d assignmentDoc) *store.Assignment {
	overrides := make([]store.ProfileSetting, 0, len(d.Overrides))
	for _, s := range d.Overrides {
		params := map[string]any{}
		if s.Params != nil {
			raw, err := json.Marshal(s.Params)
			if err == nil {
				_ = json.Unmarshal(raw, &params)
			} else {
				params = s.Params
			}
		}
		overrides = append(overrides, store.ProfileSetting{
			DefinitionID: s.DefinitionID,
			State:        s.State,
			Params:       params,
		})
	}
	ids := d.ProfileIDs
	if ids == nil {
		ids = []string{}
	}
	return &store.Assignment{
		TenantID: d.TenantID, MachineID: d.MachineID,
		Version: d.Version, ProfileIDs: ids, Overrides: overrides,
		Vars: store.AssignmentVars{ChildSID: d.Vars.ChildSID, ExeSHA256: d.Vars.ExeSHA256},
		UpdatedAt: d.UpdatedAt.UTC(),
	}
}

type definitionDoc struct {
	ID           string          `bson:"_id"` // same as id
	DefID        string          `bson:"id"`
	Source       string          `bson:"source"`
	Class        string          `bson:"class"`
	DisplayName  string          `bson:"display_name"`
	Explain      string          `bson:"explain"`
	ParamsSchema json.RawMessage `bson:"params_schema"`
	Emits        []string        `bson:"emits"`
	ImportRev    int32           `bson:"import_rev"`
}

func definitionToDoc(d *store.PolicyDefinition) definitionDoc {
	schema := json.RawMessage(nil)
	if d.ParamsSchema != nil {
		schema = append(json.RawMessage(nil), d.ParamsSchema...)
	}
	emits := []string{}
	if d.Emits != nil {
		emits = append([]string(nil), d.Emits...)
	}
	return definitionDoc{
		ID: d.ID, DefID: d.ID, Source: d.Source, Class: d.Class,
		DisplayName: d.DisplayName, Explain: d.Explain,
		ParamsSchema: schema, Emits: emits, ImportRev: d.ImportRev,
	}
}

func definitionFromDoc(d definitionDoc) *store.PolicyDefinition {
	schema := json.RawMessage(nil)
	if d.ParamsSchema != nil {
		schema = append(json.RawMessage(nil), d.ParamsSchema...)
	}
	emits := []string{}
	if d.Emits != nil {
		emits = append([]string(nil), d.Emits...)
	}
	id := d.DefID
	if id == "" {
		id = d.ID
	}
	return &store.PolicyDefinition{
		ID: id, Source: d.Source, Class: d.Class,
		DisplayName: d.DisplayName, Explain: d.Explain,
		ParamsSchema: schema, Emits: emits, ImportRev: d.ImportRev,
	}
}

type profileSettingDoc struct {
	DefinitionID string         `bson:"definition_id"`
	State        string         `bson:"state"`
	Params       map[string]any `bson:"params"`
}

type profileDoc struct {
	ID          string              `bson:"_id"` // same as id
	ProfileID   string              `bson:"id"`
	Source      string              `bson:"source"`
	Name        string              `bson:"name"`
	Description string              `bson:"description"`
	Version     int32               `bson:"version"`
	Settings    []profileSettingDoc `bson:"settings"`
	ImportRev   int32               `bson:"import_rev"`
}

func profileToDoc(p *store.Profile) profileDoc {
	settings := make([]profileSettingDoc, 0, len(p.Settings))
	for _, s := range p.Settings {
		params := map[string]any{}
		if s.Params != nil {
			raw, err := json.Marshal(s.Params)
			if err == nil {
				_ = json.Unmarshal(raw, &params)
			} else {
				params = s.Params
			}
		}
		settings = append(settings, profileSettingDoc{
			DefinitionID: s.DefinitionID,
			State:        s.State,
			Params:       params,
		})
	}
	return profileDoc{
		ID: p.ID, ProfileID: p.ID, Source: p.Source,
		Name: p.Name, Description: p.Description,
		Version: p.Version, Settings: settings, ImportRev: p.ImportRev,
	}
}

func profileFromDoc(d profileDoc) *store.Profile {
	settings := make([]store.ProfileSetting, 0, len(d.Settings))
	for _, s := range d.Settings {
		params := map[string]any{}
		if s.Params != nil {
			raw, err := json.Marshal(s.Params)
			if err == nil {
				_ = json.Unmarshal(raw, &params)
			} else {
				params = s.Params
			}
		}
		settings = append(settings, store.ProfileSetting{
			DefinitionID: s.DefinitionID,
			State:        s.State,
			Params:       params,
		})
	}
	id := d.ProfileID
	if id == "" {
		id = d.ID
	}
	return &store.Profile{
		ID: id, Source: d.Source, Name: d.Name, Description: d.Description,
		Version: d.Version, Settings: settings, ImportRev: d.ImportRev,
	}
}

type jobDoc struct {
	ID             string     `bson:"_id"`
	TenantID       string     `bson:"tenant_id"`
	MachineID      string     `bson:"machine_id"`
	Status         string     `bson:"status"`
	Type           string     `bson:"type"`
	Payload        string     `bson:"payload"`
	TimeoutSeconds *int32     `bson:"timeout_seconds,omitempty"`
	ExitCode       *int32     `bson:"exit_code,omitempty"`
	Stdout         string     `bson:"stdout,omitempty"`
	Stderr         string     `bson:"stderr,omitempty"`
	DurationMS     *int64     `bson:"duration_ms,omitempty"`
	CreatedAt      time.Time  `bson:"created_at"`
	ExpiresAt      time.Time  `bson:"expires_at"`
	ClaimedAt      *time.Time `bson:"claimed_at,omitempty"`
	FinishedAt     *time.Time `bson:"finished_at,omitempty"`
}

func jobToDoc(j *store.Job) jobDoc {
	d := jobDoc{
		ID: j.ID, TenantID: j.TenantID, MachineID: j.MachineID,
		Status: string(j.Status), Type: j.Type, Payload: j.Payload,
		TimeoutSeconds: j.TimeoutSeconds,
		ExitCode:       j.ExitCode, Stdout: j.Stdout, Stderr: j.Stderr,
		DurationMS: j.DurationMS,
		CreatedAt:  j.CreatedAt.UTC(),
		ExpiresAt:  j.ExpiresAt.UTC(),
	}
	if j.ClaimedAt != nil {
		u := j.ClaimedAt.UTC()
		d.ClaimedAt = &u
	}
	if j.FinishedAt != nil {
		u := j.FinishedAt.UTC()
		d.FinishedAt = &u
	}
	return d
}

func jobFromDoc(d jobDoc) *store.Job {
	j := &store.Job{
		ID: d.ID, TenantID: d.TenantID, MachineID: d.MachineID,
		Status: store.JobStatus(d.Status), Type: d.Type, Payload: d.Payload,
		TimeoutSeconds: d.TimeoutSeconds,
		ExitCode:       d.ExitCode, Stdout: d.Stdout, Stderr: d.Stderr,
		DurationMS: d.DurationMS,
		CreatedAt:  d.CreatedAt.UTC(),
		ExpiresAt:  d.ExpiresAt.UTC(),
	}
	if d.ClaimedAt != nil {
		u := d.ClaimedAt.UTC()
		j.ClaimedAt = &u
	}
	if d.FinishedAt != nil {
		u := d.FinishedAt.UTC()
		j.FinishedAt = &u
	}
	return j
}

type eventDoc struct {
	ID        string          `bson:"_id"`
	TenantID  string          `bson:"tenant_id"`
	MachineID string          `bson:"machine_id"`
	EventID   string          `bson:"event_id"`
	Type      string          `bson:"type"`
	TS        time.Time       `bson:"ts"`
	Payload   json.RawMessage `bson:"payload,omitempty"`
}

func eventToDoc(e *store.Event) eventDoc {
	payload := json.RawMessage(nil)
	if e.Payload != nil {
		payload = append(json.RawMessage(nil), e.Payload...)
	}
	return eventDoc{
		ID: e.ID, TenantID: e.TenantID, MachineID: e.MachineID,
		EventID: e.EventID, Type: e.Type, TS: e.TS.UTC(), Payload: payload,
	}
}

func eventFromDoc(d eventDoc) *store.Event {
	payload := json.RawMessage(nil)
	if d.Payload != nil {
		payload = append(json.RawMessage(nil), d.Payload...)
	}
	return &store.Event{
		ID: d.ID, TenantID: d.TenantID, MachineID: d.MachineID,
		EventID: d.EventID, Type: d.Type, TS: d.TS.UTC(), Payload: payload,
	}
}

type auditDoc struct {
	ID        string            `bson:"_id"`
	TenantID  string            `bson:"tenant_id"`
	Action    string            `bson:"action"`
	ActorID   string            `bson:"actor_id"`
	Resource  string            `bson:"resource"`
	Details   map[string]string `bson:"details,omitempty"`
	CreatedAt time.Time         `bson:"created_at"`
}

func auditToDoc(e *store.AuditEntry) auditDoc {
	details := map[string]string(nil)
	if e.Details != nil {
		details = make(map[string]string, len(e.Details))
		for k, v := range e.Details {
			details[k] = v
		}
	}
	return auditDoc{
		ID: e.ID, TenantID: e.TenantID, Action: e.Action,
		ActorID: e.ActorID, Resource: e.Resource, Details: details,
		CreatedAt: e.CreatedAt.UTC(),
	}
}

func auditFromDoc(d auditDoc) *store.AuditEntry {
	details := map[string]string(nil)
	if d.Details != nil {
		details = make(map[string]string, len(d.Details))
		for k, v := range d.Details {
			details[k] = v
		}
	}
	return &store.AuditEntry{
		ID: d.ID, TenantID: d.TenantID, Action: d.Action,
		ActorID: d.ActorID, Resource: d.Resource, Details: details,
		CreatedAt: d.CreatedAt.UTC(),
	}
}
