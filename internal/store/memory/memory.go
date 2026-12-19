// Package memory provides an in-process Store for unit tests.
package memory

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
	"github.com/google/uuid"
)

// Store is a mutex-guarded in-memory Store.
type Store struct {
	mu                sync.Mutex
	pingErr           error
	tenants           map[string]store.Tenant
	byName            map[string]string
	users             map[string]store.User
	byEmail           map[string]string
	idents            map[string]store.UserIdentity // provider\0subject
	sessions          map[string]store.Session
	sessionHash       map[string]string // hash -> id
	passwordResets    map[string]store.PasswordResetToken
	passwordResetHash map[string]string // hash -> id
	oauthClients      map[string]store.OAuthClient
	oauthCodes        map[string]store.OAuthAuthCode
	oauthCodeHash     map[string]string // hash -> id
	oauthTokens       map[string]store.OAuthToken
	oauthTokenHash    map[string]string // kind+"|"+hash -> id
	tokens            map[string]store.Token
	tokenHash         map[string]string // kind+"|"+hash -> id
	machines          map[string]store.Machine
	policies          map[string]store.Policy
	assignments       map[string]store.Assignment       // tenant|machine → assignment
	definitions       map[string]store.PolicyDefinition // id → definition (global)
	profiles          map[string]store.Profile          // id → profile (global)
	jobs              map[string]store.Job
	events            map[string]store.Event      // tenant|machine|event_id
	facts             map[string]store.Fact       // tenant|machine|stream|seq|idx
	usage             map[string]usageRow         // daily id
	quotaStates       map[string]store.QuotaState // tenant|machine|sid
	audits            []store.AuditEntry

	// AfterFactInsertErr, when set, is returned by InsertBatch after a
	// successful insert (fault injection between insert and usage Apply).
	AfterFactInsertErr error

	// ConfirmFailStep, when set, injects a failure in ConfirmPasswordReset.
	// Test hook only. Values:
	//   "password" — fail after claim; UnmarkUsed succeeds (token retryable)
	//   "unclaim"  — fail after claim, then fail UnmarkUsed (token burned)
	//   "cleanup"  — password write succeeds; best-effort cleanup is skipped
	ConfirmFailStep string
}

type usageRow struct {
	store.UsageDaily
	HW map[string]int64 // stream_id → high-water seq
}

// New returns an empty memory Store.
func New() *Store {
	return &Store{
		tenants:           make(map[string]store.Tenant),
		byName:            make(map[string]string),
		users:             make(map[string]store.User),
		byEmail:           make(map[string]string),
		idents:            make(map[string]store.UserIdentity),
		sessions:          make(map[string]store.Session),
		sessionHash:       make(map[string]string),
		passwordResets:    make(map[string]store.PasswordResetToken),
		passwordResetHash: make(map[string]string),
		oauthClients:      make(map[string]store.OAuthClient),
		oauthCodes:        make(map[string]store.OAuthAuthCode),
		oauthCodeHash:     make(map[string]string),
		oauthTokens:       make(map[string]store.OAuthToken),
		oauthTokenHash:    make(map[string]string),
		tokens:            make(map[string]store.Token),
		tokenHash:         make(map[string]string),
		machines:          make(map[string]store.Machine),
		policies:          make(map[string]store.Policy),
		assignments:       make(map[string]store.Assignment),
		definitions:       make(map[string]store.PolicyDefinition),
		profiles:          make(map[string]store.Profile),
		jobs:              make(map[string]store.Job),
		events:            make(map[string]store.Event),
		facts:             make(map[string]store.Fact),
		usage:             make(map[string]usageRow),
		quotaStates:       make(map[string]store.QuotaState),
	}
}

// SetPingError forces Ping to fail (for readiness tests).
func (s *Store) SetPingError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pingErr = err
}

func (s *Store) Ping(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pingErr
}

func (s *Store) EnsureIndexes(context.Context) error { return nil }

func (s *Store) Close(context.Context) error { return nil }

func (s *Store) Tenants() store.TenantStore                     { return tenantStore{s} }
func (s *Store) Users() store.UserStore                         { return userStore{s} }
func (s *Store) Sessions() store.SessionStore                   { return sessionStore{s} }
func (s *Store) PasswordResets() store.PasswordResetStore       { return passwordResetStore{s} }
func (s *Store) OAuthClients() store.OAuthClientStore           { return oauthClientStore{s} }
func (s *Store) OAuthAuthCodes() store.OAuthAuthCodeStore       { return oauthAuthCodeStore{s} }
func (s *Store) OAuthTokens() store.OAuthTokenStore             { return oauthTokenStore{s} }
func (s *Store) Tokens() store.TokenStore                       { return tokenStore{s} }
func (s *Store) Machines() store.MachineStore                   { return machineStore{s} }
func (s *Store) Policies() store.PolicyStore                    { return policyStore{s} }
func (s *Store) Assignments() store.AssignmentStore             { return assignmentStore{s} }
func (s *Store) PolicyDefinitions() store.PolicyDefinitionStore { return definitionStore{s} }
func (s *Store) Profiles() store.ProfileStore                   { return profileStore{s} }
func (s *Store) Jobs() store.JobStore                           { return jobStore{s} }
func (s *Store) Events() store.EventStore                       { return eventStore{s} }
func (s *Store) Facts() store.FactStore                         { return factStore{s} }
func (s *Store) Usage() store.UsageStore                        { return usageStore{s} }
func (s *Store) QuotaStates() store.QuotaStateStore             { return quotaStateStore{s} }
func (s *Store) Audits() store.AuditStore                       { return auditStore{s} }

type tenantStore struct{ s *Store }

func (t tenantStore) Create(_ context.Context, ten *store.Tenant) error {
	if ten == nil || strings.TrimSpace(ten.Name) == "" {
		return store.ErrInvalid
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	name := strings.TrimSpace(ten.Name)
	if _, ok := t.s.byName[name]; ok {
		return store.ErrConflict
	}
	cp := *ten
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	cp.Name = name
	if _, ok := t.s.tenants[cp.ID]; ok {
		return store.ErrConflict
	}
	t.s.tenants[cp.ID] = cp
	t.s.byName[name] = cp.ID
	*ten = cp
	return nil
}

func (t tenantStore) GetByID(_ context.Context, id string) (*store.Tenant, error) {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	ten, ok := t.s.tenants[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := ten
	return &cp, nil
}

func (t tenantStore) GetByName(_ context.Context, name string) (*store.Tenant, error) {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	id, ok := t.s.byName[strings.TrimSpace(name)]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := t.s.tenants[id]
	return &cp, nil
}

func (t tenantStore) Delete(_ context.Context, id string) error {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	ten, ok := t.s.tenants[id]
	if !ok {
		return store.ErrNotFound
	}
	delete(t.s.tenants, id)
	delete(t.s.byName, ten.Name)
	return nil
}

type userStore struct{ s *Store }

func (u userStore) Create(_ context.Context, user *store.User) error {
	if user == nil || user.TenantID == "" || strings.TrimSpace(user.Email) == "" {
		return store.ErrInvalid
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	email := strings.ToLower(strings.TrimSpace(user.Email))
	if _, ok := u.s.byEmail[email]; ok {
		return store.ErrConflict
	}
	cp := *user
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	cp.Email = email
	u.s.users[cp.ID] = cp
	u.s.byEmail[email] = cp.ID
	*user = cp
	return nil
}

func (u userStore) GetByID(_ context.Context, tenantID, id string) (*store.User, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	user, ok := u.s.users[id]
	if !ok || user.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	cp := user
	return &cp, nil
}

func (u userStore) GetByEmail(_ context.Context, email string) (*store.User, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	id, ok := u.s.byEmail[strings.ToLower(strings.TrimSpace(email))]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := u.s.users[id]
	return &cp, nil
}

func (u userStore) UpdatePasswordHash(_ context.Context, tenantID, id, passwordHash string, changedAt time.Time) error {
	if strings.TrimSpace(passwordHash) == "" {
		return store.ErrInvalid
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	user, ok := u.s.users[id]
	if !ok || user.TenantID != tenantID {
		return store.ErrNotFound
	}
	at := changedAt.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	user.PasswordHash = passwordHash
	user.PasswordChangedAt = &at
	u.s.users[id] = user
	return nil
}

func (u userStore) Delete(_ context.Context, tenantID, id string) error {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	user, ok := u.s.users[id]
	if !ok || user.TenantID != tenantID {
		return store.ErrNotFound
	}
	delete(u.s.users, id)
	delete(u.s.byEmail, user.Email)
	return nil
}

func (u userStore) CreateIdentity(_ context.Context, id *store.UserIdentity) error {
	if id == nil || id.UserID == "" || id.Provider == "" || id.Subject == "" {
		return store.ErrInvalid
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	key := id.Provider + "\x00" + id.Subject
	if _, ok := u.s.idents[key]; ok {
		return store.ErrConflict
	}
	cp := *id
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	u.s.idents[key] = cp
	*id = cp
	return nil
}

func (u userStore) GetIdentity(_ context.Context, provider, subject string) (*store.UserIdentity, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	id, ok := u.s.idents[provider+"\x00"+subject]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := id
	return &cp, nil
}

type sessionStore struct{ s *Store }

func (ss sessionStore) Create(_ context.Context, ses *store.Session) error {
	if ses == nil || ses.UserID == "" || ses.TenantID == "" || ses.Hash == "" {
		return store.ErrInvalid
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()
	if _, ok := ss.s.sessionHash[ses.Hash]; ok {
		return store.ErrConflict
	}
	cp := *ses
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if _, ok := ss.s.sessions[cp.ID]; ok {
		return store.ErrConflict
	}
	ss.s.sessions[cp.ID] = cp
	ss.s.sessionHash[cp.Hash] = cp.ID
	*ses = cp
	return nil
}

func (ss sessionStore) GetByHash(_ context.Context, hash string) (*store.Session, error) {
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()
	id, ok := ss.s.sessionHash[hash]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := ss.s.sessions[id]
	return &cp, nil
}

func (ss sessionStore) GetByID(_ context.Context, id string) (*store.Session, error) {
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()
	cp, ok := ss.s.sessions[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &cp, nil
}

func (ss sessionStore) Revoke(_ context.Context, id string, at time.Time) error {
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()
	ses, ok := ss.s.sessions[id]
	if !ok {
		return store.ErrNotFound
	}
	if ses.RevokedAt == nil {
		ts := at.UTC()
		ses.RevokedAt = &ts
		ss.s.sessions[id] = ses
	}
	return nil
}

func (ss sessionStore) RevokeAllForUser(_ context.Context, userID string, at time.Time) error {
	if userID == "" {
		return store.ErrInvalid
	}
	ss.s.mu.Lock()
	defer ss.s.mu.Unlock()
	ts := at.UTC()
	for id, ses := range ss.s.sessions {
		if ses.UserID != userID || ses.RevokedAt != nil {
			continue
		}
		ses.RevokedAt = &ts
		ss.s.sessions[id] = ses
	}
	return nil
}

type passwordResetStore struct{ s *Store }

func (p passwordResetStore) Create(_ context.Context, t *store.PasswordResetToken) error {
	if t == nil || t.UserID == "" || t.TenantID == "" || t.TokenHash == "" {
		return store.ErrInvalid
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	if _, ok := p.s.passwordResetHash[t.TokenHash]; ok {
		return store.ErrConflict
	}
	cp := *t
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if _, ok := p.s.passwordResets[cp.ID]; ok {
		return store.ErrConflict
	}
	p.s.passwordResets[cp.ID] = cp
	p.s.passwordResetHash[cp.TokenHash] = cp.ID
	*t = cp
	return nil
}

func (p passwordResetStore) GetByHash(_ context.Context, hash string) (*store.PasswordResetToken, error) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	id, ok := p.s.passwordResetHash[hash]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := p.s.passwordResets[id]
	return &cp, nil
}

func (p passwordResetStore) MarkUsed(_ context.Context, id string, at time.Time) error {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	tok, ok := p.s.passwordResets[id]
	if !ok {
		return store.ErrNotFound
	}
	if tok.UsedAt != nil {
		return store.ErrConflict
	}
	ts := at.UTC()
	tok.UsedAt = &ts
	p.s.passwordResets[id] = tok
	return nil
}

func (p passwordResetStore) UnmarkUsed(_ context.Context, id string) error {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	tok, ok := p.s.passwordResets[id]
	if !ok {
		return store.ErrNotFound
	}
	if tok.UsedAt == nil {
		return store.ErrConflict
	}
	tok.UsedAt = nil
	p.s.passwordResets[id] = tok
	return nil
}

func (p passwordResetStore) InvalidateUnusedForUser(_ context.Context, userID string, at time.Time, exceptID string) error {
	if userID == "" {
		return store.ErrInvalid
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	ts := at.UTC()
	for id, tok := range p.s.passwordResets {
		if tok.UserID != userID || tok.UsedAt != nil || id == exceptID {
			continue
		}
		tok.UsedAt = &ts
		p.s.passwordResets[id] = tok
	}
	return nil
}

func (p passwordResetStore) ReplaceUnused(_ context.Context, t *store.PasswordResetToken) error {
	if t == nil || t.UserID == "" || t.TenantID == "" || t.TokenHash == "" {
		return store.ErrInvalid
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	if _, ok := p.s.passwordResetHash[t.TokenHash]; ok {
		return store.ErrConflict
	}
	ts := t.CreatedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	for id, tok := range p.s.passwordResets {
		if tok.UserID != t.UserID || tok.UsedAt != nil {
			continue
		}
		tok.UsedAt = &ts
		p.s.passwordResets[id] = tok
	}
	cp := *t
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = ts
	}
	if _, ok := p.s.passwordResets[cp.ID]; ok {
		return store.ErrConflict
	}
	p.s.passwordResets[cp.ID] = cp
	p.s.passwordResetHash[cp.TokenHash] = cp.ID
	*t = cp
	return nil
}

// ConfirmPasswordReset claims the token, writes password_hash + password_changed_at
// atomically on the user document, then best-effort cleanup. No multi-doc txn.
func (s *Store) ConfirmPasswordReset(_ context.Context, c store.PasswordResetConfirm) error {
	if c.TokenID == "" || c.UserID == "" || c.TenantID == "" || strings.TrimSpace(c.NewPasswordHash) == "" {
		return store.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tok, ok := s.passwordResets[c.TokenID]
	if !ok {
		return store.ErrNotFound
	}
	if tok.UserID != c.UserID || tok.TenantID != c.TenantID {
		return store.ErrNotFound
	}
	at := c.At.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	if tok.UsedAt != nil {
		return store.ErrConflict
	}
	if !at.Before(tok.ExpiresAt) {
		return store.ErrConflict
	}
	user, ok := s.users[c.UserID]
	if !ok || user.TenantID != c.TenantID {
		return store.ErrNotFound
	}

	tok.UsedAt = &at
	s.passwordResets[c.TokenID] = tok

	if s.ConfirmFailStep == "password" || s.ConfirmFailStep == "unclaim" {
		if s.ConfirmFailStep == "unclaim" {
			return errors.New("memory: injected confirm failure at unclaim")
		}
		tok.UsedAt = nil
		s.passwordResets[c.TokenID] = tok
		return errors.New("memory: injected confirm failure at password")
	}

	user.PasswordHash = c.NewPasswordHash
	changed := at
	user.PasswordChangedAt = &changed
	s.users[c.UserID] = user

	if s.ConfirmFailStep == "cleanup" {
		return nil
	}

	for id, rt := range s.passwordResets {
		if rt.UserID != c.UserID || rt.UsedAt != nil || id == c.TokenID {
			continue
		}
		rt.UsedAt = &at
		s.passwordResets[id] = rt
	}
	for id, ses := range s.sessions {
		if ses.UserID != c.UserID || ses.RevokedAt != nil {
			continue
		}
		ses.RevokedAt = &at
		s.sessions[id] = ses
	}
	for id, ot := range s.oauthTokens {
		if ot.UserID != c.UserID || ot.RevokedAt != nil {
			continue
		}
		ot.RevokedAt = &at
		s.oauthTokens[id] = ot
	}
	return nil
}

type oauthClientStore struct{ s *Store }

func (o oauthClientStore) Create(_ context.Context, c *store.OAuthClient) error {
	if c == nil || strings.TrimSpace(c.ID) == "" || len(c.RedirectURIs) == 0 {
		return store.ErrInvalid
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if _, ok := o.s.oauthClients[c.ID]; ok {
		return store.ErrConflict
	}
	cp := *c
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if cp.RedirectURIs != nil {
		cp.RedirectURIs = append([]string(nil), cp.RedirectURIs...)
	}
	if cp.GrantTypes != nil {
		cp.GrantTypes = append([]string(nil), cp.GrantTypes...)
	}
	if cp.ResponseTypes != nil {
		cp.ResponseTypes = append([]string(nil), cp.ResponseTypes...)
	}
	o.s.oauthClients[cp.ID] = cp
	*c = cp
	return nil
}

func (o oauthClientStore) GetByID(_ context.Context, clientID string) (*store.OAuthClient, error) {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	c, ok := o.s.oauthClients[clientID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := c
	if cp.RedirectURIs != nil {
		cp.RedirectURIs = append([]string(nil), cp.RedirectURIs...)
	}
	if cp.GrantTypes != nil {
		cp.GrantTypes = append([]string(nil), cp.GrantTypes...)
	}
	if cp.ResponseTypes != nil {
		cp.ResponseTypes = append([]string(nil), cp.ResponseTypes...)
	}
	return &cp, nil
}

type oauthAuthCodeStore struct{ s *Store }

func (o oauthAuthCodeStore) Create(_ context.Context, c *store.OAuthAuthCode) error {
	if c == nil || c.Hash == "" || c.ClientID == "" || c.UserID == "" || c.TenantID == "" || c.RedirectURI == "" {
		return store.ErrInvalid
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if _, ok := o.s.oauthCodeHash[c.Hash]; ok {
		return store.ErrConflict
	}
	cp := *c
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if _, ok := o.s.oauthCodes[cp.ID]; ok {
		return store.ErrConflict
	}
	o.s.oauthCodes[cp.ID] = cp
	o.s.oauthCodeHash[cp.Hash] = cp.ID
	*c = cp
	return nil
}

func (o oauthAuthCodeStore) GetByHash(_ context.Context, hash string) (*store.OAuthAuthCode, error) {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	id, ok := o.s.oauthCodeHash[hash]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := o.s.oauthCodes[id]
	return &cp, nil
}

func (o oauthAuthCodeStore) MarkUsed(_ context.Context, id string, at time.Time, issuedRefreshID string) error {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	c, ok := o.s.oauthCodes[id]
	if !ok {
		return store.ErrNotFound
	}
	if c.UsedAt != nil {
		return store.ErrConflict
	}
	ts := at.UTC()
	c.UsedAt = &ts
	if issuedRefreshID != "" {
		c.IssuedRefreshID = issuedRefreshID
	}
	o.s.oauthCodes[id] = c
	return nil
}

type oauthTokenStore struct{ s *Store }

func (o oauthTokenStore) Create(_ context.Context, tok *store.OAuthToken) error {
	if tok == nil || tok.Hash == "" || tok.Kind == "" || tok.ClientID == "" || tok.UserID == "" || tok.TenantID == "" {
		return store.ErrInvalid
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	hk := tok.Kind + "|" + tok.Hash
	if _, ok := o.s.oauthTokenHash[hk]; ok {
		return store.ErrConflict
	}
	cp := *tok
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if _, ok := o.s.oauthTokens[cp.ID]; ok {
		return store.ErrConflict
	}
	o.s.oauthTokens[cp.ID] = cp
	o.s.oauthTokenHash[hk] = cp.ID
	*tok = cp
	return nil
}

func (o oauthTokenStore) GetByHash(_ context.Context, kind, hash string) (*store.OAuthToken, error) {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	id, ok := o.s.oauthTokenHash[kind+"|"+hash]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := o.s.oauthTokens[id]
	return &cp, nil
}

func (o oauthTokenStore) GetByID(_ context.Context, id string) (*store.OAuthToken, error) {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	cp, ok := o.s.oauthTokens[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &cp, nil
}

func (o oauthTokenStore) Revoke(_ context.Context, id string, at time.Time) error {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	tok, ok := o.s.oauthTokens[id]
	if !ok {
		return store.ErrNotFound
	}
	if tok.RevokedAt == nil {
		ts := at.UTC()
		tok.RevokedAt = &ts
		o.s.oauthTokens[id] = tok
	}
	return nil
}

func (o oauthTokenStore) RevokeIfActive(_ context.Context, id string, at time.Time) error {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	tok, ok := o.s.oauthTokens[id]
	if !ok {
		return store.ErrNotFound
	}
	if tok.RevokedAt != nil {
		return store.ErrConflict
	}
	ts := at.UTC()
	tok.RevokedAt = &ts
	o.s.oauthTokens[id] = tok
	return nil
}

func (o oauthTokenStore) RevokeFamily(_ context.Context, refreshID string, at time.Time) error {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if refreshID == "" {
		return store.ErrInvalid
	}
	ids := oauthFamilyIDs(o.s.oauthTokens, refreshID)
	if len(ids) == 0 {
		return store.ErrNotFound
	}
	ts := at.UTC()
	for id := range ids {
		tok := o.s.oauthTokens[id]
		if tok.RevokedAt == nil {
			tok.RevokedAt = &ts
			o.s.oauthTokens[id] = tok
		}
	}
	return nil
}

func (o oauthTokenStore) RevokeAllForUser(_ context.Context, userID string, at time.Time) error {
	if userID == "" {
		return store.ErrInvalid
	}
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	ts := at.UTC()
	for id, tok := range o.s.oauthTokens {
		if tok.UserID != userID || tok.RevokedAt != nil {
			continue
		}
		tok.RevokedAt = &ts
		o.s.oauthTokens[id] = tok
	}
	return nil
}

func (o oauthTokenStore) RetainUntil(_ context.Context, id string, until time.Time) error {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	tok, ok := o.s.oauthTokens[id]
	if !ok {
		return store.ErrNotFound
	}
	until = until.UTC()
	if until.After(tok.ExpiresAt) {
		tok.ExpiresAt = until
		o.s.oauthTokens[id] = tok
	}
	return nil
}

func oauthFamilyIDs(tokens map[string]store.OAuthToken, root string) map[string]struct{} {
	marked := map[string]struct{}{root: {}}
	changed := true
	for changed {
		changed = false
		for _, tok := range tokens {
			if _, ok := marked[tok.ID]; ok {
				continue
			}
			if tok.ParentRefreshID != "" {
				if _, ok := marked[tok.ParentRefreshID]; ok {
					marked[tok.ID] = struct{}{}
					changed = true
					continue
				}
			}
			if tok.RefreshTokenID != "" {
				if _, ok := marked[tok.RefreshTokenID]; ok {
					marked[tok.ID] = struct{}{}
					changed = true
				}
			}
		}
	}
	out := map[string]struct{}{}
	for id := range marked {
		if _, ok := tokens[id]; ok {
			out[id] = struct{}{}
		}
	}
	return out
}

type tokenStore struct{ s *Store }

func (t tokenStore) Create(_ context.Context, tok *store.Token) error {
	if tok == nil || tok.TenantID == "" || tok.Hash == "" || tok.Kind == "" {
		return store.ErrInvalid
	}
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	hk := string(tok.Kind) + "|" + tok.Hash
	if _, ok := t.s.tokenHash[hk]; ok {
		return store.ErrConflict
	}
	cp := *tok
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if _, ok := t.s.tokens[cp.ID]; ok {
		return store.ErrConflict
	}
	t.s.tokens[cp.ID] = cp
	t.s.tokenHash[hk] = cp.ID
	*tok = cp
	return nil
}

func (t tokenStore) GetByID(_ context.Context, tenantID, id string) (*store.Token, error) {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	tok, ok := t.s.tokens[id]
	if !ok || tok.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	cp := tok
	return &cp, nil
}

func (t tokenStore) GetByHash(_ context.Context, kind store.TokenKind, hash string) (*store.Token, error) {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	id, ok := t.s.tokenHash[string(kind)+"|"+hash]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := t.s.tokens[id]
	return &cp, nil
}

func (t tokenStore) ListByTenant(_ context.Context, tenantID string, kind store.TokenKind) ([]store.Token, error) {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	out := make([]store.Token, 0)
	for _, tok := range t.s.tokens {
		if tok.TenantID == tenantID && tok.Kind == kind {
			out = append(out, tok)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (t tokenStore) Revoke(_ context.Context, tenantID, id string, at time.Time) error {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	tok, ok := t.s.tokens[id]
	if !ok || tok.TenantID != tenantID {
		return store.ErrNotFound
	}
	tok.RevokedAt = &at
	t.s.tokens[id] = tok
	return nil
}

func (t tokenStore) TouchLastUsed(_ context.Context, tenantID, id string, at time.Time) error {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	tok, ok := t.s.tokens[id]
	if !ok || tok.TenantID != tenantID {
		return store.ErrNotFound
	}
	tok.LastUsedAt = &at
	t.s.tokens[id] = tok
	return nil
}

type machineStore struct{ s *Store }

func machineKey(tenantID, machineID string) string { return tenantID + "|" + machineID }

func (m machineStore) Upsert(_ context.Context, mach *store.Machine) error {
	if mach == nil || mach.TenantID == "" || mach.ID == "" {
		return store.ErrInvalid
	}
	m.s.mu.Lock()
	defer m.s.mu.Unlock()
	cp := *mach
	m.s.machines[machineKey(cp.TenantID, cp.ID)] = cp
	return nil
}

func (m machineStore) Get(_ context.Context, tenantID, machineID string) (*store.Machine, error) {
	m.s.mu.Lock()
	defer m.s.mu.Unlock()
	mach, ok := m.s.machines[machineKey(tenantID, machineID)]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := mach
	return &cp, nil
}

func (m machineStore) ListByTenant(_ context.Context, tenantID string) ([]store.Machine, error) {
	m.s.mu.Lock()
	defer m.s.mu.Unlock()
	out := make([]store.Machine, 0)
	for _, mach := range m.s.machines {
		if mach.TenantID == tenantID {
			out = append(out, mach)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

type policyStore struct{ s *Store }

func (p policyStore) Get(_ context.Context, tenantID, machineID string) (*store.Policy, error) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	pol, ok := p.s.policies[machineKey(tenantID, machineID)]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := clonePolicyValue(pol)
	return &cp, nil
}

func (p policyStore) Put(_ context.Context, pol *store.Policy, expectedVersion int32) error {
	if pol == nil || pol.TenantID == "" || pol.MachineID == "" {
		return store.ErrInvalid
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	key := machineKey(pol.TenantID, pol.MachineID)
	cur, ok := p.s.policies[key]
	if !ok {
		if expectedVersion != 0 {
			return store.ErrConflict
		}
		cp := clonePolicyValue(*pol)
		cp.Version = 1
		if cp.UpdatedAt.IsZero() {
			cp.UpdatedAt = time.Now().UTC()
		}
		p.s.policies[key] = cp
		*pol = cp
		return nil
	}
	if cur.Version != expectedVersion {
		return store.ErrConflict
	}
	cp := clonePolicyValue(*pol)
	cp.Version = cur.Version + 1
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	p.s.policies[key] = cp
	*pol = cp
	return nil
}

func (p policyStore) UpdateSourceRev(_ context.Context, tenantID, machineID string, rev *store.PolicySourceRev, at time.Time) error {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	key := machineKey(tenantID, machineID)
	cur, ok := p.s.policies[key]
	if !ok {
		return store.ErrNotFound
	}
	cp := clonePolicyValue(cur)
	if rev != nil {
		r := *rev
		if rev.ProfileVersions != nil {
			r.ProfileVersions = make(map[string]int32, len(rev.ProfileVersions))
			for k, v := range rev.ProfileVersions {
				r.ProfileVersions[k] = v
			}
		}
		cp.SourceRev = &r
	} else {
		cp.SourceRev = nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	cp.UpdatedAt = at.UTC()
	p.s.policies[key] = cp
	return nil
}

func clonePolicyValue(pol store.Policy) store.Policy {
	cp := pol
	if pol.Document != nil {
		cp.Document = append(json.RawMessage(nil), pol.Document...)
	}
	if pol.SourceRev != nil {
		rev := *pol.SourceRev
		if pol.SourceRev.ProfileVersions != nil {
			rev.ProfileVersions = make(map[string]int32, len(pol.SourceRev.ProfileVersions))
			for k, v := range pol.SourceRev.ProfileVersions {
				rev.ProfileVersions[k] = v
			}
		}
		cp.SourceRev = &rev
	}
	return cp
}

type assignmentStore struct{ s *Store }

func (a assignmentStore) Get(_ context.Context, tenantID, machineID string) (*store.Assignment, error) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	as, ok := a.s.assignments[machineKey(tenantID, machineID)]
	if !ok {
		return nil, store.ErrNotFound
	}
	return cloneAssignment(as), nil
}

func (a assignmentStore) Put(_ context.Context, as *store.Assignment, expectedVersion int32) error {
	if as == nil || as.TenantID == "" || as.MachineID == "" {
		return store.ErrInvalid
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	key := machineKey(as.TenantID, as.MachineID)
	cur, ok := a.s.assignments[key]
	if !ok {
		if expectedVersion != 0 {
			return store.ErrConflict
		}
		cp := cloneAssignmentValue(*as)
		cp.Version = 1
		if cp.UpdatedAt.IsZero() {
			cp.UpdatedAt = time.Now().UTC()
		}
		a.s.assignments[key] = cp
		*as = cp
		return nil
	}
	if cur.Version != expectedVersion {
		return store.ErrConflict
	}
	cp := cloneAssignmentValue(*as)
	cp.Version = cur.Version + 1
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = time.Now().UTC()
	}
	a.s.assignments[key] = cp
	*as = cp
	return nil
}

func (a assignmentStore) ListAll(_ context.Context) ([]store.Assignment, error) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	out := make([]store.Assignment, 0, len(a.s.assignments))
	for _, as := range a.s.assignments {
		out = append(out, *cloneAssignment(as))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].MachineID < out[j].MachineID
	})
	return out, nil
}

func (a assignmentStore) ListByProfile(_ context.Context, profileID string) ([]store.Assignment, error) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	var out []store.Assignment
	for _, as := range a.s.assignments {
		for _, id := range as.ProfileIDs {
			if id == profileID {
				out = append(out, *cloneAssignment(as))
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].MachineID < out[j].MachineID
	})
	return out, nil
}

func cloneAssignment(as store.Assignment) *store.Assignment {
	cp := cloneAssignmentValue(as)
	return &cp
}

func cloneAssignmentValue(as store.Assignment) store.Assignment {
	cp := as
	if as.ProfileIDs != nil {
		cp.ProfileIDs = append([]string(nil), as.ProfileIDs...)
	}
	if as.Overrides != nil {
		cp.Overrides = make([]store.ProfileSetting, len(as.Overrides))
		for i, s := range as.Overrides {
			cp.Overrides[i] = store.ProfileSetting{
				DefinitionID: s.DefinitionID,
				State:        s.State,
				Params:       cloneParams(s.Params),
			}
		}
	}
	return cp
}

type definitionStore struct{ s *Store }

func (d definitionStore) Upsert(_ context.Context, def *store.PolicyDefinition) error {
	if def == nil || strings.TrimSpace(def.ID) == "" {
		return store.ErrInvalid
	}
	d.s.mu.Lock()
	defer d.s.mu.Unlock()
	cp := *def
	cp.ID = strings.TrimSpace(def.ID)
	if cp.ParamsSchema != nil {
		cp.ParamsSchema = append(json.RawMessage(nil), def.ParamsSchema...)
	}
	if def.Emits != nil {
		cp.Emits = append([]string(nil), def.Emits...)
	}
	if cur, ok := d.s.definitions[cp.ID]; ok && cur.ImportRev == cp.ImportRev {
		return nil // identical rev → no-op
	}
	d.s.definitions[cp.ID] = cp
	return nil
}

func (d definitionStore) Get(_ context.Context, id string) (*store.PolicyDefinition, error) {
	d.s.mu.Lock()
	defer d.s.mu.Unlock()
	def, ok := d.s.definitions[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return cloneDefinition(def), nil
}

func (d definitionStore) List(_ context.Context) ([]store.PolicyDefinition, error) {
	d.s.mu.Lock()
	defer d.s.mu.Unlock()
	out := make([]store.PolicyDefinition, 0, len(d.s.definitions))
	for _, def := range d.s.definitions {
		out = append(out, *cloneDefinition(def))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (d definitionStore) Search(_ context.Context, q string) ([]store.PolicyDefinition, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return d.List(context.Background())
	}
	needle := strings.ToLower(q)
	d.s.mu.Lock()
	defer d.s.mu.Unlock()
	out := make([]store.PolicyDefinition, 0)
	for _, def := range d.s.definitions {
		if strings.Contains(strings.ToLower(def.ID), needle) ||
			strings.Contains(strings.ToLower(def.DisplayName), needle) ||
			strings.Contains(strings.ToLower(def.Explain), needle) {
			out = append(out, *cloneDefinition(def))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func cloneDefinition(def store.PolicyDefinition) *store.PolicyDefinition {
	cp := def
	if def.ParamsSchema != nil {
		cp.ParamsSchema = append(json.RawMessage(nil), def.ParamsSchema...)
	}
	if def.Emits != nil {
		cp.Emits = append([]string(nil), def.Emits...)
	}
	return &cp
}

type profileStore struct{ s *Store }

func (p profileStore) Upsert(_ context.Context, prof *store.Profile) error {
	if prof == nil || strings.TrimSpace(prof.ID) == "" {
		return store.ErrInvalid
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	cp := cloneProfileValue(*prof)
	cp.ID = strings.TrimSpace(prof.ID)
	if cur, ok := p.s.profiles[cp.ID]; ok && cur.ImportRev == cp.ImportRev {
		return nil // identical rev → no-op
	}
	p.s.profiles[cp.ID] = cp
	return nil
}

func (p profileStore) Get(_ context.Context, id string) (*store.Profile, error) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	prof, ok := p.s.profiles[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return cloneProfile(prof), nil
}

func (p profileStore) List(_ context.Context) ([]store.Profile, error) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	out := make([]store.Profile, 0, len(p.s.profiles))
	for _, prof := range p.s.profiles {
		out = append(out, *cloneProfile(prof))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (p profileStore) Delete(_ context.Context, id string) error {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	prof, ok := p.s.profiles[id]
	if !ok {
		return store.ErrNotFound
	}
	if prof.Source == store.ProfileSourceBuiltin {
		return store.ErrConflict
	}
	delete(p.s.profiles, id)
	return nil
}

func cloneProfile(prof store.Profile) *store.Profile {
	cp := cloneProfileValue(prof)
	return &cp
}

func cloneProfileValue(prof store.Profile) store.Profile {
	cp := prof
	if prof.Settings != nil {
		cp.Settings = make([]store.ProfileSetting, len(prof.Settings))
		for i, s := range prof.Settings {
			cp.Settings[i] = store.ProfileSetting{
				DefinitionID: s.DefinitionID,
				State:        s.State,
				Params:       cloneParams(s.Params),
			}
		}
	}
	return cp
}

func cloneParams(params map[string]any) map[string]any {
	if params == nil {
		return nil
	}
	// Deep-ish copy via JSON so nested slices/maps are independent.
	raw, err := json.Marshal(params)
	if err != nil {
		out := make(map[string]any, len(params))
		for k, v := range params {
			out[k] = v
		}
		return out
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		out = make(map[string]any, len(params))
		for k, v := range params {
			out[k] = v
		}
	}
	return out
}

type jobStore struct{ s *Store }

func (j jobStore) Create(_ context.Context, job *store.Job) error {
	if job == nil || job.TenantID == "" || job.MachineID == "" {
		return store.ErrInvalid
	}
	if job.ExpiresAt.IsZero() {
		return store.ErrInvalid
	}
	if len(job.Payload) > store.JobIOMaxBytes {
		return store.ErrInvalid
	}
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	cp := *job
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.Status == "" {
		cp.Status = store.JobPending
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	cp.ExpiresAt = cp.ExpiresAt.UTC()
	if _, ok := j.s.jobs[cp.ID]; ok {
		return store.ErrConflict
	}
	j.s.jobs[cp.ID] = cp
	*job = cp
	return nil
}

func (j jobStore) Get(_ context.Context, tenantID, id string) (*store.Job, error) {
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	job, ok := j.s.jobs[id]
	if !ok || job.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	cp := job
	return &cp, nil
}

func (j jobStore) ListByMachine(_ context.Context, tenantID, machineID string) ([]store.Job, error) {
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	out := make([]store.Job, 0)
	for _, job := range j.s.jobs {
		if job.TenantID == tenantID && job.MachineID == machineID {
			out = append(out, job)
		}
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].CreatedAt.Equal(out[k].CreatedAt) {
			return out[i].ID < out[k].ID
		}
		return out[i].CreatedAt.Before(out[k].CreatedAt)
	})
	return out, nil
}

func (j jobStore) Claim(_ context.Context, tenantID, machineID, id string, at time.Time) (*store.Job, error) {
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	job, ok := j.s.jobs[id]
	if !ok || job.TenantID != tenantID || job.MachineID != machineID {
		return nil, store.ErrNotFound
	}
	at = at.UTC()
	if job.Status == store.JobPending && !job.ExpiresAt.After(at) {
		job.Status = store.JobTimedOut
		job.FinishedAt = &at
		j.s.jobs[id] = job
		return nil, store.ErrConflict
	}
	if job.Status != store.JobPending {
		return nil, store.ErrConflict
	}
	job.Status = store.JobRunning
	job.ClaimedAt = &at
	j.s.jobs[id] = job
	cp := job
	return &cp, nil
}

func (j jobStore) Complete(_ context.Context, tenantID, machineID, id string, result store.JobResult) error {
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	job, ok := j.s.jobs[id]
	if !ok || job.TenantID != tenantID || job.MachineID != machineID {
		return store.ErrNotFound
	}
	if job.Status != store.JobRunning {
		return store.ErrConflict
	}
	if len(result.Stdout) > store.JobIOMaxBytes || len(result.Stderr) > store.JobIOMaxBytes {
		return store.ErrInvalid
	}
	switch result.Status {
	case store.JobSucceeded, store.JobFailed:
	default:
		return store.ErrInvalid
	}
	job.Status = result.Status
	job.ExitCode = result.ExitCode
	job.Stdout = result.Stdout
	job.Stderr = result.Stderr
	job.DurationMS = result.DurationMS
	fin := result.FinishedAt.UTC()
	job.FinishedAt = &fin
	j.s.jobs[id] = job
	return nil
}

func (j jobStore) Cancel(_ context.Context, tenantID, id string, at time.Time) error {
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	job, ok := j.s.jobs[id]
	if !ok || job.TenantID != tenantID {
		return store.ErrNotFound
	}
	if job.Status != store.JobPending {
		return store.ErrConflict
	}
	at = at.UTC()
	job.Status = store.JobCanceled
	job.FinishedAt = &at
	j.s.jobs[id] = job
	return nil
}

func (j jobStore) ListPendingIDs(_ context.Context, tenantID, machineID string, now time.Time) ([]string, error) {
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	now = now.UTC()
	out := make([]string, 0)
	for id, job := range j.s.jobs {
		if job.TenantID != tenantID || job.MachineID != machineID || job.Status != store.JobPending {
			continue
		}
		if !job.ExpiresAt.After(now) {
			job.Status = store.JobTimedOut
			fin := now
			job.FinishedAt = &fin
			j.s.jobs[id] = job
			continue
		}
		out = append(out, job.ID)
	}
	sort.Strings(out)
	return out, nil
}

type eventStore struct{ s *Store }

func eventKey(tenantID, machineID, eventID string) string {
	return tenantID + "|" + machineID + "|" + eventID
}

func (e eventStore) InsertBatch(_ context.Context, events []store.Event) error {
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	seen := make(map[string]struct{}, len(events))
	for i := range events {
		ev := events[i]
		if ev.TenantID == "" || ev.MachineID == "" || ev.EventID == "" {
			return store.ErrInvalid
		}
		key := eventKey(ev.TenantID, ev.MachineID, ev.EventID)
		if _, ok := seen[key]; ok {
			continue // within-batch idempotent skip
		}
		seen[key] = struct{}{}
		if _, ok := e.s.events[key]; ok {
			continue // across-batch idempotent skip
		}
		if ev.ID == "" {
			ev.ID = uuid.NewString()
		}
		e.s.events[key] = ev
		events[i] = ev
	}
	return nil
}

func (e eventStore) List(_ context.Context, q store.EventQuery) (store.EventPage, error) {
	e.s.mu.Lock()
	defer e.s.mu.Unlock()

	var cursorTS time.Time
	var cursorEventID string
	if q.Cursor != "" {
		ts, id, err := store.DecodeEventCursor(q.Cursor)
		if err != nil {
			return store.EventPage{}, err
		}
		cursorTS, cursorEventID = ts, id
	}

	out := make([]store.Event, 0)
	for _, ev := range e.s.events {
		if ev.TenantID != q.TenantID || ev.MachineID != q.MachineID {
			continue
		}
		if q.Type != "" && ev.Type != q.Type {
			continue
		}
		if q.From != nil && ev.TS.Before(*q.From) {
			continue
		}
		if q.To != nil && !ev.TS.Before(*q.To) {
			continue
		}
		if q.Cursor != "" && !store.EventAfterCursor(ev, cursorTS, cursorEventID) {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool {
		return store.CompareEvents(out[i], out[j]) < 0
	})

	limit := q.Limit
	if limit <= 0 {
		limit = store.EventListDefaultLimit
	}
	page := store.EventPage{Events: out}
	if len(out) > limit {
		last := out[limit-1]
		page.Events = out[:limit]
		page.NextCursor = store.EncodeEventCursor(last.TS, last.EventID)
	}
	return page, nil
}

type auditStore struct{ s *Store }

func (a auditStore) Append(_ context.Context, entry *store.AuditEntry) error {
	if entry == nil || entry.TenantID == "" || entry.Action == "" {
		return store.ErrInvalid
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	cp := *entry
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if cp.Details != nil {
		cp.Details = copyStringMap(cp.Details)
	}
	a.s.audits = append(a.s.audits, cp)
	*entry = cp
	return nil
}

func (a auditStore) ListByTenant(_ context.Context, tenantID string, limit int) ([]store.AuditEntry, error) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	out := make([]store.AuditEntry, 0)
	for _, e := range a.s.audits {
		if e.TenantID == tenantID {
			cp := e
			if e.Details != nil {
				cp.Details = copyStringMap(e.Details)
			}
			out = append(out, cp)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

type factStore struct{ s *Store }

func factKey(tenantID, machineID, streamID string, seq int64, idx int32) string {
	return tenantID + "|" + machineID + "|" + streamID + "|" +
		strconv.FormatInt(seq, 10) + "|" + strconv.FormatInt(int64(idx), 10)
}

func (f factStore) InsertBatch(_ context.Context, facts []store.Fact) (int, error) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	inserted := 0
	for i := range facts {
		ft := facts[i]
		if ft.TenantID == "" || ft.MachineID == "" || ft.StreamID == "" {
			return inserted, store.ErrInvalid
		}
		key := factKey(ft.TenantID, ft.MachineID, ft.StreamID, ft.Seq, ft.Idx)
		if _, ok := f.s.facts[key]; ok {
			continue
		}
		if ft.ID == "" {
			ft.ID = uuid.NewString()
		}
		if ft.Data != nil {
			ft.Data = append(json.RawMessage(nil), ft.Data...)
		}
		f.s.facts[key] = ft
		facts[i] = ft
		inserted++
	}
	if inserted > 0 && f.s.AfterFactInsertErr != nil {
		return inserted, f.s.AfterFactInsertErr
	}
	return inserted, nil
}

func (f factStore) List(_ context.Context, q store.FactQuery) (store.FactPage, error) {
	if q.TenantID == "" || q.MachineID == "" {
		return store.FactPage{}, store.ErrInvalid
	}
	if q.From.IsZero() || q.To.IsZero() || !q.From.Before(q.To) {
		return store.FactPage{}, store.ErrInvalid
	}

	f.s.mu.Lock()
	defer f.s.mu.Unlock()

	var cursorTS time.Time
	var cursorID string
	if q.Cursor != "" {
		ts, id, err := store.DecodeFactCursor(q.Cursor)
		if err != nil {
			return store.FactPage{}, err
		}
		cursorTS, cursorID = ts, id
	}

	out := make([]store.Fact, 0)
	for _, ft := range f.s.facts {
		if ft.TenantID != q.TenantID || ft.MachineID != q.MachineID {
			continue
		}
		if q.Kind != "" && ft.Kind != q.Kind {
			continue
		}
		if ft.TS.Before(q.From) || !ft.TS.Before(q.To) {
			continue
		}
		if q.MinTSServer != nil && ft.TSServer.Before(*q.MinTSServer) {
			continue
		}
		if q.Cursor != "" && !store.FactAfterCursor(ft, cursorTS, cursorID) {
			continue
		}
		cp := ft
		if ft.Data != nil {
			cp.Data = append(json.RawMessage(nil), ft.Data...)
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return store.CompareFacts(out[i], out[j]) < 0
	})

	limit := q.Limit
	if limit <= 0 {
		limit = store.FactListDefaultLimit
	}
	page := store.FactPage{Facts: out}
	if len(out) > limit {
		last := out[limit-1]
		page.Facts = out[:limit]
		page.NextCursor = store.EncodeFactCursor(last.TS, last.ID)
	}
	return page, nil
}

// FactCount returns the number of stored facts (test helper).
func (s *Store) FactCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.facts)
}

// FactsSnapshot returns a copy of all stored facts (test helper).
func (s *Store) FactsSnapshot() []store.Fact {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.Fact, 0, len(s.facts))
	for _, ft := range s.facts {
		cp := ft
		if ft.Data != nil {
			cp.Data = append(json.RawMessage(nil), ft.Data...)
		}
		out = append(out, cp)
	}
	return out
}

type usageStore struct{ s *Store }

func (u usageStore) Apply(_ context.Context, tenantID, machineID, streamID string, seq int64, deltas []store.UsageDelta) (int, error) {
	if tenantID == "" || machineID == "" || streamID == "" {
		return 0, store.ErrInvalid
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	updated := 0
	for _, d := range deltas {
		if d.Date == "" || d.Bucket == "" || d.Seconds == 0 {
			continue
		}
		id := tenantID + "|" + machineID + "|" + d.Date + "|" + d.Bucket
		row, ok := u.s.usage[id]
		if !ok {
			row = usageRow{
				UsageDaily: store.UsageDaily{
					TenantID: tenantID, MachineID: machineID,
					Date: d.Date, TimeZone: d.TimeZone, Bucket: d.Bucket,
				},
				HW: make(map[string]int64),
			}
		}
		if row.HW == nil {
			row.HW = make(map[string]int64)
		}
		if hw, exists := row.HW[streamID]; exists && hw >= seq {
			u.s.usage[id] = row
			continue // already applied
		}
		row.Seconds += d.Seconds
		row.TimeZone = d.TimeZone
		row.HW[streamID] = seq
		u.s.usage[id] = row
		updated++
	}
	return updated, nil
}

func (u usageStore) ListByMachine(_ context.Context, tenantID, machineID, date string) ([]store.UsageDaily, error) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	out := make([]store.UsageDaily, 0)
	for _, row := range u.s.usage {
		if row.TenantID != tenantID || row.MachineID != machineID || row.Date != date {
			continue
		}
		cp := row.UsageDaily
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bucket < out[j].Bucket })
	return out, nil
}
