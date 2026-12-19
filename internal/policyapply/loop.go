package policyapply

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/factsq"
	"github.com/barzoj/dad-joke/internal/installer"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/tzmap"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

// Logger is a minimal log sink.
type Logger interface {
	Log(format string, args ...any)
}

// NopLogger discards logs.
type NopLogger struct{}

// Log implements Logger.
func (NopLogger) Log(string, ...any) {}

// WriterLogger logs to stderr-style writers.
type WriterLogger struct {
	Printf func(format string, args ...any)
}

// Log implements Logger.
func (l WriterLogger) Log(format string, args ...any) {
	if l.Printf != nil {
		l.Printf(format+"\n", args...)
	}
}

// Applied holds the last cleanly applied policy version for heartbeats.
type Applied struct {
	n atomic.Int32
}

// Get returns the applied version.
func (a *Applied) Get() int32 {
	if a == nil {
		return 0
	}
	return a.n.Load()
}

// Set stores the applied version.
func (a *Applied) Set(v int32) {
	if a == nil {
		return
	}
	a.n.Store(v)
}

// ClientFactory builds an AgentAPI client for a validated backend URL.
type ClientFactory func(backendURL string) (API, error)

// API is the subset of the generated AgentAPI client used to fetch policy.
type API interface {
	GetPolicyWithResponse(ctx context.Context, params *agentapi.GetPolicyParams, reqEditors ...agentapi.RequestEditorFn) (*agentapi.GetPolicyResponse, error)
}

// BuildEnqueuer stores immutable fact batches.
type BuildEnqueuer interface {
	StreamID() string
	EnqueueBuild(build func(streamID string, seq int64, dropped factsq.Dropped) ([]byte, error)) (seq int64, dropped factsq.Dropped, err error)
}

// Loop reconciles desired Administrative Templates when heartbeat reports a
// newer desired_policy_version, and periodically restores drifted owned state.
// Apply (desired-version and drift) is serialized on mu.
type Loop struct {
	ConfigPath string
	Config     *config.Config
	Log        Logger
	Queue      BuildEnqueuer
	Applied    *Applied
	Paths      Paths
	Host       Host
	HTTPClient *http.Client
	NewClient  ClientFactory
	Zone       func() (iana string, offsetMinutes int32)
	Now        func() time.Time
	// Location is the machine wall-clock zone for logon-hours local↔GMT
	// equal-skip/drift compare (nil → time.Local). Tests inject a fixed zone.
	Location *time.Location
	// Clock drives drift / logon-hours enforce ticks (tests inject a fake).
	Clock Clock
	// DriftInterval overrides the default 5m cadence when > 0 (unit/E2E tests).
	DriftInterval time.Duration
	// EnforceConfirmTimeout bounds the wait for AppLocker 8001 before
	// scheduled terminate (0 → defaultEnforceConfirmTimeout). Tests inject short values.
	EnforceConfirmTimeout time.Duration
	// EnforceConfirmPoll is the 8001 poll interval while waiting (0 → default).
	EnforceConfirmPoll time.Duration

	mu      sync.Mutex
	desired atomic.Int32
	wake    chan struct{}
	logoffs *logoffOnce
	schedMu sync.Mutex
	sched   *scheduledRuntime

	lastDoc    policy.Document
	lastDocRaw json.RawMessage
	lastDocOK  bool
}

// New returns a production policy apply loop sharing the facts queue and
// applied-version store with heartbeat.
func New(q BuildEnqueuer, applied *Applied) *Loop {
	if applied == nil {
		applied = &Applied{}
	}
	return &Loop{
		ConfigPath: installer.DefaultPaths().ConfigPath,
		Queue:      q,
		Applied:    applied,
		Paths:      DefaultPaths(),
		Log: WriterLogger{Printf: func(format string, args ...any) {
			_, _ = fmt.Fprintf(os.Stderr, format, args...)
		}},
		wake: make(chan struct{}, 1),
	}
}

// NotifyDesired is the heartbeat sink. It must not block.
func (l *Loop) NotifyDesired(version int32) {
	if l == nil {
		return
	}
	l.desired.Store(version)
	if l.wake == nil {
		return
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Run implements service.Agent.
func (l *Loop) Run(ctx context.Context) error {
	l.init()
	l.loadApplied()
	l.safeReconcile(ctx)
	// Schedule drift / enforce independently of wake: heartbeat NotifyDesired
	// fires every few seconds and must not reset these timers (or drift never runs).
	driftTimer := l.clock().After(l.driftInterval())
	enforceTimer := l.clock().After(logonHoursEnforceInterval)
	for {
		select {
		case <-ctx.Done():
			l.logf("policyapply: loop stopping")
			return ctx.Err()
		case <-l.wake:
			l.safeReconcile(ctx)
		case <-driftTimer:
			l.safeDrift(ctx)
			driftTimer = l.clock().After(l.driftInterval())
		case <-enforceTimer:
			l.safeEnforcePolicy(ctx)
			enforceTimer = l.clock().After(logonHoursEnforceInterval)
		}
	}
}

func (l *Loop) init() {
	if l.Log == nil {
		l.Log = NopLogger{}
	}
	if l.wake == nil {
		l.wake = make(chan struct{}, 1)
	}
	if l.Applied == nil {
		l.Applied = &Applied{}
	}
	if l.NewClient == nil {
		l.NewClient = l.defaultNewClient
	}
	if l.Host == nil {
		l.Host = defaultHost()
	}
	if l.ConfigPath == "" {
		l.ConfigPath = installer.DefaultPaths().ConfigPath
	}
}

func (l *Loop) host() Host {
	if l.Host == nil {
		l.Host = defaultHost()
	}
	return l.Host
}

func (l *Loop) paths() Paths {
	p := l.Paths
	if p.DataDir == "" {
		p.DataDir = installer.DefaultPaths().DataDir
	}
	if p.GroupPolicyRoot == "" {
		p.GroupPolicyRoot = defaultMachineGPO
	}
	if p.GroupPolicyUsersRoot == "" {
		p.GroupPolicyUsersRoot = defaultUserGPO
	}
	return p
}

func (l *Loop) logf(format string, args ...any) {
	if l.Log != nil {
		l.Log.Log(format, args...)
	}
}

func (l *Loop) loadApplied() {
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil {
		l.logf("policyapply: load manifest failed (fail closed): %v", err)
		return
	}
	l.Applied.Set(man.AppliedVersion)
}

func (l *Loop) safeReconcile(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	if err := l.reconcile(ctx); err != nil {
		l.logf("policyapply: reconcile failed (continuing): %v", err)
	}
}

func (l *Loop) reconcile(ctx context.Context) error {
	l.mu.Lock()
	now, evals, quotas, err := l.applyDesiredLocked(ctx)
	doc, lastOK := l.appliedDocLocked()
	l.mu.Unlock()
	if err != nil {
		return err
	}
	// Failed apply returns a zero snapshot with a nil error. Do not run edges
	// then: pruneQuotaWarnKeys would treat nil quotas as disarmed and re-toast.
	if lastOK && !now.IsZero() {
		if e := l.scheduledEdges(ctx, doc, now, evals, quotas); e != nil {
			l.logf("policyapply: scheduled edges after apply: %v", e)
		}
	}
	return nil
}

func (l *Loop) loadConfig() (config.Config, error) {
	if l.Config != nil {
		if err := l.Config.Validate(); err != nil {
			return config.Config{}, err
		}
		return *l.Config, nil
	}
	return config.LoadFile(l.ConfigPath)
}

func (l *Loop) emitResult(cfg config.Config, version int32, ok bool, errMsg string) {
	if l.Queue == nil {
		return
	}
	data := agentapi.FactData{
		Version: &version,
		Ok:      &ok,
	}
	if !ok && errMsg != "" {
		title := truncateRunes(errMsg, 256)
		data.Title = &title
	}
	l.enqueueFact(cfg, agentapi.FactItem{
		Ts:     l.now().UTC(),
		Kind:   agentapi.PolicyResult,
		Plugin: pluginName,
		DurS:   0,
		Data:   data,
	})
}

func (l *Loop) emitLogoffFact(userSID string, sessionID uint32) {
	cfg, err := l.loadConfig()
	if err != nil {
		l.logf("policyapply: skip logoff fact (config): %v", err)
		return
	}
	title := truncateRunes(fmt.Sprintf("logon_hours logoff %s session %d", userSID, sessionID), 256)
	ok := true
	sess := fmt.Sprintf("%d", sessionID)
	l.enqueueFact(cfg, agentapi.FactItem{
		Ts:     l.now().UTC(),
		Kind:   agentapi.PolicyResult,
		Plugin: pluginName,
		DurS:   0,
		Data: agentapi.FactData{
			Ok:        &ok,
			Title:     &title,
			SessionId: &sess,
		},
	})
}

func (l *Loop) emitLogonWarnFact(userSID string, mins int, at time.Time) {
	cfg, err := l.loadConfig()
	if err != nil {
		l.logf("policyapply: skip logon_hours warn fact (config): %v", err)
		return
	}
	title := truncateRunes(fmt.Sprintf(
		"logon_hours warn %s in %d min at=%s",
		userSID, mins, at.UTC().Format(time.RFC3339),
	), 256)
	ok := true
	l.enqueueFact(cfg, agentapi.FactItem{
		Ts:      l.now().UTC(),
		Kind:    agentapi.PolicyResult,
		Plugin:  pluginName,
		DurS:    0,
		UserSid: &userSID,
		Data: agentapi.FactData{
			Ok:    &ok,
			Title: &title,
		},
	})
}

func (l *Loop) enqueueFact(cfg config.Config, item agentapi.FactItem) {
	if l.Queue == nil {
		return
	}
	zone := "UTC"
	var offset int32
	if l.Zone != nil {
		zone, offset = l.Zone()
	} else {
		zone, offset = tzmap.Resolve(l.now())
	}
	var machineID openapi_types.UUID
	if err := machineID.UnmarshalText([]byte(cfg.MachineID)); err != nil {
		l.logf("policyapply: skip fact (machine_id): %v", err)
		return
	}
	now := item.Ts
	if now.IsZero() {
		now = l.now().UTC()
		item.Ts = now
	}
	_, _, err := l.Queue.EnqueueBuild(func(streamID string, seq int64, dropped factsq.Dropped) ([]byte, error) {
		sid, err := parseUUID(streamID)
		if err != nil {
			return nil, err
		}
		body := agentapi.PostFactsRequest{
			MachineId:        machineID,
			StreamId:         sid,
			Seq:              seq,
			SentAt:           now,
			TimeZone:         zone,
			UtcOffsetMinutes: &offset,
			Facts:            []agentapi.FactItem{item},
		}
		return json.Marshal(body)
	})
	if err != nil {
		l.logf("policyapply: enqueue fact failed: %v", err)
	}
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func (l *Loop) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Loop) location() *time.Location {
	if l != nil && l.Location != nil {
		return l.Location
	}
	return time.Local
}

func parseUUID(s string) (openapi_types.UUID, error) {
	var id openapi_types.UUID
	err := id.UnmarshalText([]byte(strings.TrimSpace(s)))
	return id, err
}
