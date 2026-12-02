package policyapply

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/schedule"
)

const (
	defaultEnforceConfirmTimeout = 45 * time.Second
	defaultEnforceConfirmPoll    = 500 * time.Millisecond
	// When no apply was observed this process (restart inside a window), look
	// for a recent 8001 as the equivalent verified check.
	enforceConfirmLookback = 2 * time.Minute
)

// scheduledRuntime tracks warn edges, last active state, and file-identity cache.
// sched.mu serializes cache / edge maps; apply mutex (Loop.mu) must not be held
// across PowerShell hash/publisher work or the AppLocker 8001 confirm wait.
type scheduledRuntime struct {
	mu sync.Mutex
	// warnFired keys: sid|unix(nextStart)
	warnFired map[string]struct{}
	// lastActive per sid
	lastActive map[string]bool
	// identCache keys: lower(clean path) → cached AppLocker hash/publisher
	identCache map[string]cachedFileIdent
	// rulesAppliedAt is when we last wrote AppLocker for scheduled activation
	// (zero → no apply this process; confirm uses lookback).
	rulesAppliedAt time.Time
	// enforceConfirmed is true once 8001 newer than rulesAppliedAt was seen
	// for the current rules generation (cleared on each new apply).
	enforceConfirmed bool
	// unconfirmedFactEmitted avoids repeating the unconfirmed fact every tick.
	unconfirmedFactEmitted bool
}

type cachedFileIdent struct {
	size    int64
	modNano int64
	hash    string
	hasHash bool
	pub     string
	hasPub  bool
}

func (r *scheduledRuntime) ensure() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureLocked()
}

func (r *scheduledRuntime) ensureLocked() {
	if r.warnFired == nil {
		r.warnFired = map[string]struct{}{}
	}
	if r.lastActive == nil {
		r.lastActive = map[string]bool{}
	}
	if r.identCache == nil {
		r.identCache = map[string]cachedFileIdent{}
	}
}

func warnKey(sid string, start time.Time) string {
	return sid + "|" + fmt.Sprintf("%d", start.Unix())
}

// scheduledBlockEval is one block's schedule result for a single tick's now.
type scheduledBlockEval struct {
	Block policy.ScheduledAppBlock
	Ev    schedule.Eval
}

// evaluateAllScheduled evaluates every scheduled block at the same now.
func evaluateAllScheduled(doc policy.Document, now time.Time) ([]scheduledBlockEval, error) {
	out := make([]scheduledBlockEval, 0, len(doc.ScheduledAppBlocks))
	for _, block := range doc.ScheduledAppBlocks {
		ev, err := schedule.Evaluate(block.Schedule(), now, block.WarnMinutes)
		if err != nil {
			return nil, fmt.Errorf("scheduled_app_blocks.%s: %w", block.SID, err)
		}
		out = append(out, scheduledBlockEval{Block: block, Ev: ev})
	}
	return out, nil
}

// expandFromEvals merges AppLocker rules for blocks that are Active in evals.
func expandFromEvals(doc policy.Document, evals []scheduledBlockEval) (policy.Document, error) {
	if len(evals) == 0 {
		return doc, nil
	}
	var extra []policy.RegistryEntry
	for _, be := range evals {
		if !be.Ev.Active {
			continue
		}
		entries, err := policycatalog.AppLockerEnforceMachineEntries(be.Block.SID, be.Block.Rules)
		if err != nil {
			return doc, fmt.Errorf("scheduled_app_blocks.%s: %w", be.Block.SID, err)
		}
		extra = append(extra, entries...)
	}
	if len(extra) == 0 {
		return doc, nil
	}
	out := doc
	out.Machine = append(append([]policy.RegistryEntry{}, doc.Machine...), extra...)
	return out, nil
}

// expandScheduled merges active scheduled AppLocker rules into doc.Machine
// using the same converter path as builtin:applocker.block_exe.
func expandScheduled(doc policy.Document, now time.Time) (policy.Document, error) {
	evals, err := evaluateAllScheduled(doc, now)
	if err != nil {
		return doc, err
	}
	return expandFromEvals(doc, evals)
}

func (l *Loop) saveAppliedDocument(raw json.RawMessage) error {
	h := l.host()
	path := l.paths().DocumentPath()
	if err := h.MkdirAll(l.paths().ManifestDir()); err != nil {
		return err
	}
	if err := h.ApplyACL(l.paths().ManifestDir()); err != nil {
		return err
	}
	if err := h.WriteFile(path, raw); err != nil {
		return err
	}
	return h.ApplyACL(path)
}

func (l *Loop) loadAppliedDocument() (policy.Document, json.RawMessage, bool) {
	raw, err := l.host().ReadFile(l.paths().DocumentPath())
	if err != nil || len(raw) == 0 {
		return policy.Document{}, nil, false
	}
	doc, err := policy.Decode(raw)
	if err != nil {
		l.logf("policyapply: scheduled document decode failed: %v", err)
		return policy.Document{}, nil, false
	}
	return doc, raw, true
}

func (l *Loop) rememberDocument(doc policy.Document, raw json.RawMessage) {
	l.lastDoc = doc
	l.lastDocRaw = append(json.RawMessage(nil), raw...)
	l.lastDocOK = true
}

func (l *Loop) ensureSched() *scheduledRuntime {
	if l.sched == nil {
		l.sched = &scheduledRuntime{}
	}
	l.sched.ensure()
	return l.sched
}

// safeEnforcePolicy runs the 1-minute product-logic tick: logon-hours logoff
// and scheduled app-block warn / activate / terminate / deactivate.
// One Evaluate(now) feeds both AppLocker sync and edges. AppLocker sync holds
// the apply mutex; warn/terminate (PowerShell identity) run outside it.
func (l *Loop) safeEnforcePolicy(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	l.mu.Lock()
	l.safeEnforceLogonHoursLocked(ctx)
	doc, ok := l.scheduledDocLocked()
	var (
		now   time.Time
		evals []scheduledBlockEval
		err   error
	)
	if ok {
		now = l.now()
		evals, err = evaluateAllScheduled(doc, now)
		if err != nil {
			l.logf("policyapply: scheduled evaluate: %v", err)
		} else if err = l.syncScheduledAppLockerLocked(ctx, doc, evals); err != nil {
			l.logf("policyapply: scheduled enforce: %v", err)
		}
	}
	l.mu.Unlock()
	if !ok || err != nil {
		return
	}
	if err := l.scheduledEdges(ctx, doc, now, evals); err != nil {
		l.logf("policyapply: scheduled edges: %v", err)
	}
}

func (l *Loop) safeEnforceLogonHoursLocked(ctx context.Context) {
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil || len(man.LogonHours) == 0 {
		return
	}
	if err := l.enforceOwnedLogonHours(ctx, &man); err != nil {
		l.logf("policyapply: logon_hours enforce: %v", err)
	}
}

func (l *Loop) scheduledDocLocked() (policy.Document, bool) {
	doc := l.lastDoc
	ok := l.lastDocOK
	if !ok {
		doc, _, ok = l.loadAppliedDocument()
		if ok {
			l.lastDoc = doc
			l.lastDocOK = true
		}
	}
	if !ok || len(doc.ScheduledAppBlocks) == 0 {
		return policy.Document{}, false
	}
	return doc, true
}

// syncScheduledAppLockerLocked converges owned SrpV2 Exe to expandFromEvals(evals).
// Idempotent: inactive desired with scheduled denies still owned ⇒ remove them.
// Does not use lastActive. Caller holds Loop.mu. Does not run warn/terminate.
func (l *Loop) syncScheduledAppLockerLocked(ctx context.Context, doc policy.Document, evals []scheduledBlockEval) error {
	expanded, err := expandFromEvals(doc, evals)
	if err != nil {
		return err
	}
	desiredExe, err := ExtractExePolicy(expanded.Machine)
	if err != nil {
		return err
	}
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil {
		return err
	}
	prevExe := ExtractExePolicyFromOwned(man.machineOwned())
	if exePolicyEqual(desiredExe, prevExe) {
		return nil
	}
	appliedAt := l.now()
	version := l.Applied.Get()
	errs := l.applyDocument(ctx, version, expanded)
	if len(errs) > 0 {
		return fmt.Errorf("%s", formatElementErrors(errs))
	}
	l.markScheduledRulesApplied(appliedAt)
	return nil
}

// markScheduledRulesApplied records that AppLocker was written for scheduled
// activation. Clears enforcement confirmation so terminate waits for a fresh 8001.
// Caller may hold Loop.mu; only touches sched.mu.
func (l *Loop) markScheduledRulesApplied(appliedAt time.Time) {
	rt := l.ensureSched()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.rulesAppliedAt = appliedAt
	rt.enforceConfirmed = false
	rt.unconfirmedFactEmitted = false
}

// anyScheduledActive reports whether any eval is inside its blocked window.
func anyScheduledActive(evals []scheduledBlockEval) bool {
	for _, be := range evals {
		if be.Ev.Active {
			return true
		}
	}
	return false
}

// scheduledEdges handles warn + terminate using a precomputed eval snapshot.
// lastActive only drives warn/terminate edge behavior — not AppLocker sync.
// Must not run under Loop.mu (PowerShell identity / 8001 confirm wait).
// Order: confirm AppLocker enforcement (8001 newer than apply), then terminate.
func (l *Loop) scheduledEdges(ctx context.Context, _ policy.Document, now time.Time, evals []scheduledBlockEval) error {
	rt := l.ensureSched()
	agentSID, _ := l.host().CurrentProcessSID()

	// Terminate only after confirm success or the documented timeout (nil error).
	// Any other ensure error (e.g. ctx cancel) skips terminate this tick.
	canTerminate := true
	if anyScheduledActive(evals) {
		if err := l.ensureEnforcementBeforeTerminate(ctx); err != nil {
			l.logf("policyapply: scheduled enforce confirm: %v", err)
			canTerminate = false
		}
	}

	for _, be := range evals {
		block, ev := be.Block, be.Ev
		if !ev.Active && !ev.WarnAt.IsZero() && !ev.NextStart.IsZero() &&
			!now.Before(ev.WarnAt) && now.Before(ev.NextStart) {
			key := warnKey(block.SID, ev.NextStart)
			rt.mu.Lock()
			_, fired := rt.warnFired[key]
			rt.mu.Unlock()
			if !fired {
				mins := block.WarnMinutes
				if mins <= 0 {
					mins = int(ev.NextStart.Sub(now).Round(time.Minute) / time.Minute)
					if mins < 1 {
						mins = 1
					}
				}
				title := "Dad Joke"
				body := fmt.Sprintf("Blocked apps close in %d minutes", mins)
				if err := l.warnSessions(ctx, block.SID, title, body); err != nil {
					l.logf("policyapply: scheduled warn: %v", err)
				} else {
					rt.mu.Lock()
					rt.warnFired[key] = struct{}{}
					rt.mu.Unlock()
				}
			}
		}
		// While active, terminate matching processes every tick (idempotent).
		// Only after ensureEnforcementBeforeTerminate succeeded or timed out.
		if ev.Active && canTerminate {
			if err := l.terminateMatching(ctx, rt, block, agentSID); err != nil {
				l.logf("policyapply: scheduled terminate: %v", err)
			}
		}
		rt.mu.Lock()
		rt.lastActive[block.SID] = ev.Active
		rt.mu.Unlock()
	}
	return nil
}

// ensureEnforcementBeforeTerminate waits for AppLocker 8001 newer than the last
// scheduled rules apply. On timeout it still returns nil (caller terminates),
// emits one unconfirmed fact, and leaves enforceConfirmed false so the next
// tick retries confirmation. Must not run under Loop.mu.
func (l *Loop) ensureEnforcementBeforeTerminate(ctx context.Context) error {
	rt := l.ensureSched()
	rt.mu.Lock()
	if rt.enforceConfirmed {
		rt.mu.Unlock()
		return nil
	}
	since := rt.rulesAppliedAt
	rt.mu.Unlock()
	if since.IsZero() {
		since = l.now().Add(-enforceConfirmLookback)
	}

	timeout := l.EnforceConfirmTimeout
	if timeout <= 0 {
		timeout = defaultEnforceConfirmTimeout
	}
	poll := l.EnforceConfirmPoll
	if poll <= 0 {
		poll = defaultEnforceConfirmPoll
	}

	// Wall clock: Loop.Now is policy/schedule time and may be frozen in tests.
	deadline := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ok, err := l.host().AppLockerPolicyAppliedSince(ctx, since)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			l.logf("policyapply: AppLocker 8001 poll: %v", err)
		} else if ok {
			rt.mu.Lock()
			rt.enforceConfirmed = true
			rt.mu.Unlock()
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}

	rt.mu.Lock()
	emit := !rt.unconfirmedFactEmitted
	if emit {
		rt.unconfirmedFactEmitted = true
	}
	rt.mu.Unlock()
	if emit {
		l.emitEnforcementUnconfirmedFact()
	}
	return nil
}

func (l *Loop) emitEnforcementUnconfirmedFact() {
	cfg, err := l.loadConfig()
	if err != nil {
		l.logf("policyapply: skip unconfirmed fact (config): %v", err)
		return
	}
	title := "scheduled_block enforcement unconfirmed; terminated anyway"
	ok := false
	l.enqueueFact(cfg, agentapi.FactItem{
		Ts:     l.now().UTC(),
		Kind:   agentapi.PolicyResult,
		Plugin: pluginName,
		DurS:   0,
		Data: agentapi.FactData{
			Ok:    &ok,
			Title: &title,
		},
	})
}

// scheduledEvalSnapshotLocked evaluates all scheduled blocks at l.now().
// Caller holds Loop.mu.
func (l *Loop) scheduledEvalSnapshotLocked() (time.Time, []scheduledBlockEval, error) {
	doc, ok := l.scheduledDocLocked()
	if !ok {
		return time.Time{}, nil, nil
	}
	now := l.now()
	evals, err := evaluateAllScheduled(doc, now)
	return now, evals, err
}

func (l *Loop) warnSessions(ctx context.Context, userSID, title, body string) error {
	sessions, err := l.host().EnumerateSessions(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, s := range sessions {
		if !strings.EqualFold(s.UserSID, userSID) {
			continue
		}
		switch strings.ToLower(s.State) {
		case "active", "locked":
		default:
			continue
		}
		if err := l.host().NotifySession(ctx, s.ID, title, body); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (l *Loop) terminateMatching(ctx context.Context, rt *scheduledRuntime, block policy.ScheduledAppBlock, agentSID string) error {
	procs, err := l.host().EnumerateProcesses(ctx)
	if err != nil {
		return err
	}
	h := l.host()
	var first error
	for _, p := range procs {
		if p.Protected || p.PID == 0 {
			continue
		}
		if !strings.EqualFold(p.OwnerSID, block.SID) {
			continue
		}
		if agentSID != "" && strings.EqualFold(p.OwnerSID, agentSID) {
			continue
		}
		if p.SessionID == 0 {
			continue
		}
		path := strings.TrimSpace(p.Path)
		if path == "" || !processMayMatchRules(path, block.Rules) {
			continue
		}
		if !processMatchesRulesCached(h, rt, p, block.Rules) {
			continue
		}
		if err := h.TerminateProcess(ctx, p.PID); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		l.emitTerminateFact(block.SID, p)
	}
	return first
}

// processMayMatchRules is a cheap prefilter before AppLocker hash/publisher I/O.
// Path matches and SourceFileName basename gates avoid hashing unrelated images.
func processMayMatchRules(path string, rules []policy.AppLockerRule) bool {
	base := winImageBase(path)
	for _, r := range rules {
		if rp := strings.TrimSpace(r.Path); rp != "" {
			if pathsEqualFold(path, rp) {
				return true
			}
		}
		hasHash := strings.TrimSpace(r.SHA256) != ""
		hasPub := strings.TrimSpace(r.Publisher) != ""
		if !hasHash && !hasPub {
			continue
		}
		if src := strings.TrimSpace(r.SourceFileName); src != "" {
			if strings.EqualFold(base, src) {
				return true
			}
			continue
		}
		// Hash/publisher without SourceFileName: must consider this image.
		return true
	}
	return false
}

func processMatchesRulesCached(h Host, rt *scheduledRuntime, p HostProcess, rules []policy.AppLockerRule) bool {
	for _, r := range rules {
		if ruleMatchesProcessCached(h, rt, p, r) {
			return true
		}
	}
	return false
}

func ruleMatchesProcessCached(h Host, rt *scheduledRuntime, p HostProcess, r policy.AppLockerRule) bool {
	path := strings.TrimSpace(p.Path)
	if path == "" {
		return false
	}
	if rp := strings.TrimSpace(r.Path); rp != "" {
		if pathsEqualFold(path, rp) {
			return true
		}
	}
	if src := strings.TrimSpace(r.SourceFileName); src != "" {
		if !strings.EqualFold(winImageBase(path), src) {
			// Name gate: do not hash/publisher-check unrelated basenames.
			if strings.TrimSpace(r.SHA256) != "" || strings.TrimSpace(r.Publisher) != "" {
				return false
			}
		}
	}
	if want := strings.TrimSpace(r.SHA256); want != "" {
		got, err := cachedFileSHA256(h, rt, path)
		if err == nil && hashesEqual(got, want) {
			return true
		}
	}
	if want := strings.TrimSpace(r.Publisher); want != "" {
		got, err := cachedFilePublisher(h, rt, path)
		if err == nil && strings.EqualFold(strings.TrimSpace(got), want) {
			return true
		}
	}
	return false
}

func ruleMatchesProcess(h Host, p HostProcess, r policy.AppLockerRule) bool {
	// Test helper path without a runtime cache.
	rt := &scheduledRuntime{}
	rt.ensure()
	return ruleMatchesProcessCached(h, rt, p, r)
}

func cachedFileSHA256(h Host, rt *scheduledRuntime, path string) (string, error) {
	id, err := h.FileIdent(path)
	if err != nil {
		return "", err
	}
	key := strings.ToLower(winCleanPath(path))
	mod := id.ModTime.UnixNano()
	rt.mu.Lock()
	rt.ensureLocked()
	if ent, ok := rt.identCache[key]; ok && ent.hasHash && ent.size == id.Size && ent.modNano == mod {
		hash := ent.hash
		rt.mu.Unlock()
		return hash, nil
	}
	rt.mu.Unlock()

	hash, err := h.FileSHA256(path)
	if err != nil {
		return "", err
	}
	rt.mu.Lock()
	ent := rt.identCache[key]
	ent.size = id.Size
	ent.modNano = mod
	ent.hash = hash
	ent.hasHash = true
	rt.identCache[key] = ent
	rt.mu.Unlock()
	return hash, nil
}

func cachedFilePublisher(h Host, rt *scheduledRuntime, path string) (string, error) {
	id, err := h.FileIdent(path)
	if err != nil {
		return "", err
	}
	key := strings.ToLower(winCleanPath(path))
	mod := id.ModTime.UnixNano()
	rt.mu.Lock()
	rt.ensureLocked()
	if ent, ok := rt.identCache[key]; ok && ent.hasPub && ent.size == id.Size && ent.modNano == mod {
		pub := ent.pub
		rt.mu.Unlock()
		return pub, nil
	}
	rt.mu.Unlock()

	pub, err := h.FilePublisher(path)
	if err != nil {
		return "", err
	}
	rt.mu.Lock()
	ent := rt.identCache[key]
	ent.size = id.Size
	ent.modNano = mod
	ent.pub = pub
	ent.hasPub = true
	rt.identCache[key] = ent
	rt.mu.Unlock()
	return pub, nil
}

func pathsEqualFold(a, b string) bool {
	a = winCleanPath(a)
	b = winCleanPath(b)
	if strings.EqualFold(a, b) {
		return true
	}
	// Basename fallback when enumeration only yielded an image name.
	ab, bb := winImageBase(a), winImageBase(b)
	return strings.EqualFold(ab, bb) && (strings.EqualFold(a, ab) || strings.EqualFold(b, bb))
}

func winCleanPath(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	return filepath.Clean(p)
}

// winImageBase returns the final path component using Windows separators so
// unit tests on Linux still match AppLocker SourceFileName gates.
func winImageBase(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	if i := strings.LastIndex(p, `\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func hashesEqual(a, b string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "0x")
		return s
	}
	return norm(a) == norm(b)
}

func (l *Loop) emitTerminateFact(userSID string, p HostProcess) {
	cfg, err := l.loadConfig()
	if err != nil {
		l.logf("policyapply: skip terminate fact (config): %v", err)
		return
	}
	title := truncateRunes(fmt.Sprintf("scheduled_block terminate pid=%d path=%s", p.PID, p.Path), 256)
	ok := true
	sess := fmt.Sprintf("%d", p.SessionID)
	exe := winImageBase(p.Path)
	pidU := p.PID
	if pidU > math.MaxInt32 {
		pidU = math.MaxInt32
	}
	pid := int32(pidU) // #nosec G115 -- clamped to int32 range above
	l.enqueueFact(cfg, agentapi.FactItem{
		Ts:      l.now().UTC(),
		Kind:    agentapi.PolicyResult,
		Plugin:  pluginName,
		DurS:    0,
		UserSid: &userSID,
		Data: agentapi.FactData{
			Ok:        &ok,
			Title:     &title,
			SessionId: &sess,
			Exe:       &exe,
			Pid:       &pid,
			Path:      &p.Path,
		},
	})
}
