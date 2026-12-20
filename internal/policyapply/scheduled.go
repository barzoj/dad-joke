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
)

// scheduledRuntime tracks warn edges, last active state, and file-identity cache.
// sched.mu serializes cache / edge maps; apply mutex (Loop.mu) must not be held
// across PowerShell hash/publisher work or the AppLocker 8001 confirm wait.
type scheduledRuntime struct {
	mu sync.Mutex
	// warnFired keys: kind|sid|unix(transition) (kind = sched|logon|quota)
	warnFired map[string]struct{}
	// lastActive per sid (scheduled blocks only; not used to gate AppLocker sync)
	lastActive map[string]bool
	// identCache keys: lower(clean path) → cached AppLocker hash/publisher
	identCache map[string]cachedFileIdent
	// rulesAppliedAt is wall-clock time stamped immediately before the apply
	// that writes scheduled/quota block rules for this activation. Zero means no
	// such apply yet — confirm must not fall back to a lookback (stale install 8001).
	rulesAppliedAt time.Time
	// enforceConfirmed is true once ApplyConfirmed succeeded (8001 and
	// Exe.AppLocker newer than rulesAppliedAt, plus effective deny rules).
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

func warnKey(kind, sid string, start time.Time) string {
	return kind + "|" + sid + "|" + fmt.Sprintf("%d", start.Unix())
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
	out.Machine = mergeMachineEntriesByKey(doc.Machine, extra)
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
	l.schedMu.Lock()
	defer l.schedMu.Unlock()
	if l.sched == nil {
		l.sched = &scheduledRuntime{}
	}
	rt := l.sched
	rt.ensure()
	return rt
}

// safeEnforcePolicy runs the 1-minute product-logic tick: logon-hours logoff
// and scheduled / daily-quota app-block warn / activate / terminate / deactivate.
// One Evaluate(now) feeds both AppLocker sync and edges. AppLocker sync holds
// the apply mutex; warn/terminate (PowerShell identity) run outside it.
func (l *Loop) safeEnforcePolicy(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	l.mu.Lock()
	l.safeEnforceLogonHoursLocked(ctx)
	doc, lastOK := l.appliedDocLocked()
	blockOK := lastOK && (len(doc.ScheduledAppBlocks) > 0 || len(doc.DailyAppQuotas) > 0)
	var (
		now    time.Time
		evals  []scheduledBlockEval
		quotas []quotaEval
		err    error
	)
	if lastOK {
		now = l.now()
	}
	if blockOK {
		evals, err = evaluateAllScheduled(doc, now)
		if err != nil {
			l.logf("policyapply: scheduled evaluate: %v", err)
		} else {
			quotas = evaluateAllQuotas(doc, now)
			if err = l.syncScheduledAppLockerLocked(ctx, doc, evals, quotas); err != nil {
				l.logf("policyapply: scheduled enforce: %v", err)
			}
		}
	}
	l.mu.Unlock()
	if !lastOK || err != nil {
		return
	}
	// Always run edges when a document is applied so quota warn keys can re-arm
	// after the quota is removed from the document.
	if err := l.scheduledEdges(ctx, doc, now, evals, quotas); err != nil {
		l.logf("policyapply: scheduled edges: %v", err)
	}
}

func (l *Loop) safeEnforceLogonHoursLocked(ctx context.Context) {
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil || len(man.LogonHours) == 0 {
		return
	}
	doc, _ := l.appliedDocLocked()
	if err := l.enforceOwnedLogonHours(ctx, &man, doc); err != nil {
		l.logf("policyapply: logon_hours enforce: %v", err)
	}
}

// appliedDocLocked returns the last applied PolicyDocument (from memory or disk).
func (l *Loop) appliedDocLocked() (policy.Document, bool) {
	doc := l.lastDoc
	ok := l.lastDocOK
	if !ok {
		doc, _, ok = l.loadAppliedDocument()
		if ok {
			l.lastDoc = doc
			l.lastDocOK = true
		}
	}
	return doc, ok
}

func (l *Loop) scheduledDocLocked() (policy.Document, bool) {
	doc, ok := l.appliedDocLocked()
	if !ok || len(doc.ScheduledAppBlocks) == 0 {
		return policy.Document{}, false
	}
	return doc, true
}

// syncScheduledAppLockerLocked converges owned SrpV2 Exe to expandActiveAppLocker.
// Idempotent: inactive desired with scheduled/quota denies still owned ⇒ remove them.
// Does not use lastActive. Caller holds Loop.mu. Does not run warn/terminate.
//
// When a block is active but this process has no activation stamp yet (restart
// inside a window / equal desired), forces a re-apply so confirmation can wait on
// an 8001 strictly after that write — never a lookback over install-time events.
func (l *Loop) syncScheduledAppLockerLocked(ctx context.Context, doc policy.Document, evals []scheduledBlockEval, quotas []quotaEval) error {
	expanded, err := expandActiveAppLocker(doc, evals, quotas)
	if err != nil {
		return err
	}
	desiredExe, desiredAppx, err := ExtractAppLockerPolicies(expanded.Machine)
	if err != nil {
		return err
	}
	// Older Exe-only documents omit Appx. Pair before comparing so desired
	// matches the Appx baseline applyDocument synthesizes and owns.
	if paired, perr := pairAppxWithExe(expanded, desiredExe, desiredAppx); perr != nil {
		return perr
	} else {
		expanded = paired
	}
	desiredExe, desiredAppx, err = ExtractAppLockerPolicies(expanded.Machine)
	if err != nil {
		return err
	}
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil {
		return err
	}
	prevExe := ExtractExePolicyFromOwned(man.machineOwned())
	prevAppx := ExtractAppxPolicyFromOwned(man.machineOwned())
	active := anyScheduledActive(evals) || anyQuotaActive(quotas)
	force := active && !l.hasActivationStamp()
	if exePolicyEqual(desiredExe, prevExe) && exePolicyEqual(desiredAppx, prevAppx) && !force {
		return nil
	}
	// Stamp immediately before the write that adds/refreshes block rules.
	// Wall clock (not Loop.Now) so Event Log TimeCreated compares correctly.
	if active {
		l.markScheduledRulesApplied(time.Now())
	}
	version := l.Applied.Get()
	errs := l.applyDocument(ctx, version, expanded)
	if len(errs) > 0 {
		return fmt.Errorf("%s", formatElementErrors(errs))
	}
	return nil
}

// hasActivationStamp reports whether rulesAppliedAt is set for this activation.
func (l *Loop) hasActivationStamp() bool {
	rt := l.ensureSched()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return !rt.rulesAppliedAt.IsZero()
}

// markScheduledRulesApplied records wall-clock time immediately before the apply
// that writes scheduled block rules. Clears enforcement confirmation so terminate
// waits for ApplyConfirmed (8001 and Exe.AppLocker newer than this stamp) after
// the write. Caller may hold Loop.mu; only touches sched.mu.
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

// scheduledEdges handles warn + terminate using precomputed eval snapshots.
// lastActive only drives scheduled warn/terminate edge behavior — not AppLocker sync.
// Must not run under Loop.mu (PowerShell identity / ApplyConfirmed wait).
// Order: confirm AppLocker enforcement (8001 and fresh Exe.AppLocker after
// apply), then terminate.
func (l *Loop) scheduledEdges(ctx context.Context, _ policy.Document, now time.Time, evals []scheduledBlockEval, quotas []quotaEval) error {
	rt := l.ensureSched()
	agentSID, _ := l.host().CurrentProcessSID()

	// Terminate only after confirm success or the documented timeout (nil error).
	// Any other ensure error (e.g. ctx cancel, missing activation stamp) skips terminate.
	canTerminate := true
	blocking := anyScheduledActive(evals) || anyQuotaActive(quotas)
	if blocking {
		if err := l.ensureEnforcementBeforeTerminate(ctx, evals, quotas); err != nil {
			l.logf("policyapply: scheduled enforce confirm: %v", err)
			canTerminate = false
		}
	}

	for _, be := range evals {
		block, ev := be.Block, be.Ev
		if !ev.Active && !ev.WarnAt.IsZero() && !ev.NextStart.IsZero() &&
			!now.Before(ev.WarnAt) && now.Before(ev.NextStart) {
			key := warnKey("sched", block.SID, ev.NextStart)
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
				shown, err := l.warnSessions(ctx, block.SID, title, body)
				if err != nil {
					l.logf("policyapply: scheduled warn: %v", err)
				}
				if shown {
					// Mark once any toast succeeded so a partial multi-session
					// failure does not re-spam the session that already got it.
					rt.mu.Lock()
					rt.warnFired[key] = struct{}{}
					rt.mu.Unlock()
				}
			}
		}
		// While active, terminate matching processes every tick (idempotent).
		// Only after ensureEnforcementBeforeTerminate succeeded or timed out.
		if ev.Active && canTerminate {
			if err := l.terminateMatchingRules(ctx, rt, block.SID, block.Rules, agentSID, "scheduled_block"); err != nil {
				l.logf("policyapply: scheduled terminate: %v", err)
			}
		}
		rt.mu.Lock()
		rt.lastActive[block.SID] = ev.Active
		rt.mu.Unlock()
	}

	dayStart := localDayStart(now)
	keepWarn := map[string]struct{}{}
	for _, qe := range quotas {
		key := warnKey("quota", qe.Quota.SID, dayStart)
		if qe.Warn {
			keepWarn[key] = struct{}{}
			rt.mu.Lock()
			_, fired := rt.warnFired[key]
			rt.mu.Unlock()
			if !fired {
				title := "Dad Joke"
				body := "Daily app time is almost used up"
				if qe.Quota.WarnMinutes > 0 {
					body = fmt.Sprintf("Daily app time almost used up (%d min left)", qe.Quota.WarnMinutes)
				}
				shown, err := l.warnSessions(ctx, qe.Quota.SID, title, body)
				if err != nil {
					l.logf("policyapply: daily_quota warn: %v", err)
				}
				if shown {
					rt.mu.Lock()
					rt.warnFired[key] = struct{}{}
					rt.mu.Unlock()
				}
			}
		}
		if qe.Active && canTerminate {
			if err := l.terminateMatchingRules(ctx, rt, qe.Quota.SID, qe.Quota.Rules, agentSID, "daily_quota"); err != nil {
				l.logf("policyapply: daily_quota terminate: %v", err)
			}
		}
	}
	// Drop quota warn keys that are no longer armed (cleared warn_date, removed
	// quota, or a different SID) so a later re-assign the same day can toast again.
	rt.pruneQuotaWarnKeys(keepWarn)
	return nil
}

func (r *scheduledRuntime) pruneQuotaWarnKeys(keep map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureLocked()
	for k := range r.warnFired {
		if !strings.HasPrefix(k, "quota|") {
			continue
		}
		if _, ok := keep[k]; !ok {
			delete(r.warnFired, k)
		}
	}
}

// ensureEnforcementBeforeTerminate waits until ApplyConfirmed (8001 and
// Exe.AppLocker newer than the activation-apply stamp, plus effective XML
// still containing the active deny rules). On timeout it still returns
// nil (caller terminates), emits one unconfirmed fact, and leaves
// enforceConfirmed false so the next tick retries confirmation. Missing
// activation stamp or ctx cancel → error (caller skips terminate). Must not
// run under Loop.mu.
func (l *Loop) ensureEnforcementBeforeTerminate(ctx context.Context, evals []scheduledBlockEval, quotas []quotaEval) error {
	rt := l.ensureSched()
	rt.mu.Lock()
	if rt.enforceConfirmed {
		rt.mu.Unlock()
		return nil
	}
	since := rt.rulesAppliedAt
	rt.mu.Unlock()
	if since.IsZero() {
		// No lookback: an install-time 8001 must never satisfy confirm.
		return fmt.Errorf("scheduled AppLocker activation apply not stamped")
	}

	timeout := l.EnforceConfirmTimeout
	if timeout <= 0 {
		timeout = defaultEnforceConfirmTimeout
	}
	poll := l.EnforceConfirmPoll
	if poll <= 0 {
		poll = defaultEnforceConfirmPoll
	}

	factLabel := "scheduled_block"
	if !anyScheduledActive(evals) && anyQuotaActive(quotas) {
		factLabel = "daily_quota"
	}

	// Wall clock: Loop.Now is policy/schedule time and may be frozen in tests.
	deadline := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ok, err := l.enforcementConfirmsNewRules(ctx, since, evals, quotas)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			l.logf("policyapply: AppLocker enforce confirm poll: %v", err)
		} else if ok {
			confirmedAt := time.Now()
			rt.mu.Lock()
			rt.enforceConfirmed = true
			rt.mu.Unlock()
			l.emitEnforcementConfirmedFact(factLabel, since, confirmedAt)
			l.logf("policyapply: %s enforcement confirmed since=%s at=%s",
				factLabel, since.UTC().Format(time.RFC3339Nano), confirmedAt.UTC().Format(time.RFC3339Nano))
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
		l.emitEnforcementUnconfirmedFact(factLabel, since)
	}
	return nil
}

// ApplyConfirmed is true when AppLockerPolicyAppliedSince (8001 and fresh
// Exe.AppLocker after since) and effective AppLocker XML still contains the
// active scheduled deny rules. 8001 alone is not confirmation (issue #70).
func (l *Loop) ApplyConfirmed(ctx context.Context, since time.Time, evals []scheduledBlockEval) (bool, error) {
	return l.ApplyConfirmedWithQuotas(ctx, since, evals, nil)
}

// ApplyConfirmedWithQuotas is ApplyConfirmed including active daily quota rules.
func (l *Loop) ApplyConfirmedWithQuotas(ctx context.Context, since time.Time, evals []scheduledBlockEval, quotas []quotaEval) (bool, error) {
	ok, err := l.host().AppLockerPolicyAppliedSince(ctx, since)
	if err != nil || !ok {
		return false, err
	}
	xml, err := l.host().GetAppLockerPolicyXML(ctx)
	if err != nil {
		return false, err
	}
	if !xmlContainsActiveRules(xml, evals, quotas) {
		return false, nil
	}
	return true, nil
}

// enforcementConfirmsNewRules is the scheduled/quota confirm predicate.
func (l *Loop) enforcementConfirmsNewRules(ctx context.Context, since time.Time, evals []scheduledBlockEval, quotas []quotaEval) (bool, error) {
	return l.ApplyConfirmedWithQuotas(ctx, since, evals, quotas)
}

// xmlContainsActiveRules reports whether effective AppLocker XML includes
// evidence of active scheduled or daily-quota deny rules.
func xmlContainsActiveRules(xml string, evals []scheduledBlockEval, quotas []quotaEval) bool {
	lower := strings.ToLower(xml)
	ruleHit := func(r policy.AppLockerRule) bool {
		if h := strings.TrimSpace(r.SHA256); h != "" {
			norm := strings.ToLower(strings.TrimPrefix(h, "0x"))
			if norm != "" && strings.Contains(lower, norm) {
				return true
			}
		}
		if p := strings.TrimSpace(r.Path); p != "" {
			if strings.Contains(lower, strings.ToLower(p)) {
				return true
			}
		}
		if pub := strings.TrimSpace(r.Publisher); pub != "" {
			if strings.Contains(lower, strings.ToLower(pub)) {
				return true
			}
		}
		return false
	}
	for _, be := range evals {
		if !be.Ev.Active {
			continue
		}
		for _, r := range be.Block.Rules {
			if ruleHit(r) {
				return true
			}
		}
	}
	for _, qe := range quotas {
		if !qe.Active {
			continue
		}
		for _, r := range qe.Quota.Rules {
			if ruleHit(r) {
				return true
			}
		}
	}
	return false
}

func (l *Loop) emitEnforcementConfirmedFact(label string, since, confirmedAt time.Time) {
	cfg, err := l.loadConfig()
	if err != nil {
		l.logf("policyapply: skip confirmed fact (config): %v", err)
		return
	}
	if label == "" {
		label = "scheduled_block"
	}
	title := truncateRunes(fmt.Sprintf(
		"%s enforcement confirmed since=%s at=%s",
		label,
		since.UTC().Format(time.RFC3339Nano),
		confirmedAt.UTC().Format(time.RFC3339Nano),
	), 256)
	ok := true
	l.enqueueFact(cfg, agentapi.FactItem{
		Ts:     confirmedAt.UTC(),
		Kind:   agentapi.PolicyResult,
		Plugin: pluginName,
		DurS:   0,
		Data: agentapi.FactData{
			Ok:    &ok,
			Title: &title,
		},
	})
}

func (l *Loop) emitEnforcementUnconfirmedFact(label string, since time.Time) {
	cfg, err := l.loadConfig()
	if err != nil {
		l.logf("policyapply: skip unconfirmed fact (config): %v", err)
		return
	}
	if label == "" {
		label = "scheduled_block"
	}
	title := truncateRunes(fmt.Sprintf(
		"%s enforcement unconfirmed; terminated anyway since=%s at=%s",
		label,
		since.UTC().Format(time.RFC3339Nano),
		time.Now().UTC().Format(time.RFC3339Nano),
	), 256)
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

// appBlockEvalSnapshotLocked evaluates scheduled blocks and daily quotas at l.now().
// Caller holds Loop.mu.
func (l *Loop) appBlockEvalSnapshotLocked() (time.Time, []scheduledBlockEval, []quotaEval, error) {
	doc, ok := l.appliedDocLocked()
	if !ok {
		return time.Time{}, nil, nil, nil
	}
	now := l.now()
	evals, err := evaluateAllScheduled(doc, now)
	if err != nil {
		return now, nil, nil, err
	}
	return now, evals, evaluateAllQuotas(doc, now), nil
}

// warnSessions shows a toast in Active/Locked sessions for userSID.
// shown is true only when at least one NotifySession succeeded; Disc-only
// or absent sessions yield (false, nil) so callers do not mark once-per-transition.
func (l *Loop) warnSessions(ctx context.Context, userSID, title, body string) (shown bool, err error) {
	sessions, err := l.host().EnumerateSessions(ctx)
	if err != nil {
		return false, err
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
		if err := l.host().NotifySession(ctx, s.ID, title, body); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		shown = true
	}
	return shown, first
}

func (l *Loop) terminateMatchingRules(ctx context.Context, rt *scheduledRuntime, sid string, rules []policy.AppLockerRule, agentSID, factLabel string) error {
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
		if !strings.EqualFold(p.OwnerSID, sid) {
			continue
		}
		if agentSID != "" && strings.EqualFold(p.OwnerSID, agentSID) {
			continue
		}
		if p.SessionID == 0 {
			continue
		}
		path := strings.TrimSpace(p.Path)
		if path == "" || !processMayMatchRules(path, rules) {
			continue
		}
		if !processMatchesRulesCached(h, rt, p, rules) {
			continue
		}
		if err := h.TerminateProcess(ctx, p.PID); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		l.emitTerminateFact(factLabel, sid, p)
	}
	return first
}

// processMayMatchRules is a cheap prefilter before AppLocker hash/publisher I/O.
// Path matches and SourceFileName / BinaryName basename gates avoid hashing unrelated images.
func processMayMatchRules(path string, rules []policy.AppLockerRule) bool {
	base := winImageBase(path)
	for _, r := range rules {
		if rp := strings.TrimSpace(r.Path); rp != "" {
			// AppLocker-style recursive `*` (not filepath.Match / exact equality).
			if processPathMatchesRule(path, rp) {
				return true
			}
		}
		hasHash := strings.TrimSpace(r.SHA256) != ""
		hasPub := strings.TrimSpace(r.Publisher) != ""
		if !hasHash && !hasPub {
			continue
		}
		if bn := policy.NormalizeBinaryName(r.BinaryName); hasPub && bn != "*" {
			if strings.EqualFold(base, bn) {
				return true
			}
			// Publisher+binary gate: other images from same publisher need not be hashed.
			if !hasHash {
				continue
			}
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
		// Match AppLocker FilePathCondition / server usage accounting:
		// `C:\dir\*` covers nested subdirectories (not exact equality).
		if processPathMatchesRule(path, rp) {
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
		if err != nil || !strings.EqualFold(strings.TrimSpace(got), want) {
			return false
		}
		bn := policy.NormalizeBinaryName(r.BinaryName)
		if bn == "*" || strings.EqualFold(winImageBase(path), bn) {
			return true
		}
		return false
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
	if ent.size != id.Size || ent.modNano != mod {
		ent = cachedFileIdent{}
	}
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
	if ent.size != id.Size || ent.modNano != mod {
		ent = cachedFileIdent{}
	}
	ent.size = id.Size
	ent.modNano = mod
	ent.pub = pub
	ent.hasPub = true
	rt.identCache[key] = ent
	rt.mu.Unlock()
	return pub, nil
}

// processPathMatchesRule applies AppLocker-style PathMatches, then the
// historical basename fallback when process enumeration only yielded an
// image name (QueryFullProcessImageName unavailable). Basename fallback is
// agent-only: server usage accounting must not treat a bare exe name as a
// directory wildcard hit.
func processPathMatchesRule(processPath, rulePath string) bool {
	if policy.PathMatches(processPath, rulePath) {
		return true
	}
	got := winCleanPath(strings.TrimSpace(processPath))
	want := winCleanPath(strings.TrimSpace(rulePath))
	if got == "" || want == "" {
		return false
	}
	// Only when the process image is basename-only. A full path must match
	// the rule via PathMatches so a bare rule like "game.exe" cannot kill
	// unrelated same-named binaries whose directory is known.
	gb, wb := winImageBase(got), winImageBase(want)
	return strings.EqualFold(got, gb) && strings.EqualFold(gb, wb)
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

func (l *Loop) emitTerminateFact(factLabel, userSID string, p HostProcess) {
	cfg, err := l.loadConfig()
	if err != nil {
		l.logf("policyapply: skip terminate fact (config): %v", err)
		return
	}
	if factLabel == "" {
		factLabel = "scheduled_block"
	}
	title := truncateRunes(fmt.Sprintf(
		"%s terminate pid=%d path=%s at=%s",
		factLabel, p.PID, p.Path, l.now().UTC().Format(time.RFC3339Nano),
	), 256)
	l.logf("policyapply: %s", title)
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
