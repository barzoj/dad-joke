package policyapply

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/schedule"
)

// scheduledRuntime tracks warn/terminate edges so we fire once per window.
// Access is serialized by Loop.mu (apply / enforce tick).
type scheduledRuntime struct {
	// warnFired keys: sid|unix(nextStart)
	warnFired map[string]struct{}
	// termFired keys: sid|unix(windowStart) — terminate once at transition
	termFired map[string]struct{}
	// lastActive per sid
	lastActive map[string]bool
}

func (r *scheduledRuntime) ensure() {
	if r.warnFired == nil {
		r.warnFired = map[string]struct{}{}
	}
	if r.termFired == nil {
		r.termFired = map[string]struct{}{}
	}
	if r.lastActive == nil {
		r.lastActive = map[string]bool{}
	}
}

func warnKey(sid string, start time.Time) string {
	return sid + "|" + fmt.Sprintf("%d", start.Unix())
}

// expandScheduled merges active scheduled AppLocker rules into doc.Machine
// using the same converter path as builtin:applocker.block_exe.
func expandScheduled(doc policy.Document, now time.Time) (policy.Document, error) {
	if len(doc.ScheduledAppBlocks) == 0 {
		return doc, nil
	}
	var extra []policy.RegistryEntry
	for _, block := range doc.ScheduledAppBlocks {
		ev, err := schedule.Evaluate(block.Schedule(), now, block.WarnMinutes)
		if err != nil {
			return doc, fmt.Errorf("scheduled_app_blocks.%s: %w", block.SID, err)
		}
		if !ev.Active {
			continue
		}
		entries, err := policycatalog.AppLockerEnforceMachineEntries(block.SID, block.Rules)
		if err != nil {
			return doc, fmt.Errorf("scheduled_app_blocks.%s: %w", block.SID, err)
		}
		extra = append(extra, entries...)
	}
	if len(extra) == 0 {
		return doc, nil
	}
	// Merge: document permanent machine[] first, then scheduled. Identical
	// allow-baseline / EnforcementMode entries are fine for ExtractExePolicy.
	out := doc
	out.Machine = append(append([]policy.RegistryEntry{}, doc.Machine...), extra...)
	return out, nil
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

// safeEnforcePolicy runs the 1-minute product-logic tick: logon-hours logoff
// and scheduled app-block warn / activate / terminate / deactivate.
func (l *Loop) safeEnforcePolicy(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.safeEnforceLogonHoursLocked(ctx)
	l.enforceScheduledLocked(ctx)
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

func (l *Loop) enforceScheduledLocked(ctx context.Context) {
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
		return
	}
	if err := l.syncScheduled(ctx, doc); err != nil {
		l.logf("policyapply: scheduled enforce: %v", err)
	}
}

// scheduledEdges handles warn + terminate rising edges and updates lastActive.
// It does not re-apply AppLocker (caller already did, or syncScheduled will).
func (l *Loop) scheduledEdges(ctx context.Context, doc policy.Document) error {
	if l.sched == nil {
		l.sched = &scheduledRuntime{}
	}
	l.sched.ensure()
	now := l.now()
	agentSID, _ := l.host().CurrentProcessSID()
	for _, block := range doc.ScheduledAppBlocks {
		ev, err := schedule.Evaluate(block.Schedule(), now, block.WarnMinutes)
		if err != nil {
			return err
		}
		prev := l.sched.lastActive[block.SID]
		if !ev.Active && !ev.WarnAt.IsZero() && !ev.NextStart.IsZero() &&
			!now.Before(ev.WarnAt) && now.Before(ev.NextStart) {
			key := warnKey(block.SID, ev.NextStart)
			if _, fired := l.sched.warnFired[key]; !fired {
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
					l.sched.warnFired[key] = struct{}{}
				}
			}
		}
		if ev.Active && !prev {
			termKey := warnKey(block.SID, now.Truncate(time.Minute))
			if _, fired := l.sched.termFired[termKey]; !fired {
				if err := l.terminateMatching(ctx, block, agentSID); err != nil {
					l.logf("policyapply: scheduled terminate: %v", err)
				}
				l.sched.termFired[termKey] = struct{}{}
			}
		}
		l.sched.lastActive[block.SID] = ev.Active
	}
	return nil
}

// syncScheduled runs edges then re-applies when any block's active state changed.
func (l *Loop) syncScheduled(ctx context.Context, doc policy.Document) error {
	if l.sched == nil {
		l.sched = &scheduledRuntime{}
	}
	l.sched.ensure()
	now := l.now()
	needApply := false
	for _, block := range doc.ScheduledAppBlocks {
		ev, err := schedule.Evaluate(block.Schedule(), now, block.WarnMinutes)
		if err != nil {
			return err
		}
		if l.sched.lastActive[block.SID] != ev.Active {
			needApply = true
		}
	}
	if err := l.scheduledEdges(ctx, doc); err != nil {
		return err
	}
	if !needApply {
		return nil
	}
	version := l.Applied.Get()
	expanded, err := expandScheduled(doc, now)
	if err != nil {
		return err
	}
	errs := l.applyDocument(ctx, version, expanded)
	if len(errs) > 0 {
		return fmt.Errorf("%s", formatElementErrors(errs))
	}
	return nil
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

func (l *Loop) terminateMatching(ctx context.Context, block policy.ScheduledAppBlock, agentSID string) error {
	procs, err := l.host().EnumerateProcesses(ctx)
	if err != nil {
		return err
	}
	sessions, err := l.host().EnumerateSessions(ctx)
	if err != nil {
		return err
	}
	sessionOf := map[uint32]string{}
	for _, s := range sessions {
		sessionOf[s.ID] = s.UserSID
	}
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
		// Only the target SID's interactive sessions (never session 0).
		if p.SessionID == 0 {
			continue
		}
		if sid, ok := sessionOf[p.SessionID]; ok && !strings.EqualFold(sid, block.SID) {
			continue
		}
		if !processMatchesRules(l.host(), p, block.Rules) {
			continue
		}
		if err := l.host().TerminateProcess(ctx, p.PID); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		l.emitTerminateFact(block.SID, p)
	}
	return first
}

func processMatchesRules(h Host, p HostProcess, rules []policy.AppLockerRule) bool {
	for _, r := range rules {
		if ruleMatchesProcess(h, p, r) {
			return true
		}
	}
	return false
}

func ruleMatchesProcess(h Host, p HostProcess, r policy.AppLockerRule) bool {
	path := strings.TrimSpace(p.Path)
	if path == "" {
		return false
	}
	if rp := strings.TrimSpace(r.Path); rp != "" {
		if pathsEqualFold(path, rp) {
			return true
		}
	}
	if want := strings.TrimSpace(r.SHA256); want != "" {
		got, err := h.FileSHA256(path)
		if err == nil && hashesEqual(got, want) {
			return true
		}
	}
	if want := strings.TrimSpace(r.Publisher); want != "" {
		got, err := h.FilePublisher(path)
		if err == nil && strings.EqualFold(strings.TrimSpace(got), want) {
			return true
		}
	}
	return false
}

func pathsEqualFold(a, b string) bool {
	a = filepath.Clean(strings.ReplaceAll(a, "/", `\`))
	b = filepath.Clean(strings.ReplaceAll(b, "/", `\`))
	return strings.EqualFold(a, b)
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
	exe := filepath.Base(p.Path)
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
