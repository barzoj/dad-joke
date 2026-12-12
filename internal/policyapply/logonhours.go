package policyapply

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/schedule"
)

const logonHoursEnforceInterval = time.Minute

// logoffOnce tracks session IDs we already successfully logged off so we do
// not spam facts on every enforce tick while the session is draining/gone.
type logoffOnce struct {
	mu   sync.Mutex
	done map[uint32]struct{}
}

func (t *logoffOnce) mark(id uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done == nil {
		t.done = map[uint32]struct{}{}
	}
	t.done[id] = struct{}{}
}

func (t *logoffOnce) seen(id uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.done[id]
	return ok
}

func (t *logoffOnce) clearMissing(alive map[uint32]struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := range t.done {
		if _, ok := alive[id]; !ok {
			delete(t.done, id)
		}
	}
}

func (l *Loop) applyLogonHours(ctx context.Context, doc policy.Document, man *Manifest) []elementError {
	h := l.host()
	desired := map[string][]byte{}
	for _, e := range doc.LogonHours {
		desired[e.SID] = append([]byte(nil), e.Hours...)
	}

	sids := make([]string, 0, len(desired)+len(man.LogonHours))
	seen := map[string]struct{}{}
	for sid := range desired {
		sids = append(sids, sid)
		seen[sid] = struct{}{}
	}
	for sid := range man.LogonHours {
		if _, ok := seen[sid]; !ok {
			sids = append(sids, sid)
		}
	}
	sort.Strings(sids)

	var errs []elementError
	for _, sid := range sids {
		if err := l.refuseHoursSID(sid); err != nil {
			errs = append(errs, elementError{Element: "logon_hours." + sid, Err: err})
			continue
		}
		want, keep := desired[sid]
		if !keep {
			if err := l.restoreLogonHours(sid, man); err != nil {
				errs = append(errs, elementError{Element: "logon_hours." + sid, Err: err})
			}
			continue
		}
		if err := l.setOwnedLogonHours(ctx, sid, want, man); err != nil {
			errs = append(errs, elementError{Element: "logon_hours." + sid, Err: err})
		}
	}

	// Warn + logoff pass after SAM writes (even if some SID sets failed, still
	// try owned SIDs — only for SIDs still in desired / owned).
	if len(errs) == 0 {
		if err := l.enforceOwnedLogonHours(ctx, man, doc); err != nil {
			errs = append(errs, elementError{Element: "logon_hours.logoff", Err: err})
		}
	}
	_ = h // keep host reference pattern clear for readers
	return errs
}

func (l *Loop) refuseHoursSID(sid string) error {
	if err := policy.CheckSID(sid, "document.extras.logon_hours"); err != nil {
		return err
	}
	self, err := l.host().CurrentProcessSID()
	if err != nil {
		// Fail closed: cannot prove the SID is not the agent service account.
		return fmt.Errorf("CurrentProcessSID: %w", err)
	}
	if self != "" && strings.EqualFold(self, sid) {
		return fmt.Errorf("refusing agent service account SID")
	}
	return nil
}

func (l *Loop) setOwnedLogonHours(ctx context.Context, sid string, want []byte, man *Manifest) error {
	h := l.host()
	curGMT, err := h.GetLogonHours(sid)
	if err != nil {
		return err
	}
	loc, now := l.location(), l.now()
	owned, had := man.LogonHours[sid]
	prev := append([]byte(nil), owned.Previous...)
	if !had {
		// Get returns raw GMT; Previous is stored as product local.
		prev, err = policy.GMTHoursToLocal(curGMT, loc, now)
		if err != nil {
			return err
		}
		// Fresh ownership: a SAM read can report never-allowed for a brand-new
		// local account while logon still succeeds. Capturing that as Previous
		// makes empty-doc removal re-deny the user. Prefer all-allowed.
		if policy.HoursEqual(prev, policy.AllDeniedHours()) {
			prev = policy.AllAllowedHours()
		}
	}
	// GMT-domain equal-skip: LocalHoursToGMT(want) vs raw SAM bits (no
	// GMT→local round-trip that would mask a partial fall-back tamper).
	wantGMT, err := policy.LocalHoursToGMT(want, loc, now)
	if err != nil {
		return err
	}
	if !policy.HoursEqual(curGMT, wantGMT) {
		if err := h.SetLogonHours(sid, want); err != nil {
			return err
		}
	}
	man.setLogonHours(sid, logonHoursOwned{Hours: want, Previous: prev})
	_ = ctx
	return nil
}

func (l *Loop) restoreLogonHours(sid string, man *Manifest) error {
	h := l.host()
	owned, ok := man.LogonHours[sid]
	if !ok {
		return nil
	}
	restore := owned.Previous
	if len(restore) != policy.LogonHoursBytes {
		restore = policy.AllAllowedHours()
	}
	// Always write on removal so a stale or unexpected read cannot clear
	// ownership while leaving the account denied.
	if err := h.SetLogonHours(sid, restore); err != nil {
		return err
	}
	man.clearLogonHours(sid)
	return nil
}

func (l *Loop) enforceOwnedLogonHours(ctx context.Context, man *Manifest, doc policy.Document) error {
	if len(man.LogonHours) == 0 {
		return nil
	}
	h := l.host()
	sessions, err := h.EnumerateSessions(ctx)
	if err != nil {
		return err
	}
	alive := map[uint32]struct{}{}
	for _, s := range sessions {
		alive[s.ID] = struct{}{}
	}
	if l.logoffs == nil {
		l.logoffs = &logoffOnce{}
	}
	l.logoffs.clearMissing(alive)

	warnBySID := logonWarnMinutesBySID(doc)
	now := l.now()
	var first error

	// Warn pass first (allowed→forbidden approaching); never AutoLogon/unlock.
	for sid, owned := range man.LogonHours {
		if err := l.refuseHoursSID(sid); err != nil {
			continue
		}
		warnMins := warnBySID[sid]
		if warnMins <= 0 {
			continue
		}
		ev, err := schedule.EvaluateLogonHours(owned.Hours, now, warnMins)
		if err != nil {
			if first == nil {
				first = fmt.Errorf("logon_hours warn eval %s: %w", sid, err)
			}
			continue
		}
		if !ev.Allowed || ev.WarnAt.IsZero() || ev.NextForbidden.IsZero() {
			continue
		}
		if now.Before(ev.WarnAt) || !now.Before(ev.NextForbidden) {
			continue
		}
		key := warnKey("logon", sid, ev.NextForbidden)
		rt := l.ensureSched()
		rt.mu.Lock()
		_, fired := rt.warnFired[key]
		rt.mu.Unlock()
		if fired {
			continue
		}
		mins := int(ev.NextForbidden.Sub(now).Round(time.Minute) / time.Minute)
		if mins < 1 {
			mins = 1
		}
		title := "Dad Joke"
		body := fmt.Sprintf("Компьютер выйдет из системы через %d мин", mins)
		shown, err := l.warnSessions(ctx, sid, title, body)
		if err != nil {
			l.logf("policyapply: logon_hours warn: %v", err)
		}
		if !shown {
			// No successful toast yet — retry next tick; do not mark or fact.
			continue
		}
		// Mark once any toast succeeded (even if another session failed) so we
		// do not re-spam the session that already got the warning.
		rt.mu.Lock()
		rt.warnFired[key] = struct{}{}
		rt.mu.Unlock()
		l.emitLogonWarnFact(sid, mins, ev.NextForbidden)
	}

	for sid, owned := range man.LogonHours {
		if err := l.refuseHoursSID(sid); err != nil {
			continue // never log off privileged / self
		}
		if policy.HoursAllowedAt(owned.Hours, now) {
			continue
		}
		for _, s := range sessions {
			if !strings.EqualFold(s.UserSID, sid) {
				continue
			}
			if !sessionExistsForLogoff(s.State) {
				continue
			}
			if l.logoffs.seen(s.ID) {
				continue
			}
			if err := h.LogoffSession(ctx, s.ID); err != nil {
				if first == nil {
					first = fmt.Errorf("WTSLogoffSession(%d): %w", s.ID, err)
				}
				continue
			}
			l.logoffs.mark(s.ID)
			l.emitLogoffFact(sid, s.ID)
		}
	}
	return first
}

func logonWarnMinutesBySID(doc policy.Document) map[string]int {
	out := make(map[string]int, len(doc.LogonHours))
	for _, e := range doc.LogonHours {
		out[e.SID] = e.WarnMinutes
	}
	return out
}

func sessionExistsForLogoff(state string) bool {
	switch strings.ToLower(state) {
	case "active", "locked", "disconnected":
		return true
	default:
		return false
	}
}
