package policyapply

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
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

	// Logoff pass after SAM writes (even if some SID sets failed, still try
	// owned SIDs whose mask forbids now — only for SIDs still in desired).
	if len(errs) == 0 {
		if err := l.enforceOwnedLogonHours(ctx, man); err != nil {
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
	cur, err := h.GetLogonHours(sid)
	if err != nil {
		return err
	}
	owned, had := man.LogonHours[sid]
	prev := append([]byte(nil), owned.Previous...)
	if !had {
		prev = append([]byte(nil), cur...)
		// Fresh ownership: ADSI sometimes reports never-allowed for a brand-new
		// local account while LSA still allows logon. Capturing that as Previous
		// makes empty-doc removal re-deny the user. Prefer /times:all.
		if policy.HoursEqual(prev, policy.AllDeniedHours()) {
			prev = policy.AllAllowedHours()
		}
	}
	if !policy.HoursEqual(cur, want) {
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
	// Always write on removal. An outside net-user change can leave ADSI and LSA
	// divergent; skipping when the read already equals Previous clears ownership
	// while the account stays denied.
	if err := h.SetLogonHours(sid, restore); err != nil {
		return err
	}
	man.clearLogonHours(sid)
	return nil
}

func (l *Loop) safeEnforceLogonHours(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil || len(man.LogonHours) == 0 {
		return
	}
	if err := l.enforceOwnedLogonHours(ctx, &man); err != nil {
		l.logf("policyapply: logon_hours enforce: %v", err)
	}
}

func (l *Loop) enforceOwnedLogonHours(ctx context.Context, man *Manifest) error {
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

	now := l.now()
	var first error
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

func sessionExistsForLogoff(state string) bool {
	switch strings.ToLower(state) {
	case "active", "locked", "disconnected":
		return true
	default:
		return false
	}
}
