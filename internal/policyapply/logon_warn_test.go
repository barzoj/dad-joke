package policyapply

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

func TestLogonHours_WarnOnceBeforeForbidden(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	now := time.Date(2026, time.March, 2, 14, 55, 0, 0, loc) // Mon 14:55
	mask := policy.AllAllowedHours()
	policy.SetHourBit(mask, time.Monday, 15, false) // forbids 15:00

	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{{ID: 4, UserSID: testSID, State: "active"}}
	doc := hoursDoc(testSID, mask)
	doc["extras"].(map[string]any)["logon_hours"].([]any)[0].(map[string]any)["warn_minutes"] = 10

	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.Now = func() time.Time { return now }
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}

	host.mu.Lock()
	notifies := append([]string(nil), host.notifications...)
	logoffs := append([]uint32(nil), host.logoffs...)
	host.mu.Unlock()
	if len(logoffs) != 0 {
		t.Fatalf("must not logoff while still allowed; logoffs=%v", logoffs)
	}
	if len(notifies) != 1 || !strings.Contains(notifies[0], "выйдет из системы") {
		t.Fatalf("want one logon warn toast; notifications=%v", notifies)
	}
	if !q.hasTitleContaining("logon_hours warn") {
		t.Fatal("expected logon_hours warn policy.result")
	}

	// Second tick: once-per-transition, no duplicate toast/fact.
	before := len(host.notifications)
	beforeWarnFacts := q.countTitleContaining("logon_hours warn")
	if err := l.enforceOwnedLogonHours(context.Background(), mustLoadMan(t, l), l.lastDoc); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	after := len(host.notifications)
	host.mu.Unlock()
	if after != before {
		t.Fatalf("duplicate warn toast: before=%d after=%d", before, after)
	}
	if q.countTitleContaining("logon_hours warn") != beforeWarnFacts {
		t.Fatalf("duplicate warn fact")
	}
}

func TestLogonHours_WarnMinutesZeroNoToast(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	now := time.Date(2026, time.March, 2, 14, 55, 0, 0, loc)
	mask := policy.AllAllowedHours()
	policy.SetHourBit(mask, time.Monday, 15, false)

	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{{ID: 4, UserSID: testSID, State: "active"}}
	doc := hoursDoc(testSID, mask)
	doc["extras"].(map[string]any)["logon_hours"].([]any)[0].(map[string]any)["warn_minutes"] = 0

	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.Now = func() time.Time { return now }
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	n := len(host.notifications)
	host.mu.Unlock()
	if n != 0 {
		t.Fatalf("warn_minutes=0 must not toast; got %d", n)
	}
}

func TestLogonHours_PartialNotifyStillMarks(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	now := time.Date(2026, time.March, 2, 14, 55, 0, 0, loc)
	mask := policy.AllAllowedHours()
	policy.SetHourBit(mask, time.Monday, 15, false)

	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{
		{ID: 4, UserSID: testSID, State: "active"},
		{ID: 5, UserSID: testSID, State: "locked"},
	}
	host.notifyFailAfter = 1 // first toast ok, second fails

	doc := hoursDoc(testSID, mask)
	doc["extras"].(map[string]any)["logon_hours"].([]any)[0].(map[string]any)["warn_minutes"] = 10

	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.Now = func() time.Time { return now }
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !q.hasTitleContaining("logon_hours warn") {
		t.Fatal("partial success must still emit warn fact")
	}
	before := len(host.notifications)
	if err := l.enforceOwnedLogonHours(context.Background(), mustLoadMan(t, l), l.lastDoc); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != before {
		t.Fatalf("partial success must mark warnFired; before=%d after=%d", before, len(host.notifications))
	}
}

func TestLogonHours_DisconnectedNoWarnMark(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	now := time.Date(2026, time.March, 2, 14, 55, 0, 0, loc)
	mask := policy.AllAllowedHours()
	policy.SetHourBit(mask, time.Monday, 15, false)

	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{{ID: 4, UserSID: testSID, State: "disconnected"}}
	doc := hoursDoc(testSID, mask)
	doc["extras"].(map[string]any)["logon_hours"].([]any)[0].(map[string]any)["warn_minutes"] = 10

	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.Now = func() time.Time { return now }
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	n := len(host.notifications)
	host.mu.Unlock()
	if n != 0 {
		t.Fatalf("disconnected must not toast; got %d", n)
	}
	if q.hasTitleContaining("logon_hours warn") {
		t.Fatal("must not emit warn fact when no toast was shown")
	}
	rt := l.ensureSched()
	rt.mu.Lock()
	fired := len(rt.warnFired)
	rt.mu.Unlock()
	if fired != 0 {
		t.Fatalf("warnFired must stay empty so a later Active session can warn; got %d", fired)
	}

	// Later Active in the same window → toast once.
	host.mu.Lock()
	host.sessions = []HostSession{{ID: 4, UserSID: testSID, State: "active"}}
	host.mu.Unlock()
	if err := l.enforceOwnedLogonHours(context.Background(), mustLoadMan(t, l), l.lastDoc); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	n = len(host.notifications)
	host.mu.Unlock()
	if n != 1 {
		t.Fatalf("want one toast after Active; got %d", n)
	}
	if !q.hasTitleContaining("logon_hours warn") {
		t.Fatal("expected warn fact after toast")
	}
}

func TestLogonHours_CurrentlyForbiddenNoWarn(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{{ID: 4, UserSID: testSID, State: "active"}}
	doc := hoursDoc(testSID, policy.AllDeniedHours())
	doc["extras"].(map[string]any)["logon_hours"].([]any)[0].(map[string]any)["warn_minutes"] = 10

	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	n := len(host.notifications)
	logoffs := append([]uint32(nil), host.logoffs...)
	host.mu.Unlock()
	if n != 0 {
		t.Fatalf("currently forbidden must not warn; notifications=%d", n)
	}
	if len(logoffs) != 1 || logoffs[0] != 4 {
		t.Fatalf("logoffs=%v want [4]", logoffs)
	}
}
