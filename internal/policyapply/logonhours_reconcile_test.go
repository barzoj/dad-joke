package policyapply

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

func hoursB64(mask []byte) string {
	return base64.StdEncoding.EncodeToString(mask)
}

func hoursDoc(sid string, mask []byte) map[string]any {
	doc := emptyPolicyDoc()
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": sid, "hours": hoursB64(mask)},
		},
	}
	return doc
}

func TestLogonHours_ApplySetsMaskAndIdempotent(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	deny := policy.AllDeniedHours()
	doc := hoursDoc(testSID, deny)
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	host.mu.Lock()
	got := append([]byte(nil), host.logonHours[testSID]...)
	calls := len(host.setHoursCalls)
	host.mu.Unlock()
	if !policy.HoursEqual(got, deny) {
		t.Fatalf("mask=%x want denied", got)
	}
	if calls != 1 {
		t.Fatalf("set calls=%d want 1", calls)
	}

	// Re-apply same version: no GET / no extra set.
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	calls2 := len(host.setHoursCalls)
	host.mu.Unlock()
	if calls2 != 1 {
		t.Fatalf("idempotent set calls=%d want 1", calls2)
	}
	if _, _, _, n := q.lastOK(); n != 1 {
		t.Fatalf("facts=%d want 1 success", n)
	}
}

func TestLogonHours_ReconcileTable(t *testing.T) {
	t.Parallel()
	otherSID := "S-1-5-21-1-2-3-1002"
	deny := policy.AllDeniedHours()
	allow := policy.AllAllowedHours()

	cases := []struct {
		name        string
		mask        []byte
		sessions    []HostSession
		wantLogoffs []uint32
	}{
		{
			name:        "active_forbidden_logoff_once",
			mask:        deny,
			sessions:    []HostSession{{ID: 3, UserSID: testSID, State: "active"}},
			wantLogoffs: []uint32{3},
		},
		{
			name:        "active_allowed_no_logoff",
			mask:        allow,
			sessions:    []HostSession{{ID: 3, UserSID: testSID, State: "active"}},
			wantLogoffs: nil,
		},
		{
			name:        "already_logged_off_noop",
			mask:        deny,
			sessions:    nil,
			wantLogoffs: nil,
		},
		{
			name:        "disc_forbidden_logoff_not_disconnect",
			mask:        deny,
			sessions:    []HostSession{{ID: 7, UserSID: testSID, State: "disconnected"}},
			wantLogoffs: []uint32{7},
		},
		{
			name: "other_users_untouched",
			mask: deny,
			sessions: []HostSession{
				{ID: 3, UserSID: testSID, State: "active"},
				{ID: 9, UserSID: otherSID, State: "active"},
			},
			wantLogoffs: []uint32{3},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			host := newFakeHost()
			host.sessions = append([]HostSession(nil), tc.sessions...)
			doc := hoursDoc(testSID, tc.mask)
			l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
			l.desired.Store(1)
			if err := l.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			host.mu.Lock()
			got := append([]uint32(nil), host.logoffs...)
			host.mu.Unlock()
			if fmt.Sprint(got) != fmt.Sprint(tc.wantLogoffs) {
				t.Fatalf("logoffs=%v want %v", got, tc.wantLogoffs)
			}

			// Repeat tick: already-gone session must not log off again / spam.
			beforeFacts := 0
			if l.Queue != nil {
				if q, ok := l.Queue.(*fakeQueue); ok {
					_, _, _, beforeFacts = q.lastOK()
				}
			}
			if err := l.enforceOwnedLogonHours(context.Background(), mustLoadMan(t, l), l.lastDoc); err != nil {
				t.Fatal(err)
			}
			host.mu.Lock()
			got2 := append([]uint32(nil), host.logoffs...)
			host.mu.Unlock()
			if fmt.Sprint(got2) != fmt.Sprint(tc.wantLogoffs) {
				t.Fatalf("repeat logoffs=%v want %v", got2, tc.wantLogoffs)
			}
			if q, ok := l.Queue.(*fakeQueue); ok {
				_, _, _, after := q.lastOK()
				if after != beforeFacts {
					t.Fatalf("fact spam on repeat tick: before=%d after=%d", beforeFacts, after)
				}
			}
		})
	}
}

func mustLoadMan(t *testing.T, l *Loop) *Manifest {
	t.Helper()
	man, err := loadManifest(l.host(), l.paths().ManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	return &man
}

func TestLogonHours_PrivilegedSIDRefuse(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.sessions = []HostSession{{ID: 1, UserSID: "S-1-5-18", State: "active"}}
	doc := emptyPolicyDoc()
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": "S-1-5-18", "hours": hoursB64(policy.AllDeniedHours())},
		},
	}
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d want 0 (privileged refuse)", l.Applied.Get())
	}
	host.mu.Lock()
	sets := len(host.setHoursCalls)
	logoffs := len(host.logoffs)
	host.mu.Unlock()
	if sets != 0 || logoffs != 0 {
		t.Fatalf("sets=%d logoffs=%d want 0", sets, logoffs)
	}
	ok, _, title, n := q.lastOK()
	if n == 0 || ok {
		t.Fatalf("want failure fact; ok=%v n=%d title=%q", ok, n, title)
	}
}

func TestLogonHours_AgentServiceAccountRefuse(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.processSID = testSID
	doc := hoursDoc(testSID, policy.AllDeniedHours())
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d want 0", l.Applied.Get())
	}
	host.mu.Lock()
	sets := len(host.setHoursCalls)
	host.mu.Unlock()
	if sets != 0 {
		t.Fatalf("sets=%d", sets)
	}
}

func TestLogonHours_CurrentProcessSIDErrorFailClosed(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.processSIDErr = errors.New("token lookup failed")
	doc := hoursDoc(testSID, policy.AllDeniedHours())
	l, q := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 0 {
		t.Fatalf("applied=%d want 0 (fail closed on CurrentProcessSID error)", l.Applied.Get())
	}
	host.mu.Lock()
	sets := len(host.setHoursCalls)
	logoffs := len(host.logoffs)
	host.mu.Unlock()
	if sets != 0 || logoffs != 0 {
		t.Fatalf("sets=%d logoffs=%d want 0", sets, logoffs)
	}
	ok, _, title, n := q.lastOK()
	if n == 0 || ok {
		t.Fatalf("want failure fact; ok=%v n=%d title=%q", ok, n, title)
	}
}

func TestLogonHours_RestoreOnRemoval(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	prior := policy.AllDeniedHours()
	policy.SetHourBit(prior, time.Monday, 9, true)
	host.logonHours = map[string][]byte{testSID: append([]byte(nil), prior...)}

	denyAll := policy.AllDeniedHours()
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, hoursDoc(testSID, denyAll))})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	if !policy.HoursEqual(host.logonHours[testSID], denyAll) {
		t.Fatalf("after apply: %x", host.logonHours[testSID])
	}
	host.mu.Unlock()

	api2 := &fakeAPI{body: policyBody(2, emptyPolicyDoc())}
	l.NewClient = func(string) (API, error) { return api2, nil }
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 2 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	host.mu.Lock()
	got := append([]byte(nil), host.logonHours[testSID]...)
	host.mu.Unlock()
	if !policy.HoursEqual(got, prior) {
		t.Fatalf("restore got %x want prior %x", got, prior)
	}
	man := mustLoadMan(t, l)
	if _, ok := man.LogonHours[testSID]; ok {
		t.Fatal("manifest still owns logon_hours after removal")
	}
}

// TestLogonHours_FirstOwnNeverAllowedPreviousBecomesAll ensures that when the
// SAM read reports never-allowed for a SID we have not owned before, removal
// restores all-allowed rather than re-denying the account.
func TestLogonHours_FirstOwnNeverAllowedPreviousBecomesAll(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	deny := policy.AllDeniedHours()
	allow := policy.AllAllowedHours()
	host.logonHours = map[string][]byte{testSID: append([]byte(nil), deny...)}

	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, hoursDoc(testSID, deny))})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	man := mustLoadMan(t, l)
	owned, ok := man.LogonHours[testSID]
	if !ok {
		t.Fatal("expected ownership")
	}
	if !policy.HoursEqual(owned.Previous, allow) {
		t.Fatalf("Previous=%x want all-allowed (not never-allowed SAM default)", owned.Previous)
	}

	api2 := &fakeAPI{body: policyBody(2, emptyPolicyDoc())}
	l.NewClient = func(string) (API, error) { return api2, nil }
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	got := append([]byte(nil), host.logonHours[testSID]...)
	host.mu.Unlock()
	if !policy.HoursEqual(got, allow) {
		t.Fatalf("after removal: %x want all-allowed", got)
	}
}

// TestLogonHours_RestoreWritesEvenWhenReadReportsAllowed covers a Host whose
// Get already reports Previous/all-allowed while the write-side mask still
// denies. Removal must still SetLogonHours (no equal-skip) before clearing
// ownership.
func TestLogonHours_RestoreWritesEvenWhenReadReportsAllowed(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	allow := policy.AllAllowedHours()
	deny := policy.AllDeniedHours()
	host.logonHours = map[string][]byte{testSID: append([]byte(nil), allow...)}

	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, hoursDoc(testSID, deny))})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	if !policy.HoursEqual(host.logonHours[testSID], deny) {
		t.Fatalf("after apply: %x want deny", host.logonHours[testSID])
	}
	// Simulate read path lagging: Get reports all-allowed (== Previous) while
	// the live deny mask is still what enforcement would use.
	host.logonHours[testSID] = append([]byte(nil), allow...)
	setsBefore := len(host.setHoursCalls)
	host.mu.Unlock()

	api2 := &fakeAPI{body: policyBody(2, emptyPolicyDoc())}
	l.NewClient = func(string) (API, error) { return api2, nil }
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 2 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	host.mu.Lock()
	setsAfter := len(host.setHoursCalls)
	got := append([]byte(nil), host.logonHours[testSID]...)
	host.mu.Unlock()
	if setsAfter != setsBefore+1 {
		t.Fatalf("removal set calls=%d want %d (must write even when read reports allowed)", setsAfter-setsBefore, 1)
	}
	if !policy.HoursEqual(got, allow) {
		t.Fatalf("after removal write: %x want allow", got)
	}
	man := mustLoadMan(t, l)
	if _, ok := man.LogonHours[testSID]; ok {
		t.Fatal("manifest still owns logon_hours after removal")
	}
}

func TestLogonHours_AppliesWithRegistry(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	doc := hoursDoc(testSID, policy.AllDeniedHours())
	doc["machine"] = []any{dwordEntry(`Software\Policies\DadJoke`, "Marker", 1)}
	l, _ := testLoop(t, host, &fakeAPI{body: policyBody(1, doc)})
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.Applied.Get() != 1 {
		t.Fatalf("applied=%d", l.Applied.Get())
	}
	host.mu.Lock()
	_, hasHours := host.logonHours[testSID]
	host.mu.Unlock()
	if !hasHours {
		t.Fatal("expected logon hours set alongside registry")
	}
}
