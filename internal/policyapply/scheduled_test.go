package policyapply

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/schedule"
)

const testChildSID = "S-1-5-21-1-2-3-1001"

func TestExpandScheduled_ActiveMergesAppLocker(t *testing.T) {
	loc := time.FixedZone("test", 0)
	now := time.Date(2026, time.March, 2, 21, 0, 0, 0, loc) // Monday evening
	hash := "0x" + strings.Repeat("ab", 32)
	doc := policy.Document{
		Machine: []policy.RegistryEntry{},
		Users:   map[string][]policy.RegistryEntry{},
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID: testChildSID,
			Rules: []policy.AppLockerRule{{
				SHA256: hash,
			}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 10,
		}},
	}
	expanded, err := expandScheduled(doc, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(expanded.Machine) < 2 {
		t.Fatalf("machine entries=%d want baseline+deny", len(expanded.Machine))
	}
	foundEnforce := false
	foundDeny := false
	for _, e := range expanded.Machine {
		if e.Value == "EnforcementMode" {
			foundEnforce = true
		}
		if strings.Contains(string(e.Data), "Deny") || strings.Contains(string(e.Data), "FileHashRule") {
			foundDeny = true
		}
	}
	if !foundEnforce || !foundDeny {
		t.Fatalf("enforce=%v deny=%v entries=%v", foundEnforce, foundDeny, expanded.Machine)
	}

	// Outside window → no merge.
	day := time.Date(2026, time.March, 2, 12, 0, 0, 0, loc)
	out, err := expandScheduled(doc, day)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Machine) != 0 {
		t.Fatalf("inactive should not add machine entries: %d", len(out.Machine))
	}
}

func TestScheduledEdges_WarnAndTerminate(t *testing.T) {
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	// CPWL hosted-runner shape: process token is the child, WTS session user is not.
	host.sessions = []HostSession{
		{ID: 2, UserSID: "S-1-5-21-9-9-9-500", State: "active"},
		{ID: 4, UserSID: testChildSID, State: "active"},
	}
	probe := `C:\Program Files\Games\probe.exe`
	host.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	host.fileHashes = map[string]string{
		strings.ToLower(probe): "0x" + strings.Repeat("cd", 32),
	}
	// Other user's matching process must not be touched.
	host.procs = append(host.procs, HostProcess{
		PID: 99, SessionID: 3, OwnerSID: "S-1-5-21-9-9-9-1001", Path: probe,
	})
	// Session 0 service-like process with matching owner must not be touched.
	host.procs = append(host.procs, HostProcess{
		PID: 7, SessionID: 0, OwnerSID: testChildSID, Path: probe,
	})

	q := &fakeQueue{}
	cfg := testCfg()
	loop := &Loop{
		Host:   host,
		Paths:  Paths{DataDir: dir},
		Queue:  q,
		Config: &cfg,
		Zone:   func() (string, int32) { return "UTC", 0 },
		Now:    func() time.Time { return time.Date(2026, time.March, 2, 20, 0, 0, 0, time.FixedZone("test", 0)) },
		Log:    NopLogger{},
	}
	hash := "0x" + strings.Repeat("cd", 32)
	doc := policy.Document{
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID:   testChildSID,
			Rules: []policy.AppLockerRule{{SHA256: hash}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 10,
		}},
	}
	if err := loop.scheduledEdges(context.Background(), doc); err != nil {
		t.Fatal(err)
	}
	if len(host.terminated) != 1 || host.terminated[0] != 4242 {
		t.Fatalf("terminated=%v want [4242]", host.terminated)
	}
	if q.countKind(agentapi.PolicyResult) < 1 {
		t.Fatal("expected terminate fact")
	}

	// Warn path: 10 minutes before start (toast goes to the child's session).
	host.terminated = nil
	loop.sched = nil
	loop.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 19, 50, 0, 0, time.FixedZone("test", 0))
	}
	if err := loop.scheduledEdges(context.Background(), doc); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 1 {
		t.Fatalf("notifications=%v", host.notifications)
	}
	if !strings.Contains(host.notifications[0], "close in") {
		t.Fatalf("body=%q", host.notifications[0])
	}
}

func TestRuleMatchesProcess_HashAndPath(t *testing.T) {
	host := newFakeHost()
	path := `C:\Program Files\Games\x.exe`
	host.fileHashes = map[string]string{strings.ToLower(path): "0x" + strings.Repeat("11", 32)}
	p := HostProcess{Path: path, OwnerSID: testChildSID, SessionID: 1, PID: 1}
	if !ruleMatchesProcess(host, p, policy.AppLockerRule{SHA256: "0x" + strings.Repeat("11", 32)}) {
		t.Fatal("hash should match")
	}
	if !ruleMatchesProcess(host, p, policy.AppLockerRule{Path: path}) {
		t.Fatal("path should match")
	}
	if ruleMatchesProcess(host, p, policy.AppLockerRule{SHA256: "0x" + strings.Repeat("22", 32)}) {
		t.Fatal("wrong hash must not match")
	}
	_ = filepath.Base(path)
}

func TestRestartInsideWindow_ConvergesActive(t *testing.T) {
	loc := time.FixedZone("test", 0)
	now := time.Date(2026, time.March, 2, 22, 0, 0, 0, loc)
	s := schedule.Schedule{Windows: []schedule.Window{{
		Days: []time.Weekday{
			time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
			time.Thursday, time.Friday, time.Saturday,
		},
		Start: mustMin(t, "20:00"),
		End:   mustMin(t, "08:00"),
	}}}
	ev, err := schedule.Evaluate(s, now, 10)
	if err != nil || !ev.Active {
		t.Fatalf("restart inside window must be active: %+v %v", ev, err)
	}
}

func mustMin(t *testing.T, s string) int {
	t.Helper()
	m, err := schedule.ParseHHMM(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
