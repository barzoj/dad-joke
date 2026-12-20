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

func scheduledXMLWithHash(hash string) string {
	norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(hash)), "0x")
	return `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"><FileHashRule Id="{x}" Name="deny" UserOrGroupSid="S-1-1-0" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA256" Data="0x` + norm + `" SourceFileName="probe.exe" /></FileHashCondition></Conditions></FileHashRule></RuleCollection></AppLockerPolicy>`
}

func TestScheduledTerminate_Install8001DoesNotConfirmActivation(t *testing.T) {
	t.Parallel()
	// Reproduces the Pro E2E failure: converter 8001 from inactive install must
	// not satisfy confirm; terminate waits for an 8001 after the activation apply.
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.appIDAlreadyRunning = true
	install8001 := time.Now().Add(-90 * time.Second)
	host.confirmEventAt = install8001

	hash := "0x" + strings.Repeat("ab", 32)
	doc := scheduledBlockPolicyDoc(t)
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	l.EnforceConfirmTimeout = 1500 * time.Millisecond
	l.EnforceConfirmPoll = 15 * time.Millisecond

	// (1) Install / apply while window inactive — may produce an 8001, must not stamp.
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 12, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.hasActivationStamp() {
		t.Fatal("inactive install must not stamp rulesAppliedAt")
	}
	if strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatal("inactive install must not write scheduled deny rules")
	}

	probe := `C:\Program Files\Games\probe.exe`
	host.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}

	// (2) Window becomes active: sync stamps then applies; install 8001 is stale.
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 21, 0, 0, 0, time.UTC)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.safeEnforcePolicy(context.Background())
	}()

	deadline := time.Now().Add(800 * time.Millisecond)
	for {
		host.mu.Lock()
		calls := host.confirmCalls
		terminated := len(host.terminated)
		host.mu.Unlock()
		if calls > 0 && terminated == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected confirm polls with no terminate while only install 8001 exists; calls=%d terminated=%d", calls, terminated)
		}
		time.Sleep(5 * time.Millisecond)
	}

	rt := l.ensureSched()
	rt.mu.Lock()
	stamp := rt.rulesAppliedAt
	rt.mu.Unlock()
	if stamp.IsZero() {
		t.Fatal("activation apply must stamp rulesAppliedAt")
	}
	if !stamp.After(install8001) {
		t.Fatalf("activation stamp %s must be after install 8001 %s", stamp, install8001)
	}
	ok, err := host.AppLockerPolicyAppliedSince(context.Background(), stamp)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("install-time 8001 must not confirm against activation stamp")
	}
	host.mu.Lock()
	if len(host.terminated) != 0 {
		host.mu.Unlock()
		t.Fatal("terminate must wait for 8001 after activation apply")
	}
	// (3) Real block-apply 8001 arrives after the stamp.
	host.confirmEventAt = stamp.Add(5 * time.Millisecond)
	host.mu.Unlock()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("safeEnforcePolicy did not finish after post-activation 8001")
	}
	host.mu.Lock()
	terminated := append([]uint32(nil), host.terminated...)
	host.mu.Unlock()
	if len(terminated) != 1 || terminated[0] != 4242 {
		t.Fatalf("terminated=%v want [4242] after post-activation 8001", terminated)
	}
	rt.mu.Lock()
	confirmed := rt.enforceConfirmed
	rt.mu.Unlock()
	if !confirmed {
		t.Fatal("must mark enforcement confirmed after post-activation 8001")
	}
	if q.hasTitleContaining("enforcement unconfirmed") {
		t.Fatal("must not take unconfirmed path when activation 8001 arrives")
	}
	if !q.hasTitleContaining("enforcement confirmed") {
		t.Fatal("expected enforcement confirmed fact")
	}
}

func TestScheduledTerminate_SkipOnConfirmCtxCancel(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.confirmAlwaysFalse = true
	probe := `C:\Program Files\Games\probe.exe`
	hash := "0x" + strings.Repeat("cd", 32)
	host.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	q := &fakeQueue{}
	cfg := testCfg()
	loop := &Loop{
		Host:                  host,
		Paths:                 Paths{DataDir: dir},
		Queue:                 q,
		Config:                &cfg,
		Zone:                  func() (string, int32) { return "UTC", 0 },
		Now:                   func() time.Time { return time.Date(2026, time.March, 2, 20, 0, 0, 0, time.FixedZone("test", 0)) },
		Log:                   NopLogger{},
		EnforceConfirmTimeout: 2 * time.Second,
		EnforceConfirmPoll:    5 * time.Millisecond,
	}
	doc := policy.Document{
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID:   testChildSID,
			Rules: []policy.AppLockerRule{{SHA256: hash, SourceFileName: "probe.exe"}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 0,
		}},
	}
	host.appLockerXML = scheduledXMLWithHash(hash)
	loop.markScheduledRulesApplied(loop.now().Add(-time.Second))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := callScheduledEdgesCtx(t, loop, doc, ctx); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	terminated := append([]uint32(nil), host.terminated...)
	host.mu.Unlock()
	if len(terminated) != 0 {
		t.Fatalf("ctx cancel during confirm must skip terminate; terminated=%v", terminated)
	}
	if q.hasTitleContaining("enforcement unconfirmed") {
		t.Fatal("ctx cancel must not emit unconfirmed fact (timeout-only path)")
	}
	rt := loop.ensureSched()
	rt.mu.Lock()
	confirmed := rt.enforceConfirmed
	rt.mu.Unlock()
	if confirmed {
		t.Fatal("ctx cancel must not mark enforcement confirmed")
	}
}

func TestAppLockerPolicyAppliedSince_RejectsStaleEvent(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	applyAt := time.Date(2026, time.March, 2, 20, 0, 0, 0, time.UTC)

	host.confirmEventAt = applyAt // at apply — inclusive StartTime trap; must reject
	ok, err := host.AppLockerPolicyAppliedSince(context.Background(), applyAt)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("8001 at apply time must not confirm (strictly after)")
	}

	host.confirmEventAt = applyAt.Add(-time.Second)
	ok, err = host.AppLockerPolicyAppliedSince(context.Background(), applyAt)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("8001 before apply must not confirm")
	}

	host.confirmEventAt = applyAt.Add(time.Second)
	ok, err = host.AppLockerPolicyAppliedSince(context.Background(), applyAt)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("8001 strictly after apply must confirm")
	}

	// Edges path: stale event must not satisfy confirm (times out → unconfirmed).
	dir := t.TempDir()
	host2 := newFakeHost()
	host2.processSID = "S-1-5-18"
	host2.confirmEventAt = applyAt
	probe := `C:\Program Files\Games\probe.exe`
	hash := "0x" + strings.Repeat("cd", 32)
	host2.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host2.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	q := &fakeQueue{}
	cfg := testCfg()
	loop := &Loop{
		Host:                  host2,
		Paths:                 Paths{DataDir: dir},
		Queue:                 q,
		Config:                &cfg,
		Zone:                  func() (string, int32) { return "UTC", 0 },
		Now:                   func() time.Time { return applyAt },
		Log:                   NopLogger{},
		EnforceConfirmTimeout: 25 * time.Millisecond,
		EnforceConfirmPoll:    5 * time.Millisecond,
	}
	doc := policy.Document{
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID:   testChildSID,
			Rules: []policy.AppLockerRule{{SHA256: hash, SourceFileName: "probe.exe"}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 0,
		}},
	}
	host2.appLockerXML = scheduledXMLWithHash(hash)
	loop.markScheduledRulesApplied(applyAt)
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	rt := loop.ensureSched()
	rt.mu.Lock()
	confirmed := rt.enforceConfirmed
	rt.mu.Unlock()
	if confirmed {
		t.Fatal("stale 8001 must not mark enforcement confirmed")
	}
	if !q.hasTitleContaining("enforcement unconfirmed") {
		t.Fatal("stale-only 8001 must take the unconfirmed timeout path")
	}
}

func TestScheduledTerminate_NeverBeforeEnforcementConfirm(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.confirmAfterN = 3 // two false polls, then true
	probe := `C:\Program Files\Games\probe.exe`
	hash := "0x" + strings.Repeat("cd", 32)
	host.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host.appLockerXML = scheduledXMLWithHash(hash)
	host.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	q := &fakeQueue{}
	cfg := testCfg()
	loop := &Loop{
		Host:                  host,
		Paths:                 Paths{DataDir: dir},
		Queue:                 q,
		Config:                &cfg,
		Zone:                  func() (string, int32) { return "UTC", 0 },
		Now:                   func() time.Time { return time.Date(2026, time.March, 2, 20, 0, 0, 0, time.FixedZone("test", 0)) },
		Log:                   NopLogger{},
		EnforceConfirmTimeout: 2 * time.Second,
		EnforceConfirmPoll:    time.Millisecond,
	}
	doc := policy.Document{
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID:   testChildSID,
			Rules: []policy.AppLockerRule{{SHA256: hash, SourceFileName: "probe.exe"}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 0,
		}},
	}
	loop.markScheduledRulesApplied(loop.now().Add(-time.Second))
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	log := append([]string(nil), host.eventLog...)
	terminated := append([]uint32(nil), host.terminated...)
	calls := host.confirmCalls
	host.mu.Unlock()
	if calls < 3 {
		t.Fatalf("confirmCalls=%d want >=3", calls)
	}
	if len(terminated) != 1 || terminated[0] != 4242 {
		t.Fatalf("terminated=%v want [4242]", terminated)
	}
	termIdx := -1
	for i, e := range log {
		if e == "terminate" {
			termIdx = i
			break
		}
	}
	if termIdx < 0 {
		t.Fatalf("no terminate in eventLog=%v", log)
	}
	confirmsBefore := 0
	for _, e := range log[:termIdx] {
		if e == "confirm" {
			confirmsBefore++
		}
	}
	if confirmsBefore < 3 {
		t.Fatalf("terminate ran before enforcement confirmed; confirmsBefore=%d log=%v", confirmsBefore, log)
	}
	if q.hasTitleContaining("enforcement unconfirmed") {
		t.Fatal("must not emit unconfirmed fact when 8001 arrives in time")
	}
}

func TestScheduledTerminate_UnconfirmedTimeoutStillTerminates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.confirmAlwaysFalse = true
	probe := `C:\Program Files\Games\probe.exe`
	hash := "0x" + strings.Repeat("cd", 32)
	host.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host.appLockerXML = scheduledXMLWithHash(hash)
	host.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	q := &fakeQueue{}
	cfg := testCfg()
	loop := &Loop{
		Host:                  host,
		Paths:                 Paths{DataDir: dir},
		Queue:                 q,
		Config:                &cfg,
		Zone:                  func() (string, int32) { return "UTC", 0 },
		Now:                   func() time.Time { return time.Date(2026, time.March, 2, 20, 0, 0, 0, time.FixedZone("test", 0)) },
		Log:                   NopLogger{},
		EnforceConfirmTimeout: 20 * time.Millisecond,
		EnforceConfirmPoll:    5 * time.Millisecond,
	}
	doc := policy.Document{
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID:   testChildSID,
			Rules: []policy.AppLockerRule{{SHA256: hash, SourceFileName: "probe.exe"}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 0,
		}},
	}
	loop.markScheduledRulesApplied(loop.now().Add(-time.Second))
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	log := append([]string(nil), host.eventLog...)
	terminated := append([]uint32(nil), host.terminated...)
	host.mu.Unlock()
	if len(terminated) != 1 || terminated[0] != 4242 {
		t.Fatalf("timeout must still terminate; terminated=%v", terminated)
	}
	if len(log) == 0 || log[0] != "confirm" {
		t.Fatalf("must poll confirm before terminate; log=%v", log)
	}
	if !q.hasTitleContaining("enforcement unconfirmed") {
		t.Fatalf("expected unconfirmed fact; batches=%d", q.countKind(agentapi.PolicyResult))
	}

	// Next tick retries confirmation; when 8001 appears, no second unconfirmed fact.
	host.mu.Lock()
	host.confirmAlwaysFalse = false
	host.confirmAfterN = 1
	host.confirmCalls = 0
	host.eventLog = nil
	host.terminated = nil
	host.appLockerXML = scheduledXMLWithHash(hash)
	host.procs = []HostProcess{{
		PID: 4243, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	host.mu.Unlock()
	before := q.countTitleContaining("enforcement unconfirmed")
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	after := q.countTitleContaining("enforcement unconfirmed")
	if after != before {
		t.Fatalf("must not re-emit unconfirmed after confirm succeeds; before=%d after=%d", before, after)
	}
	rt := loop.ensureSched()
	rt.mu.Lock()
	confirmed := rt.enforceConfirmed
	rt.mu.Unlock()
	if !confirmed {
		t.Fatal("next tick must mark enforcement confirmed")
	}
	host.mu.Lock()
	retryLog := append([]string(nil), host.eventLog...)
	host.mu.Unlock()
	termIdx := -1
	for i, e := range retryLog {
		if e == "terminate" {
			termIdx = i
			break
		}
	}
	if termIdx < 1 || retryLog[0] != "confirm" {
		t.Fatalf("retry must confirm before terminate; log=%v", retryLog)
	}
}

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
	hash := "0x" + strings.Repeat("cd", 32)
	host.procs = []HostProcess{{
		PID: 4242, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	host.fileHashes = map[string]string{
		strings.ToLower(probe): hash,
	}
	host.appLockerXML = scheduledXMLWithHash(hash)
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
	loop.markScheduledRulesApplied(loop.now().Add(-time.Second))
	if err := callScheduledEdges(t, loop, doc); err != nil {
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
	loop.schedMu.Lock()
	loop.sched = nil
	loop.schedMu.Unlock()
	loop.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 19, 50, 0, 0, time.FixedZone("test", 0))
	}
	if err := callScheduledEdges(t, loop, doc); err != nil {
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

func TestRuleMatchesProcess_PathWildcardNested(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	nested := `C:\Program Files\Games\Steam\common\GarrysMod\gmod.exe`
	sibling := `C:\Program Files\Games2\gmod.exe`
	prefix := `C:\Program Files\GamesExtra\gmod.exe`
	rule := policy.AppLockerRule{Path: `C:\Program Files\Games\*`}

	if !ruleMatchesProcess(host, HostProcess{Path: nested}, rule) {
		t.Fatal("C:\\dir\\* must match nested subdirectory (AppLocker recursive *)")
	}
	if !ruleMatchesProcess(host, HostProcess{Path: strings.ToLower(nested)}, rule) {
		t.Fatal("path wildcard match must be case-insensitive")
	}
	if !processMayMatchRules(nested, []policy.AppLockerRule{rule}) {
		t.Fatal("prefilter must accept nested path under wildcard rule")
	}
	if ruleMatchesProcess(host, HostProcess{Path: sibling}, rule) {
		t.Fatal("sibling tree C:\\dir2 must not match C:\\dir\\*")
	}
	if processMayMatchRules(sibling, []policy.AppLockerRule{rule}) {
		t.Fatal("prefilter must reject sibling prefix path")
	}
	if ruleMatchesProcess(host, HostProcess{Path: prefix}, rule) {
		t.Fatal("path prefix without separator boundary must not match")
	}
	deeper := `C:\Program Files\Games\a\b\c\d\app.exe`
	if !ruleMatchesProcess(host, HostProcess{Path: deeper}, rule) {
		t.Fatal("wildcard must match arbitrarily deep nesting")
	}
}

func TestRuleMatchesProcess_PathBasenameFallback(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	rule := policy.AppLockerRule{Path: `C:\Program Files\Games\probe.exe`}
	if !ruleMatchesProcess(host, HostProcess{Path: `probe.exe`}, rule) {
		t.Fatal("basename-only enumeration must still match an exact path rule")
	}
	if !processMayMatchRules(`probe.exe`, []policy.AppLockerRule{rule}) {
		t.Fatal("prefilter must keep basename-only image for exact path rule")
	}
	if ruleMatchesProcess(host, HostProcess{Path: `C:\Program Files\Other\probe.exe`}, rule) {
		t.Fatal("full path with same basename in another directory must not match")
	}
	if processPathMatchesRule(`gmod.exe`, `C:\Program Files\Games\*`) {
		t.Fatal("basename-only image must not match a directory wildcard without a full path")
	}
	if processPathMatchesRule(`C:\Program Files\Other\game.exe`, `game.exe`) {
		t.Fatal("bare path rule must not match a full image path by basename alone")
	}
}

func TestRuleMatchesProcess_PublisherBinaryName(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	game := `C:\Program Files\Games\game.exe`
	other := `C:\Program Files\Games\launcher.exe`
	pub := "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US"
	host.filePubs = map[string]string{
		strings.ToLower(game):  pub,
		strings.ToLower(other): pub,
	}
	gameProc := HostProcess{Path: game, OwnerSID: testChildSID, SessionID: 1, PID: 1}
	otherProc := HostProcess{Path: other, OwnerSID: testChildSID, SessionID: 1, PID: 2}

	if !ruleMatchesProcess(host, gameProc, policy.AppLockerRule{Publisher: pub}) {
		t.Fatal("publisher-only (*) should match any binary from publisher")
	}
	if !ruleMatchesProcess(host, otherProc, policy.AppLockerRule{Publisher: pub, BinaryName: "*"}) {
		t.Fatal("explicit BinaryName=* should match")
	}
	if !ruleMatchesProcess(host, gameProc, policy.AppLockerRule{Publisher: pub, BinaryName: "GAME.EXE"}) {
		t.Fatal("publisher+binary_name should match case-insensitively on basename")
	}
	if ruleMatchesProcess(host, otherProc, policy.AppLockerRule{Publisher: pub, BinaryName: "game.exe"}) {
		t.Fatal("publisher+binary_name must not match a different binary from same publisher")
	}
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

func TestDrift_ActiveScheduledBlockRestoresExpanded(t *testing.T) {
	t.Parallel()
	hash := "0x" + strings.Repeat("ab", 32)
	doc := emptyPolicyDoc()
	doc["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid": testChildSID,
				"rules": []any{
					map[string]any{"sha256": hash, "source_file_name": "probe.exe"},
				},
				"blocked": []any{
					map[string]any{
						"days":  []any{"su", "mo", "tu", "we", "th", "fr", "sa"},
						"start": "20:00",
						"end":   "08:00",
					},
				},
				"warn_minutes": 0,
			},
		},
	}
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	// Monday 21:00 — inside the evening window.
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 21, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("expected scheduled AppLocker after apply; xml=%q", truncate(host.appLockerXML, 200))
	}

	// Simulate AppLocker drift while lastActive already matches (no sync heal).
	host.appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="NotConfigured"></RuleCollection></AppLockerPolicy>`
	rt := l.ensureSched()
	rt.mu.Lock()
	rt.lastActive[testChildSID] = true
	rt.mu.Unlock()

	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("drift restore must keep active scheduled AppLocker rules; xml=%q", truncate(host.appLockerXML, 200))
	}
}

func TestTerminateMatching_HashCachedAcrossTicks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	probe := `C:\Program Files\Games\probe.exe`
	other := `C:\Program Files\Games\other.exe`
	hash := "0x" + strings.Repeat("cd", 32)
	host.fileHashes = map[string]string{
		strings.ToLower(probe): hash,
		strings.ToLower(other): "0x" + strings.Repeat("ee", 32),
	}
	host.appLockerXML = scheduledXMLWithHash(hash)
	// N unchanged processes sharing one image + decoys with other basenames.
	const n = 8
	for i := 0; i < n; i++ {
		host.procs = append(host.procs, HostProcess{
			PID: uint32(1000 + i), SessionID: 2, OwnerSID: testChildSID, Path: probe,
		})
		host.procs = append(host.procs, HostProcess{
			PID: uint32(2000 + i), SessionID: 2, OwnerSID: testChildSID, Path: other,
		})
	}
	cfg := testCfg()
	loop := &Loop{
		Host:   host,
		Paths:  Paths{DataDir: dir},
		Queue:  &fakeQueue{},
		Config: &cfg,
		Zone:   func() (string, int32) { return "UTC", 0 },
		Now:    func() time.Time { return time.Date(2026, time.March, 2, 20, 0, 0, 0, time.FixedZone("test", 0)) },
		Log:    NopLogger{},
	}
	doc := policy.Document{
		ScheduledAppBlocks: []policy.ScheduledAppBlock{{
			SID: testChildSID,
			Rules: []policy.AppLockerRule{{
				SHA256:         hash,
				SourceFileName: "probe.exe",
			}},
			Blocked: []policy.BlockedWindow{{
				Days: []time.Weekday{
					time.Sunday, time.Monday, time.Tuesday, time.Wednesday,
					time.Thursday, time.Friday, time.Saturday,
				},
				Start: mustMin(t, "20:00"),
				End:   mustMin(t, "08:00"),
			}},
			WarnMinutes: 0,
		}},
	}
	loop.markScheduledRulesApplied(loop.now().Add(-time.Second))
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	firstCalls := host.sha256Calls
	host.mu.Unlock()
	if firstCalls != 1 {
		t.Fatalf("sha256Calls after first tick=%d want 1 (one image; decoys prefiltered)", firstCalls)
	}
	if len(host.terminated) != n {
		t.Fatalf("terminated=%d want %d", len(host.terminated), n)
	}

	// Respawn same images; second tick must use the identity cache.
	host.mu.Lock()
	host.terminated = nil
	host.procs = nil
	for i := 0; i < n; i++ {
		host.procs = append(host.procs, HostProcess{
			PID: uint32(3000 + i), SessionID: 2, OwnerSID: testChildSID, Path: probe,
		})
		host.procs = append(host.procs, HostProcess{
			PID: uint32(4000 + i), SessionID: 2, OwnerSID: testChildSID, Path: other,
		})
	}
	host.mu.Unlock()
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	secondCalls := host.sha256Calls
	host.mu.Unlock()
	if secondCalls != 1 {
		t.Fatalf("sha256Calls after second tick=%d want 1 (cached per image identity)", secondCalls)
	}
}

func TestScheduledSync_WindowEndRaceHealedNextTick(t *testing.T) {
	t.Parallel()
	// (a) Window ends between sync and edges: sync skipped teardown while
	// edges set lastActive=false; next tick must still remove denies.
	doc := scheduledBlockPolicyDoc(t)
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, doc)}
	l, _ := testLoop(t, host, api)
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 21, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("expected denies after active apply; xml=%q", truncate(host.appLockerXML, 200))
	}

	// Race residue: edges saw inactive and cleared lastActive, but sync did
	// not tear down AppLocker (mutex released before edges Evaluate).
	rt := l.ensureSched()
	rt.mu.Lock()
	rt.lastActive[testChildSID] = false
	rt.mu.Unlock()
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 12, 0, 0, 0, time.UTC)
	}
	l.safeEnforcePolicy(context.Background())
	if strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("next tick must remove denies after window-end race; xml=%q", truncate(host.appLockerXML, 200))
	}
	if !strings.Contains(host.appLockerXML, `EnforcementMode="NotConfigured"`) {
		t.Fatalf("want NotConfigured after teardown, got %s", truncate(host.appLockerXML, 200))
	}
}

func TestScheduledSync_StaleLastActiveHealed(t *testing.T) {
	t.Parallel()
	// (b) lastActive=false with scheduled rules still applied → heal on next tick.
	doc := scheduledBlockPolicyDoc(t)
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, doc)}
	l, _ := testLoop(t, host, api)
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 21, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("expected denies after active apply; xml=%q", truncate(host.appLockerXML, 200))
	}

	rt := l.ensureSched()
	rt.mu.Lock()
	rt.lastActive[testChildSID] = false
	rt.mu.Unlock()
	// Still "outside window" for desired state; sync must not gate on lastActive.
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 12, 0, 0, 0, time.UTC)
	}
	l.mu.Lock()
	pol, ok := l.scheduledDocLocked()
	if !ok {
		l.mu.Unlock()
		t.Fatal("expected scheduled document")
	}
	now := l.now()
	evals, err := evaluateAllScheduled(pol, now)
	if err != nil {
		l.mu.Unlock()
		t.Fatal(err)
	}
	if err := l.syncScheduledAppLockerLocked(context.Background(), pol, evals, nil); err != nil {
		l.mu.Unlock()
		t.Fatal(err)
	}
	l.mu.Unlock()
	if strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("stale lastActive=false must not leave denies; xml=%q", truncate(host.appLockerXML, 200))
	}
}

func TestScheduledSync_RestartInactiveRemovesDenies(t *testing.T) {
	t.Parallel()
	// (c) Restart with denies applied and window inactive → removed from
	// actual vs desired (no lastActive memory).
	doc := scheduledBlockPolicyDoc(t)
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, doc)}
	l, _ := testLoop(t, host, api)
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 21, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("expected denies after active apply; xml=%q", truncate(host.appLockerXML, 200))
	}

	// New Loop = process restart: same host/paths/applied, empty lastActive.
	l2 := &Loop{
		Config:    l.Config,
		Log:       NopLogger{},
		Queue:     &fakeQueue{},
		Applied:   l.Applied,
		Host:      host,
		Paths:     l.Paths,
		NewClient: l.NewClient,
		Zone:      l.Zone,
		Now: func() time.Time {
			return time.Date(2026, time.March, 2, 12, 0, 0, 0, time.UTC)
		},
		wake: make(chan struct{}, 1),
	}
	l2.desired.Store(1)
	l2.safeEnforcePolicy(context.Background())
	if strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("restart outside window must remove denies; xml=%q", truncate(host.appLockerXML, 200))
	}
	if !strings.Contains(host.appLockerXML, `EnforcementMode="NotConfigured"`) {
		t.Fatalf("want NotConfigured after restart teardown, got %s", truncate(host.appLockerXML, 200))
	}
}

func TestScheduledSync_ExeOnlyDocumentDoesNotReapplyAppx(t *testing.T) {
	t.Parallel()
	// Older cached block_exe documents omit SrpV2\Appx. applyDocument synthesizes
	// the Appx baseline; an inactive scheduled tick must compare against that
	// paired Appx or every enforce tick reapplies AppLocker.
	doc := scheduledBlockPolicyDoc(t)
	doc["machine"] = []any{
		map[string]any{
			"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe`, "value": "EnforcementMode",
			"type": "REG_DWORD", "data": 1, "op": "set",
		},
		map[string]any{
			"key":   `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + testAllowGUID,
			"value": "Value", "type": "REG_SZ", "data": allowAllXML(testAllowGUID), "op": "set",
		},
	}
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, doc)}
	l, _ := testLoop(t, host, api)
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 12, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, `Type="Appx"`) {
		t.Fatalf("apply must synthesize Appx; xml=%s", truncate(host.appLockerXML, 400))
	}
	setsBefore := len(host.appLockerSets)

	l.mu.Lock()
	pol, ok := l.scheduledDocLocked()
	if !ok {
		l.mu.Unlock()
		t.Fatal("expected scheduled document")
	}
	evals, err := evaluateAllScheduled(pol, l.now())
	if err != nil {
		l.mu.Unlock()
		t.Fatal(err)
	}
	if err := l.syncScheduledAppLockerLocked(context.Background(), pol, evals, nil); err != nil {
		l.mu.Unlock()
		t.Fatal(err)
	}
	l.mu.Unlock()
	if len(host.appLockerSets) != setsBefore {
		t.Fatalf("inactive Exe-only sync must not reapply AppLocker; sets before=%d after=%d", setsBefore, len(host.appLockerSets))
	}
}

func scheduledBlockPolicyDoc(t *testing.T) map[string]any {
	t.Helper()
	hash := "0x" + strings.Repeat("ab", 32)
	doc := emptyPolicyDoc()
	doc["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid": testChildSID,
				"rules": []any{
					map[string]any{"sha256": hash, "source_file_name": "probe.exe"},
				},
				"blocked": []any{
					map[string]any{
						"days":  []any{"su", "mo", "tu", "we", "th", "fr", "sa"},
						"start": "20:00",
						"end":   "08:00",
					},
				},
				"warn_minutes": 0,
			},
		},
	}
	return doc
}

func callScheduledEdges(t *testing.T, loop *Loop, doc policy.Document) error {
	t.Helper()
	return callScheduledEdgesCtx(t, loop, doc, context.Background())
}

func callScheduledEdgesCtx(t *testing.T, loop *Loop, doc policy.Document, ctx context.Context) error {
	t.Helper()
	now := loop.now()
	evals, err := evaluateAllScheduled(doc, now)
	if err != nil {
		return err
	}
	return loop.scheduledEdges(ctx, doc, now, evals, evaluateAllQuotas(doc, now))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func mustMin(t *testing.T, s string) int {
	t.Helper()
	m, err := schedule.ParseHHMM(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
