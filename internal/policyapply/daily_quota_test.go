package policyapply

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/policycatalog"
)

func TestLocalTodayAndDayStart(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 2*3600)
	now := time.Date(2026, time.March, 2, 21, 15, 0, 0, loc)
	if got := localToday(now); got != "2026-03-02" {
		t.Fatalf("localToday=%q", got)
	}
	start := localDayStart(now)
	if start.Hour() != 0 || start.Minute() != 0 || start.Day() != 2 {
		t.Fatalf("dayStart=%v", start)
	}
	if start.Location() != loc {
		t.Fatal("dayStart must keep now's location")
	}
}

func TestExpandQuota_ActiveMergesAppLocker(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("test", 0)
	now := time.Date(2026, time.March, 2, 15, 0, 0, 0, loc)
	hash := "0x" + strings.Repeat("ab", 32)
	doc := policy.Document{
		Machine: []policy.RegistryEntry{},
		Users:   map[string][]policy.RegistryEntry{},
		DailyAppQuotas: []policy.DailyAppQuota{{
			SID:         testChildSID,
			Rules:       []policy.AppLockerRule{{SHA256: hash}},
			WarnMinutes: 10,
			BlockedDate: "2026-03-02",
		}},
	}
	expanded, err := expandFromQuotaEvals(doc, evaluateAllQuotas(doc, now))
	if err != nil {
		t.Fatal(err)
	}
	if len(expanded.Machine) < 2 {
		t.Fatalf("machine entries=%d want baseline+deny", len(expanded.Machine))
	}
	foundDeny := false
	for _, e := range expanded.Machine {
		if strings.Contains(string(e.Data), "FileHashRule") || strings.Contains(string(e.Data), "Deny") {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Fatalf("expected deny entries; machine=%v", expanded.Machine)
	}

	out, err := expandFromQuotaEvals(doc, evaluateAllQuotas(doc, now.Add(24*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Machine) != 0 {
		t.Fatalf("yesterday blocked_date must not expand: %d", len(out.Machine))
	}
}

func TestDailyQuota_ActiveBlockedDateAppliesConfirmKills(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.appIDAlreadyRunning = true
	hash := "0x" + strings.Repeat("cd", 32)
	probe := `C:\Program Files\Games\probe.exe`
	host.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host.procs = []HostProcess{{
		PID: 5151, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	host.procs = append(host.procs,
		HostProcess{PID: 99, SessionID: 3, OwnerSID: "S-1-5-21-9-9-9-1001", Path: probe},
		HostProcess{PID: 7, SessionID: 0, OwnerSID: testChildSID, Path: probe},
	)
	host.appLockerXML = scheduledXMLWithHash(hash)

	doc := dailyQuotaPolicyDoc(t, hash, "2026-03-02", "")
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	l.EnforceConfirmTimeout = 1500 * time.Millisecond
	l.EnforceConfirmPoll = 15 * time.Millisecond
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 15, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("active blocked_date must write AppLocker; xml=%q", truncate(host.appLockerXML, 200))
	}
	host.mu.Lock()
	terminated := append([]uint32(nil), host.terminated...)
	host.mu.Unlock()
	if len(terminated) != 1 || terminated[0] != 5151 {
		t.Fatalf("terminated=%v want [5151]", terminated)
	}
	if !q.hasTitleContaining("daily_quota terminate pid=5151") {
		t.Fatal("expected daily_quota terminate fact")
	}
	if !q.hasTitleContaining("daily_quota enforcement confirmed") &&
		!q.hasTitleContaining("enforcement unconfirmed") {
		t.Fatal("expected confirm or unconfirmed fact")
	}
}

func TestDailyQuota_YesterdayBlockedDateOfflineRemoves(t *testing.T) {
	t.Parallel()
	hash := "0x" + strings.Repeat("ab", 32)
	doc := dailyQuotaPolicyDoc(t, hash, "2026-03-01", "")
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, doc)}
	l, _ := testLoop(t, host, api)

	// Apply while blocked_date matches localToday.
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 1, 15, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("expected denies while blocked_date matches; xml=%q", truncate(host.appLockerXML, 200))
	}

	// Offline next morning: same cached document, localToday advances.
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC)
	}
	probe := `C:\Program Files\Games\probe.exe`
	host.fileHashes = map[string]string{strings.ToLower(probe): hash}
	host.procs = []HostProcess{{
		PID: 5151, SessionID: 2, OwnerSID: testChildSID, Path: probe,
	}}
	l.safeEnforcePolicy(context.Background())
	if strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("offline next day must remove quota denies; xml=%q", truncate(host.appLockerXML, 200))
	}
	host.mu.Lock()
	terminated := append([]uint32(nil), host.terminated...)
	host.mu.Unlock()
	if len(terminated) != 0 {
		t.Fatalf("inactive quota must not kill; terminated=%v", terminated)
	}
}

func TestDailyQuota_WarnToastOnceAndRearm(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{{ID: 4, UserSID: testChildSID, State: "active"}}
	hash := "0x" + strings.Repeat("ee", 32)
	cfg := testCfg()
	loop := &Loop{
		Host:   host,
		Paths:  Paths{DataDir: dir},
		Queue:  &fakeQueue{},
		Config: &cfg,
		Zone:   func() (string, int32) { return "UTC", 0 },
		Now: func() time.Time {
			return time.Date(2026, time.March, 2, 15, 0, 0, 0, time.FixedZone("test", 0))
		},
		Log: NopLogger{},
	}
	doc := policy.Document{
		DailyAppQuotas: []policy.DailyAppQuota{{
			SID:         testChildSID,
			Rules:       []policy.AppLockerRule{{SHA256: hash}},
			WarnMinutes: 10,
			WarnDate:    "2026-03-02",
		}},
	}
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 1 {
		t.Fatalf("notifications=%v want 1", host.notifications)
	}
	if !strings.Contains(host.notifications[0], "Daily app time") {
		t.Fatalf("body=%q", host.notifications[0])
	}

	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 1 {
		t.Fatalf("warn must not spam; notifications=%v", host.notifications)
	}

	// Server clears warn_date (limit raise) then re-arms → fire again.
	doc.DailyAppQuotas[0].WarnDate = ""
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	doc.DailyAppQuotas[0].WarnDate = "2026-03-02"
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 2 {
		t.Fatalf("re-arm must fire again; notifications=%d", len(host.notifications))
	}

	// Removing the quota must re-arm; re-assigning the same SID later that day
	// with warn_date today must toast again.
	if err := callScheduledEdges(t, loop, policy.Document{}); err != nil {
		t.Fatal(err)
	}
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 3 {
		t.Fatalf("removed quota must re-arm; notifications=%d", len(host.notifications))
	}

	key := warnKey("quota", testChildSID, localDayStart(loop.now()))
	if !strings.HasPrefix(key, "quota|") {
		t.Fatalf("key=%q", key)
	}
	if key == warnKey("sched", testChildSID, localDayStart(loop.now())) {
		t.Fatal("quota warn key must not collide with sched")
	}
	if key == warnKey("logon", testChildSID, localDayStart(loop.now())) {
		t.Fatal("quota warn key must not collide with logon")
	}
}

func TestDailyQuota_FailedApplyDoesNotRearmWarn(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{{ID: 4, UserSID: testChildSID, State: "active"}}
	hash := "0x" + strings.Repeat("ee", 32)
	warnDoc := dailyQuotaPolicyDoc(t, hash, "", "2026-03-02")
	api := &fakeAPI{body: policyBody(1, warnDoc)}
	l, _ := testLoop(t, host, api)
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 15, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 1 {
		t.Fatalf("notifications=%v want 1 after warn_date apply", host.notifications)
	}

	api.mu.Lock()
	api.status = http.StatusInternalServerError
	api.mu.Unlock()
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.safeEnforcePolicy(context.Background())
	if len(host.notifications) != 1 {
		t.Fatalf("failed apply must keep quota warn dedupe; notifications=%d", len(host.notifications))
	}
}

func TestDailyQuota_RemovedQuotaRearmsOnReapply(t *testing.T) {
	t.Parallel()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	host.sessions = []HostSession{{ID: 4, UserSID: testChildSID, State: "active"}}
	hash := "0x" + strings.Repeat("ee", 32)
	warnDoc := dailyQuotaPolicyDoc(t, hash, "", "2026-03-02")
	api := &fakeAPI{body: policyBody(1, warnDoc)}
	l, _ := testLoop(t, host, api)
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 15, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 1 {
		t.Fatalf("notifications=%v want 1 after warn_date apply", host.notifications)
	}

	api.body = policyBody(2, emptyPolicyDoc())
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}

	api.body = policyBody(3, warnDoc)
	l.desired.Store(3)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(host.notifications) != 2 {
		t.Fatalf("re-assign after quota removal must toast again; notifications=%d", len(host.notifications))
	}
}

func TestDailyQuota_CoexistsWithBlockExeAndScheduled(t *testing.T) {
	t.Parallel()
	hashQuota := "0x" + strings.Repeat("11", 32)
	hashSched := "0x" + strings.Repeat("22", 32)
	hashPerm := "0x" + strings.Repeat("33", 32)

	permEntries, err := policycatalog.AppLockerEnforceMachineEntries(testChildSID, []policy.AppLockerRule{{
		SHA256: hashPerm, SourceFileName: "perm.exe",
	}})
	if err != nil {
		t.Fatal(err)
	}
	machine := make([]any, 0, len(permEntries))
	for _, e := range permEntries {
		var data any
		if err := json.Unmarshal(e.Data, &data); err != nil {
			t.Fatal(err)
		}
		machine = append(machine, map[string]any{
			"key": e.Key, "value": e.Value, "type": e.Type, "data": data, "op": e.Op,
		})
	}

	doc := emptyPolicyDoc()
	doc["machine"] = machine
	doc["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid": testChildSID,
				"rules": []any{
					map[string]any{"sha256": hashSched, "source_file_name": "sched.exe"},
				},
				"blocked": []any{
					map[string]any{
						"days":  []any{"su", "mo", "tu", "we", "th", "fr", "sa"},
						"start": "00:00",
						"end":   "23:59",
					},
				},
				"warn_minutes": 0,
			},
		},
		"daily_app_quotas": []any{
			map[string]any{
				"sid": testChildSID,
				"rules": []any{
					map[string]any{"sha256": hashQuota, "source_file_name": "quota.exe"},
				},
				"warn_minutes": 10,
				"blocked_date": "2026-03-02",
			},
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
	xml := strings.ToLower(host.appLockerXML)
	for _, h := range []string{hashPerm, hashSched, hashQuota} {
		norm := strings.TrimPrefix(strings.ToLower(h), "0x")
		if !strings.Contains(xml, norm) {
			t.Fatalf("expected hash %s in AppLocker xml=%q", h, truncate(host.appLockerXML, 300))
		}
	}

	// Lift quota only: clear blocked_date; permanent + scheduled must remain.
	doc2 := emptyPolicyDoc()
	doc2["machine"] = machine
	doc2["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid": testChildSID,
				"rules": []any{
					map[string]any{"sha256": hashSched, "source_file_name": "sched.exe"},
				},
				"blocked": []any{
					map[string]any{
						"days":  []any{"su", "mo", "tu", "we", "th", "fr", "sa"},
						"start": "00:00",
						"end":   "23:59",
					},
				},
				"warn_minutes": 0,
			},
		},
		"daily_app_quotas": []any{
			map[string]any{
				"sid": testChildSID,
				"rules": []any{
					map[string]any{"sha256": hashQuota, "source_file_name": "quota.exe"},
				},
				"warn_minutes": 10,
			},
		},
	}
	api.body = policyBody(2, doc2)
	l.desired.Store(2)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	xml = strings.ToLower(host.appLockerXML)
	if strings.Contains(xml, strings.TrimPrefix(strings.ToLower(hashQuota), "0x")) {
		t.Fatalf("quota hash must be gone after lift; xml=%q", truncate(host.appLockerXML, 300))
	}
	for _, h := range []string{hashPerm, hashSched} {
		norm := strings.TrimPrefix(strings.ToLower(h), "0x")
		if !strings.Contains(xml, norm) {
			t.Fatalf("lifting quota must keep %s; xml=%q", h, truncate(host.appLockerXML, 300))
		}
	}
}

func TestDailyQuota_PublisherBinaryNamePrecision(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	host := newFakeHost()
	host.processSID = "S-1-5-18"
	game := `C:\Program Files\Games\game.exe`
	other := `C:\Program Files\Games\launcher.exe`
	pub := "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US"
	host.filePubs = map[string]string{
		strings.ToLower(game):  pub,
		strings.ToLower(other): pub,
	}
	host.appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"><FilePublisherRule Id="{x}" Name="deny" UserOrGroupSid="S-1-1-0" Action="Deny"><Conditions><FilePublisherCondition PublisherName="O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US" ProductName="*" BinaryName="GAME.EXE"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions></FilePublisherRule></RuleCollection></AppLockerPolicy>`
	host.procs = []HostProcess{
		{PID: 1, SessionID: 2, OwnerSID: testChildSID, Path: game},
		{PID: 2, SessionID: 2, OwnerSID: testChildSID, Path: other},
	}
	cfg := testCfg()
	loop := &Loop{
		Host:   host,
		Paths:  Paths{DataDir: dir},
		Queue:  &fakeQueue{},
		Config: &cfg,
		Zone:   func() (string, int32) { return "UTC", 0 },
		Now: func() time.Time {
			return time.Date(2026, time.March, 2, 15, 0, 0, 0, time.FixedZone("test", 0))
		},
		Log: NopLogger{},
	}
	doc := policy.Document{
		DailyAppQuotas: []policy.DailyAppQuota{{
			SID: testChildSID,
			Rules: []policy.AppLockerRule{{
				Publisher:  pub,
				BinaryName: "game.exe",
			}},
			BlockedDate: "2026-03-02",
		}},
	}
	loop.markScheduledRulesApplied(loop.now().Add(-time.Second))
	if err := callScheduledEdges(t, loop, doc); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	terminated := append([]uint32(nil), host.terminated...)
	host.mu.Unlock()
	if len(terminated) != 1 || terminated[0] != 1 {
		t.Fatalf("terminated=%v want [1] (game.exe only)", terminated)
	}
}

func TestDrift_ActiveDailyQuotaRestoresExpanded(t *testing.T) {
	t.Parallel()
	hash := "0x" + strings.Repeat("ab", 32)
	doc := dailyQuotaPolicyDoc(t, hash, "2026-03-02", "")
	host := newFakeHost()
	api := &fakeAPI{body: policyBody(1, doc)}
	l, q := testLoop(t, host, api)
	l.Now = func() time.Time {
		return time.Date(2026, time.March, 2, 15, 0, 0, 0, time.UTC)
	}
	l.desired.Store(1)
	if err := l.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("expected quota AppLocker after apply; xml=%q", truncate(host.appLockerXML, 200))
	}

	host.appLockerXML = `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="NotConfigured"></RuleCollection></AppLockerPolicy>`
	if err := l.reconcileDrift(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q.countKind(agentapi.PolicyDrift) != 1 {
		t.Fatalf("drift facts=%d want 1", q.countKind(agentapi.PolicyDrift))
	}
	if !strings.Contains(host.appLockerXML, "FileHashRule") {
		t.Fatalf("drift restore must keep active quota AppLocker; xml=%q", truncate(host.appLockerXML, 200))
	}
}

func dailyQuotaPolicyDoc(t *testing.T, hash, blockedDate, warnDate string) map[string]any {
	t.Helper()
	doc := emptyPolicyDoc()
	q := map[string]any{
		"sid": testChildSID,
		"rules": []any{
			map[string]any{"sha256": hash, "source_file_name": "probe.exe"},
		},
		"warn_minutes": 10,
	}
	if blockedDate != "" {
		q["blocked_date"] = blockedDate
	}
	if warnDate != "" {
		q["warn_date"] = warnDate
	}
	doc["extras"] = map[string]any{
		"daily_app_quotas": []any{q},
	}
	return doc
}
