//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Windows 11 Pro interactive daily-quota cases.
//
// Requires an e2ediag-built dad-joke.exe (same as CI Windows E2E / scheduled-block Pro).
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_E2E_CONSOLE_USER='consoleuser'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -v -count=1 -tags=e2e -timeout 45m ./e2e -run 'TestDailyQuotaPro_'
//
// Includes path-only nested wildcard terminate + same-day re-apply
// (TestDailyQuotaPro_WildcardNestedPathKillAndSameDayReapply).
// These tests were NOT executed in this cloud agent environment (no local
// Windows 11 Pro workstation). Maintainers run them on Pro after CI is green.
func TestDailyQuotaPro_WarnKillBlockThenAllowUnrelated(t *testing.T) {
	win11ProInteractive(t)
	consoleUser, sid, sessionID := requireActiveConsoleUser(t)
	_ = consoleUser
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	_ = os.Remove(e2eLastNotifyPath)
	gui := signedForegroundExe(t)
	t.Cleanup(func() {
		_ = os.Remove(e2eLastNotifyPath)
		killProcessesAtPath(t, gui)
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	hash := appLockerHashForPath(t, gui, sid)
	cp := startLiveControlPlane(t)
	installLivePolicyAgent(t, cp.URL(), cp.agentTok)
	machineID := readAgentConfig(t).MachineID
	waitMachineRegistered(t, cp, machineID, 60*time.Second)

	// limit=2 / warn=1: remaining starts at 120s (ok). ~60s of foreground
	// usage enters the warn band; ~120s exhausts and the server stamps blocked_date.
	cp.assignDailyQuota(t, machineID, sid, hash, 2, 1)
	st := cp.waitApplied(t, machineID, 180*time.Second)
	row := quotaStatusRow(t, st)
	if row["state"] != "ok" {
		t.Fatalf("fresh quota must start ok before foreground usage; row=%v", row)
	}
	if _, stamped := cp.compiledQuota(t, machineID)["warn_date"]; stamped {
		t.Fatal("server must not stamp warn_date before usage approaches the limit")
	}

	since := time.Now()
	pid, err := e2eLaunchInSessionAsync(t, sessionID, gui, nil)
	if err != nil {
		t.Fatalf("console-session foreground launch %s: %v", gui, err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pid) {
		t.Fatal("foreground exe exited before quota accounting")
	}
	gotSess := processSessionID(t, pid)
	if gotSess == 0 {
		t.Fatalf("pid=%d is in session 0; launch must be interactive", pid)
	}
	if gotSess != sessionID {
		t.Fatalf("session=%d want console session=%d", gotSess, sessionID)
	}
	if gotPath := processImagePath(t, pid); !strings.EqualFold(gotPath, gui) {
		t.Fatalf("foreground process path=%q want launched exe %q", gotPath, gui)
	}
	startQuotaFocusHelper(t, sessionID, pid)

	fact := waitEnrichedFGSample(t, cp, machineID, sid, gui, hash, since, 90*time.Second)
	t.Logf("enriched fg.sample path=%v publisher=%v sha256=%v dur_s=%v", fact["path"], fact["publisher"], fact["sha256"], fact["dur_s"])

	localDate, _ := row["local_date"].(string)
	if localDate == "" {
		localDate = time.Now().Format("2006-01-02")
	}
	assertUsageHasForeground(t, cp.getUsage(t, machineID, localDate), gui, hash)

	// Keep the window foreground until the server itself stamps warning, then exhaustion.
	warnDeadline := time.Now().Add(4 * time.Minute)
	for {
		if !processAlive(t, pid) {
			t.Fatal("foreground exe exited before server warning stamp")
		}
		st = cp.policyStatus(t, machineID)
		row = quotaStatusRow(t, st)
		if row["state"] == "warning" || row["state"] == "exhausted" {
			break
		}
		if time.Now().After(warnDeadline) {
			t.Fatalf("server did not enter warning from live fg usage; row=%v", row)
		}
		time.Sleep(2 * time.Second)
	}
	if row["state"] != "warning" {
		t.Fatalf("live usage must enter warning before exhaustion; row=%v", row)
	}
	q := cp.compiledQuota(t, machineID)
	wantWarn, _ := row["local_date"].(string)
	if wantWarn == "" {
		wantWarn = localDate
	}
	if q["warn_date"] != wantWarn {
		t.Fatalf("warning must stamp warn_date=%s; compiled=%v row=%v", wantWarn, q, row)
	}
	cp.waitApplied(t, machineID, 180*time.Second)
	waitDailyQuotaWarnNotify(t, sessionID, 90*time.Second)

	exhaustDeadline := time.Now().Add(4 * time.Minute)
	for {
		st = cp.policyStatus(t, machineID)
		row = quotaStatusRow(t, st)
		if row["state"] == "exhausted" {
			break
		}
		if !processAlive(t, pid) && row["state"] != "exhausted" {
			t.Fatalf("foreground exe died before exhaustion; row=%v", row)
		}
		if time.Now().After(exhaustDeadline) {
			t.Fatalf("server did not exhaust quota from live fg usage; row=%v", row)
		}
		time.Sleep(2 * time.Second)
	}
	q = cp.compiledQuota(t, machineID)
	wantDate, _ := row["local_date"].(string)
	if wantDate == "" {
		wantDate = localDate
	}
	if q["blocked_date"] != wantDate {
		t.Fatalf("exhaustion must stamp blocked_date=%s; compiled=%v", wantDate, q)
	}
	if row["blocked_date"] != wantDate {
		t.Fatalf("policy-status blocked_date=%v want %s", row["blocked_date"], wantDate)
	}

	blockAt := time.Now()
	cp.waitApplied(t, machineID, 180*time.Second)
	deadline := time.Now().Add(90 * time.Second)
	for processAlive(t, pid) {
		if time.Now().After(deadline) {
			t.Fatalf("foreground exe still alive after server blocked_date stamp (pid=%d sess=%d)", pid, gotSess)
		}
		time.Sleep(time.Second)
	}
	assertConsoleSessionDeniedExe(t, sessionID, gui, blockAt)
	assertConsoleSessionAllowedExe(t, sessionID, `C:\Windows\System32\hostname.exe`)
}

func TestDailyQuotaPro_NonTargetUserNotKilled(t *testing.T) {
	win11ProInteractive(t)
	_, sid, sessionID := requireActiveConsoleUser(t)
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	// Register clear first so LIFO cleanup stops the agent (install cleanup)
	// before AppLocker restore — avoids stale PolicyConverter races after fail.
	t.Cleanup(func() {
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)
	today := time.Now().Format("2006-01-02")

	// e2eLaunchInSessionAsync talks to e2ediag via ipc-control.json under the
	// installed agent — install an empty document first, then launch probes,
	// then bump to blocked_date.
	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, e2eEmptyDoc())
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	otherUser, otherPass := createStandardUser(t, "djqbg_")
	otherPID, err := startAsUserAsync(t, otherUser, otherPass, probe, []string{"-n", "300", "127.0.0.1"})
	if err != nil {
		t.Fatalf("background other-user probe: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, otherPID) {
		t.Fatal("other-user probe exited before quota apply")
	}

	consolePID, err := e2eLaunchInSessionAsync(t, sessionID, probe, []string{"-n", "300", "127.0.0.1"})
	if err != nil {
		t.Fatalf("console probe launch: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, consolePID) {
		t.Fatal("console probe exited before quota apply")
	}

	mock.SetDocument(2, dailyQuotaDoc(sid, hash, probe, today, ""))
	mock.waitApplied(t, 2, 180*time.Second)

	deadline := time.Now().Add(90 * time.Second)
	for processAlive(t, consolePID) {
		if time.Now().After(deadline) {
			t.Fatalf("console probe still alive after blocked_date (pid=%d)", consolePID)
		}
		time.Sleep(time.Second)
	}
	if !processAlive(t, otherPID) {
		t.Fatal("non-target user's matching process must NOT be killed by daily quota")
	}
}

func TestDailyQuotaPro_MidDayLimitRaiseUnblocksLive(t *testing.T) {
	win11ProInteractive(t)
	_, sid, sessionID := requireActiveConsoleUser(t)
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	t.Cleanup(func() {
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)
	today := time.Now().Format("2006-01-02")

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, dailyQuotaDoc(sid, hash, probe, today, ""))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))

	// Parent raises limit → server clears blocked_date.
	mock.SetDocument(2, dailyQuotaDoc(sid, hash, probe, "", ""))
	mock.waitApplied(t, 2, 180*time.Second)

	deadline := time.Now().Add(3 * time.Minute)
	var lastErr error
	for {
		_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, probe, []string{"-n", "1", "127.0.0.1"}, 20*time.Second)
		if err == nil && exitCode == 0 {
			t.Logf("mid-day unblock launch ok exit=0 (no reboot)")
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("cleared blocked_date must allow launch with no reboot; last err=%v", lastErr)
		}
		time.Sleep(5 * time.Second)
	}
}

func TestDailyQuotaPro_OfflineYesterdayAutoUnblock(t *testing.T) {
	win11ProInteractive(t)
	_, sid, sessionID := requireActiveConsoleUser(t)
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	t.Cleanup(func() {
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)
	today := time.Now()
	yesterday := today.Add(-24 * time.Hour).Format("2006-01-02")

	mock := startMockPolicyAPI(t)
	backend := mock.URL()
	// Exhaust for today so AppLocker denies are live on the cached document.
	mock.SetDocument(1, dailyQuotaDoc(sid, hash, probe, today.Format("2006-01-02"), ""))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))

	// Take AgentAPI offline first. Unblock must not depend on a later policy fetch.
	_ = mock.srv.Close()
	assertBackendUnreachable(t, backend)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))

	// Stale stamp stays on the already-applied cache: rewrite document.json to
	// yesterday, then reload it by restarting the service while the server is down.
	rewriteCachedQuotaBlockedDate(t, yesterday)
	mustPowershell(t, fmt.Sprintf(`Stop-Service -Name '%s' -Force`, serviceName))
	waitServiceState(t, "Stopped", 60*time.Second)
	mustPowershell(t, fmt.Sprintf(`Start-Service -Name '%s'`, serviceName))
	waitServiceState(t, "Running", 60*time.Second)
	assertBackendUnreachable(t, backend)

	deadline := time.Now().Add(3 * time.Minute)
	var lastErr error
	for {
		assertBackendUnreachable(t, backend)
		_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, probe, []string{"-n", "1", "127.0.0.1"}, 20*time.Second)
		if err == nil && exitCode == 0 {
			t.Logf("offline yesterday blocked_date auto-unblock launch ok")
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("yesterday blocked_date must unblock offline with server unreachable; last err=%v", lastErr)
		}
		time.Sleep(5 * time.Second)
	}
}

func TestDailyQuotaPro_CoexistsWithScheduledBlock(t *testing.T) {
	win11ProInteractive(t)
	_, sid, sessionID := requireActiveConsoleUser(t)
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	t.Cleanup(func() {
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)
	today := time.Now().Format("2006-01-02")
	now := time.Now().Truncate(time.Minute)
	// Wide scheduled window covering "now" for the whole remaining day.
	startHHMM := "00:00"
	endHHMM := "23:59"
	if now.Hour() == 23 && now.Minute() >= 58 {
		t.Skip("too close to midnight for coexistence window")
	}

	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid": sid,
				"rules": []any{
					map[string]any{
						"sha256":           hash,
						"path":             probe,
						"source_file_name": filepath.Base(probe),
					},
				},
				"blocked": []any{
					map[string]any{
						"days":  []any{"su", "mo", "tu", "we", "th", "fr", "sa"},
						"start": startHHMM,
						"end":   endHHMM,
					},
				},
				"warn_minutes": 0,
			},
		},
		"daily_app_quotas": []any{
			map[string]any{
				"sid": sid,
				"rules": []any{
					map[string]any{
						"sha256":           hash,
						"path":             probe,
						"source_file_name": filepath.Base(probe),
					},
				},
				"warn_minutes": 10,
				"blocked_date": today,
			},
		},
	}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))

	// Lift quota only — scheduled window still active → still denied.
	doc2 := e2eEmptyDoc()
	doc2["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid": sid,
				"rules": []any{
					map[string]any{
						"sha256":           hash,
						"path":             probe,
						"source_file_name": filepath.Base(probe),
					},
				},
				"blocked": []any{
					map[string]any{
						"days":  []any{"su", "mo", "tu", "we", "th", "fr", "sa"},
						"start": startHHMM,
						"end":   endHHMM,
					},
				},
				"warn_minutes": 0,
			},
		},
		"daily_app_quotas": []any{
			map[string]any{
				"sid": sid,
				"rules": []any{
					map[string]any{
						"sha256":           hash,
						"path":             probe,
						"source_file_name": filepath.Base(probe),
					},
				},
				"warn_minutes": 10,
			},
		},
	}
	mock.SetDocument(2, doc2)
	mock.waitApplied(t, 2, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))
	t.Log("lifting daily quota kept scheduled_app_blocks enforced")

	// Both sources active again, then lift the scheduled window only.
	mock.SetDocument(3, doc)
	mock.waitApplied(t, 3, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))

	doc4 := e2eEmptyDoc()
	doc4["extras"] = map[string]any{
		"daily_app_quotas": []any{
			map[string]any{
				"sid": sid,
				"rules": []any{
					map[string]any{
						"sha256":           hash,
						"path":             probe,
						"source_file_name": filepath.Base(probe),
					},
				},
				"warn_minutes": 10,
				"blocked_date": today,
			},
		},
	}
	mock.SetDocument(4, doc4)
	mock.waitApplied(t, 4, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))
	t.Log("lifting scheduled_app_blocks kept daily quota enforced")
}

func TestDailyQuotaPro_WildcardNestedPathKillAndSameDayReapply(t *testing.T) {
	win11ProInteractive(t)
	_, sid, sessionID := requireActiveConsoleUser(t)
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	t.Cleanup(func() {
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	// Path-only rule under a nested subdirectory — must not rely on sha256
	// (hash matching would hide a broken path matcher).
	probe, pathPattern := prepareNestedProbeExe(t)
	today := time.Now().Format("2006-01-02")
	unrelated := `C:\Windows\System32\hostname.exe`

	mock := startMockPolicyAPI(t)
	t.Cleanup(func() {
		if t.Failed() {
			dumpDailyQuotaDiagnostics(t, mock)
		}
	})
	mock.SetDocument(1, e2eEmptyDoc())
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	pid, err := e2eLaunchInSessionAsync(t, sessionID, probe, []string{"-n", "600", "127.0.0.1"})
	if err != nil {
		t.Fatalf("nested probe launch: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pid) {
		t.Fatal("nested probe exited before quota apply")
	}
	if got := processImagePath(t, pid); !strings.EqualFold(got, probe) {
		t.Fatalf("probe path=%q want nested %q", got, probe)
	}

	mock.SetDocument(2, dailyQuotaPathDoc(sid, pathPattern, today))
	blockAt := time.Now()
	mock.waitApplied(t, 2, 180*time.Second)
	waitDailyQuotaTerminateFactForPID(t, mock, pid, 90*time.Second)
	deadline := time.Now().Add(90 * time.Second)
	for processAlive(t, pid) {
		if time.Now().After(deadline) {
			t.Fatalf("nested probe under %s still alive after path-wildcard daily_quota (pid=%d)", pathPattern, pid)
		}
		time.Sleep(time.Second)
	}
	assertConsoleSessionDeniedExe(t, sessionID, probe, blockAt)
	assertConsoleSessionAllowedExe(t, sessionID, unrelated)

	// Same-day re-application: remove quota, start nested process again, re-stamp.
	// Probe is ping.exe — launch with args so a successful allow is exit 0.
	mock.SetDocument(3, e2eEmptyDoc())
	mock.waitApplied(t, 3, 180*time.Second)
	allowDeadline := time.Now().Add(3 * time.Minute)
	var allowErr error
	for {
		_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, probe, []string{"-n", "1", "127.0.0.1"}, 20*time.Second)
		if err == nil && exitCode == 0 {
			t.Log("quota removal allowed nested probe launch")
			break
		}
		allowErr = err
		if time.Now().After(allowDeadline) {
			t.Fatalf("cleared blocked_date must allow nested probe launch; exit=%d last err=%v", exitCode, allowErr)
		}
		time.Sleep(5 * time.Second)
	}

	pid2, err := e2eLaunchInSessionAsync(t, sessionID, probe, []string{"-n", "600", "127.0.0.1"})
	if err != nil {
		t.Fatalf("relaunch nested probe after temporary removal: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pid2) {
		t.Fatal("nested probe exited before same-day re-apply")
	}

	mock.SetDocument(4, dailyQuotaPathDoc(sid, pathPattern, today))
	reapplyAt := time.Now()
	mock.waitApplied(t, 4, 180*time.Second)
	waitDailyQuotaTerminateFactForPID(t, mock, pid2, 90*time.Second)
	deadline = time.Now().Add(90 * time.Second)
	for processAlive(t, pid2) {
		if time.Now().After(deadline) {
			t.Fatalf("nested probe still alive after same-day re-apply (pid=%d)", pid2)
		}
		time.Sleep(time.Second)
	}
	assertConsoleSessionDeniedExe(t, sessionID, probe, reapplyAt)
	assertConsoleSessionAllowedExe(t, sessionID, unrelated)
}

func TestDailyQuotaPro_CleanTeardown(t *testing.T) {
	win11ProInteractive(t)
	_, sid, sessionID := requireActiveConsoleUser(t)
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	t.Cleanup(func() {
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)
	today := time.Now().Format("2006-01-02")

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, dailyQuotaDoc(sid, hash, probe, today, ""))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))

	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 180*time.Second)

	deadline := time.Now().Add(3 * time.Minute)
	var lastErr error
	for {
		_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, probe, []string{"-n", "1", "127.0.0.1"}, 20*time.Second)
		if err == nil && exitCode == 0 {
			t.Log("teardown restored clean AppLocker; probe launches")
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("empty document must clear quota AppLocker rules; last err=%v", lastErr)
		}
		time.Sleep(5 * time.Second)
	}
}

func dailyQuotaDoc(sid, hash, probe, blockedDate, warnDate string) map[string]any {
	doc := e2eEmptyDoc()
	q := map[string]any{
		"sid": sid,
		"rules": []any{
			map[string]any{
				"sha256":           hash,
				"path":             probe,
				"source_file_name": filepath.Base(probe),
			},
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

// dailyQuotaPathDoc is path-only (no sha256) so Pro E2E asserts recursive
// wildcard path termination rather than falling through to hash identity.
func dailyQuotaPathDoc(sid, pathPattern, blockedDate string) map[string]any {
	doc := e2eEmptyDoc()
	q := map[string]any{
		"sid": sid,
		"rules": []any{
			map[string]any{"path": pathPattern},
		},
		"warn_minutes": 10,
	}
	if blockedDate != "" {
		q["blocked_date"] = blockedDate
	}
	doc["extras"] = map[string]any{
		"daily_app_quotas": []any{q},
	}
	return doc
}

func waitDailyQuotaWarnNotify(t *testing.T, sessionID uint32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var raw []byte
	for {
		raw, _ = os.ReadFile(e2eLastNotifyPath)
		if len(raw) > 0 {
			var n e2eLastNotify
			if json.Unmarshal(raw, &n) == nil &&
				n.SessionID == sessionID &&
				strings.Contains(strings.ToLower(n.Body), "daily app time") {
				t.Logf("quota warn notify ok session=%d title=%q body=%q", n.SessionID, n.Title, n.Body)
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected daily quota warn toast in console session %d; notify=%s", sessionID, string(raw))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func waitDailyQuotaTerminateFactForPID(t *testing.T, mock *mockPolicyAPI, pid uint32, timeout time.Duration) {
	t.Helper()
	want := fmt.Sprintf("daily_quota terminate pid=%d", pid)
	deadline := time.Now().Add(timeout)
	for {
		if mock.hasTitleInFacts(want) {
			t.Logf("daily_quota terminate fact ok for pid=%d", pid)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %s within %s; facts=%v", want, timeout, mock.factsSnapshot())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (m *mockPolicyAPI) hasTitleInFacts(substr string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.facts {
		if strings.Contains(f, substr) && strings.Contains(f, `"kind":"policy.result"`) {
			return true
		}
	}
	return false
}

func assertConsoleSessionAllowedExe(t *testing.T, sessionID uint32, exe string) {
	t.Helper()
	_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, exe, nil, 20*time.Second)
	if err != nil || exitCode != 0 {
		t.Fatalf("unrelated exe %s must be allowed; exit=%d err=%v", exe, exitCode, err)
	}
	t.Logf("unrelated exe %s launch ok", exe)
}

func dumpDailyQuotaDiagnostics(t *testing.T, mock *mockPolicyAPI) {
	t.Helper()
	t.Logf("daily-quota facts=%v", mock.factsSnapshot())
}

func quotaStatusRow(t *testing.T, st map[string]any) map[string]any {
	t.Helper()
	rows, _ := st["daily_app_quotas"].([]any)
	if len(rows) != 1 {
		t.Fatalf("policy-status daily_app_quotas=%v", st["daily_app_quotas"])
	}
	row, _ := rows[0].(map[string]any)
	if row == nil {
		t.Fatalf("quota row=%v", rows[0])
	}
	return row
}

func assertConsoleSessionDeniedExe(t *testing.T, sessionID uint32, exe string, windowStart time.Time) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	var lastErr error
	for {
		pid, exitCode, err := e2eLaunchInSessionWait(t, sessionID, exe, nil, 8*time.Second)
		if isAppLockerCreateDenied(err) || isAppLockerCreateDeniedString(err) {
			t.Logf("console-session launch of %s blocked by AppLocker: %v", exe, err)
			assertAppLocker8004Since(t, windowStart)
			return
		}
		if err == nil || processAlive(t, pid) {
			if pid != 0 {
				_, _ = powershell(t, fmt.Sprintf(`Stop-Process -Id %d -Force -ErrorAction SilentlyContinue`, pid))
			}
			t.Fatalf("launch of %s must be blocked by AppLocker; exit=%d err=%v", exe, exitCode, err)
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("launch of %s must be blocked by AppLocker; last err=%v", exe, lastErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
