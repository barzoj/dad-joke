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
	t.Cleanup(func() {
		_ = os.Remove(e2eLastNotifyPath)
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)
	today := time.Now().Format("2006-01-02")

	mock := startMockPolicyAPI(t)
	t.Cleanup(func() {
		if t.Failed() {
			dumpDailyQuotaDiagnostics(t, mock)
		}
	})

	// (0) Baseline document with warn_date only — toast before exhaustion.
	doc := dailyQuotaDoc(sid, hash, probe, "", today)
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	waitDailyQuotaWarnNotify(t, sessionID, 90*time.Second)

	// (1) Launch probe into the console session and keep it alive.
	pid, err := e2eLaunchInSessionAsync(t, sessionID, probe, []string{"-n", "600", "127.0.0.1"})
	if err != nil {
		t.Fatalf("pre-block console-session probe launch: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pid) {
		t.Fatal("probe exited before quota block")
	}
	gotSess := processSessionID(t, pid)
	if gotSess == 0 {
		t.Fatalf("probe pid=%d is in session 0; launch must be interactive", pid)
	}
	if gotSess != sessionID {
		t.Fatalf("probe session=%d want console session=%d", gotSess, sessionID)
	}

	// Best-effort: agent may upload fg.sample with enriched identity while the
	// probe is foreground (session agent). Do not fail if the desktop focus
	// elsewhere — server-side telemetry is covered by Linux E2E.
	waitDailyQuotaFGSampleHint(t, mock, 20*time.Second)

	// (2) Exhaustion stamp → kill + AppLocker deny.
	blockAt := time.Now()
	mock.SetDocument(2, dailyQuotaDoc(sid, hash, probe, today, today))
	mock.waitApplied(t, 2, 180*time.Second)

	deadline := time.Now().Add(90 * time.Second)
	for processAlive(t, pid) {
		if time.Now().After(deadline) {
			dumpDailyQuotaDiagnostics(t, mock)
			t.Fatalf("probe still alive after blocked_date apply (pid=%d sess=%d)", pid, gotSess)
		}
		time.Sleep(time.Second)
	}
	waitDailyQuotaTerminateFactForPID(t, mock, pid, 30*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, blockAt)

	// (3) Unrelated System32 exe still allowed in the same session.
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
	t.Cleanup(func() {
		killProbeLeftovers(t)
		clearAppLockerE2E(t)
	})

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)
	today := time.Now().Format("2006-01-02")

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

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, dailyQuotaDoc(sid, hash, probe, today, ""))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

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
	// First exhaust for today so AppLocker denies are live.
	mock.SetDocument(1, dailyQuotaDoc(sid, hash, probe, today.Format("2006-01-02"), ""))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, time.Now().Add(-time.Minute))

	// Stale stamp from yesterday (server unreachable after this apply): agent
	// evaluates localToday != blocked_date and drops denies offline.
	mock.SetDocument(2, dailyQuotaDoc(sid, hash, probe, yesterday, ""))
	mock.waitApplied(t, 2, 180*time.Second)

	// Take AgentAPI offline — enforce tick must not need the network.
	_ = mock.srv.Close()

	deadline := time.Now().Add(3 * time.Minute)
	var lastErr error
	for {
		_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, probe, []string{"-n", "1", "127.0.0.1"}, 20*time.Second)
		if err == nil && exitCode == 0 {
			t.Logf("offline yesterday blocked_date auto-unblock launch ok")
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("yesterday blocked_date must unblock offline; last err=%v", lastErr)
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

func waitDailyQuotaFGSampleHint(t *testing.T, mock *mockPolicyAPI, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		mock.mu.Lock()
		facts := append([]string(nil), mock.facts...)
		mock.mu.Unlock()
		for _, f := range facts {
			if strings.Contains(f, `"kind":"fg.sample"`) || strings.Contains(f, `"kind": "fg.sample"`) {
				t.Logf("fg.sample fact observed (best-effort telemetry hint)")
				return
			}
		}
		if time.Now().After(deadline) {
			t.Log("no fg.sample within wait (desktop focus may be elsewhere); continuing")
			return
		}
		time.Sleep(500 * time.Millisecond)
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
