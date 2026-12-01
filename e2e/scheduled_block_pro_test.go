//go:build e2e && windows

package e2e_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/schedule"
)

// Windows 11 Pro interactive scheduled-block cases.
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_E2E_CONSOLE_USER='child'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -tags=e2e -timeout 30m ./e2e -run 'TestScheduledBlockPro_'
//
// Asserts: running probe terminated at window start, new launch denied
// (Win32 1260 / blocked by group policy), after window end launch exit=0,
// console session never logged off. Uses throwaway standard user +
// CreateProcessWithLogonW helpers (same as TestAppLockerPro_* / T-32).
func TestScheduledBlockPro_WarnTerminateDenyThenAllow(t *testing.T) {
	win11ProInteractive(t)
	consoleUser, _, _ := requireActiveConsoleUser(t)

	backupLocalGPO(t)
	backupAppLocker(t)

	user, pass := createStandardUser(t, "djsbp_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)

	now := time.Now().Truncate(time.Minute)
	startAt := now.Add(2 * time.Minute)
	endAt := startAt.Add(3 * time.Minute)
	if startAt.Day() != now.Day() || endAt.Day() != startAt.Day() {
		t.Skip("window would cross midnight; re-run earlier in the day")
	}
	blocked := []any{
		map[string]any{
			"days":  []any{schedule.DayToken(startAt.Weekday())},
			"start": schedule.FormatHHMM(startAt.Hour()*60 + startAt.Minute()),
			"end":   schedule.FormatHHMM(endAt.Hour()*60 + endAt.Minute()),
		},
	}

	pid, err := startAsUserAsync(t, user, pass, probe, []string{"-n", "600", "127.0.0.1"})
	if err != nil {
		t.Fatalf("pre-start probe: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pid) {
		t.Fatal("probe exited before scheduled window")
	}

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
				"blocked":      blocked,
				"warn_minutes": 1,
			},
		},
	}
	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	// Wait for window start + terminate.
	if d := time.Until(startAt); d > 0 {
		time.Sleep(d + 5*time.Second)
	}
	deadline := time.Now().Add(90 * time.Second)
	for processAlive(t, pid) {
		if time.Now().After(deadline) {
			t.Fatal("probe still alive after scheduled window start")
		}
		time.Sleep(time.Second)
	}
	if !mock.hasScheduledTerminateFact() {
		t.Fatal("expected scheduled_block terminate fact")
	}

	assertProUserDeniedByAppLocker(t, user, pass, probe)

	// After window end: launch must succeed (created + exit=0).
	if d := time.Until(endAt); d > 0 {
		time.Sleep(d + 5*time.Second)
	}
	deadline = time.Now().Add(3 * time.Minute)
	var lastCode int
	var lastErr error
	for {
		code, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 20*time.Second)
		if err == nil && code == 0 {
			// Console session still Active — never logged off by scheduled block.
			still, _, _ := requireActiveConsoleUser(t)
			if still != consoleUser {
				t.Fatalf("console user changed from %s to %s (must never log off)", consoleUser, still)
			}
			t.Logf("post-window launch ok exit=0; console user %s still Active", consoleUser)
			return
		}
		lastCode, lastErr = code, err
		if time.Now().After(deadline) {
			t.Fatalf("post-window launch still failing: exit=%d err=%v", lastCode, lastErr)
		}
		time.Sleep(5 * time.Second)
	}
}
