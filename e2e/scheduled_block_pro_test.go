//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/schedule"
	"golang.org/x/sys/windows"
)

const e2eLastNotifyPath = `C:\ProgramData\DadJoke\e2e-last-notify.json`

// Windows 11 Pro interactive scheduled-block cases.
//
// Requires an e2ediag-built dad-joke.exe (same as CI Windows E2E): the agent
// service launches the probe into the console session via WTSQueryUserToken +
// CreateProcessAsUser (elevated remote shells lack SeTcbPrivilege).
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_E2E_CONSOLE_USER='consoleuser'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestScheduledBlockPro_'
//
// Asserts, in order: warn toast in the console session before the window;
// probe terminated at window start with policy.result naming that pid;
// while active, relaunch into the same session denied (1260 / 8004 only);
// after the window ends a launch exits 0; console user never logged off.
func TestScheduledBlockPro_WarnTerminateDenyThenAllow(t *testing.T) {
	win11ProInteractive(t)
	consoleUser, sid, sessionID := requireActiveConsoleUser(t)
	if sessionID == 0 {
		t.Fatal("console session id must be non-zero")
	}

	backupLocalGPO(t)
	backupAppLocker(t)
	_ = os.Remove(e2eLastNotifyPath)
	t.Cleanup(func() {
		_ = os.Remove(e2eLastNotifyPath)
		killProbeLeftovers(t)
		// Tear down any scheduled AppLocker via empty document if agent still up.
		clearAppLockerE2E(t)
	})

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
				"blocked": blocked,
				// Large enough that install time is already inside the warn window.
				"warn_minutes": 5,
			},
		},
	}
	mock := startMockPolicyAPI(t)
	t.Cleanup(func() {
		if t.Failed() {
			dumpScheduledBlockDiagnostics(t, mock, startAt)
		}
	})
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	// (1) Warn toast must land in the console session before the window.
	waitScheduledWarnNotify(t, sessionID, 90*time.Second)

	// Launch probe into the console session (non-zero) via the agent service.
	pid, err := e2eLaunchInSessionAsync(t, sessionID, probe, []string{"-n", "600", "127.0.0.1"})
	if err != nil {
		t.Fatalf("pre-window console-session probe launch: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pid) {
		t.Fatal("probe exited before scheduled window")
	}
	gotSess := processSessionID(t, pid)
	if gotSess == 0 {
		t.Fatalf("probe pid=%d is in session 0; product correctly skips session 0 — launch must be interactive", pid)
	}
	if gotSess != sessionID {
		t.Fatalf("probe session=%d want console session=%d", gotSess, sessionID)
	}

	// (2) At window start: agent terminates the probe.
	if d := time.Until(startAt); d > 0 {
		time.Sleep(d + 5*time.Second)
	}
	deadline := time.Now().Add(90 * time.Second)
	for processAlive(t, pid) {
		if time.Now().After(deadline) {
			dumpScheduledBlockDiagnostics(t, mock, startAt)
			t.Fatalf("probe still alive after scheduled window start (pid=%d sess=%d)", pid, gotSess)
		}
		time.Sleep(time.Second)
	}

	// (3) While active: relaunch immediately after the probe is gone (do not wait
	// for fact upload — product must already be enforcing; no-gap check).
	assertConsoleSessionDeniedByAppLocker(t, sessionID, probe, startAt)

	// Facts upload asynchronously; poll the mock (same assertions, bounded wait).
	waitScheduledTerminateFactForPID(t, mock, pid, startAt, 15*time.Second)
	waitScheduledConfirmFact(t, mock, startAt, 15*time.Second)
	dumpScheduledBlockDiagnostics(t, mock, startAt)

	// (4) After window end: launch created with exit=0.
	if d := time.Until(endAt); d > 0 {
		time.Sleep(d + 5*time.Second)
	}
	deadline = time.Now().Add(3 * time.Minute)
	var lastErr error
	for {
		_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, probe, []string{"-n", "1", "127.0.0.1"}, 20*time.Second)
		if err == nil && exitCode == 0 {
			// (5) Console session still Active — never logged off.
			still, _, stillSess := requireActiveConsoleUser(t)
			if still != consoleUser || stillSess != sessionID {
				t.Fatalf("console user/session changed from %s/%d to %s/%d (must never log off)", consoleUser, sessionID, still, stillSess)
			}
			t.Logf("post-window launch ok exit=0; console user %s session %d still Active", consoleUser, sessionID)
			// Cleanup: remove scheduled rules via empty document.
			mock.SetDocument(2, e2eEmptyDoc())
			mock.waitApplied(t, 2, 180*time.Second)
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("post-window launch still failing: err=%v", lastErr)
		}
		time.Sleep(5 * time.Second)
	}
}

func (m *mockPolicyAPI) hasScheduledTerminateFactForPID(pid uint32) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := fmt.Sprintf("scheduled_block terminate pid=%d", pid)
	for _, f := range m.facts {
		if strings.Contains(f, want) && strings.Contains(f, `"kind":"policy.result"`) {
			return true
		}
	}
	return false
}

func (m *mockPolicyAPI) hasScheduledConfirmFact() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.facts {
		if strings.Contains(f, "scheduled_block enforcement confirmed") &&
			strings.Contains(f, `"kind":"policy.result"`) {
			return true
		}
	}
	return false
}

func waitScheduledTerminateFactForPID(t *testing.T, mock *mockPolicyAPI, pid uint32, windowStart time.Time, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if mock.hasScheduledTerminateFactForPID(pid) {
			t.Logf("terminate fact ok for pid=%d", pid)
			return
		}
		if time.Now().After(deadline) {
			dumpScheduledBlockDiagnostics(t, mock, windowStart)
			t.Fatalf("expected scheduled_block terminate policy.result naming pid=%d within %s; facts=%v",
				pid, timeout, mock.factsSnapshot())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitScheduledConfirmFact(t *testing.T, mock *mockPolicyAPI, windowStart time.Time, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if mock.hasScheduledConfirmFact() {
			t.Logf("enforcement confirmed fact ok")
			return
		}
		if time.Now().After(deadline) {
			dumpScheduledBlockDiagnostics(t, mock, windowStart)
			t.Fatalf("expected scheduled_block enforcement confirmed policy.result within %s; facts=%v",
				timeout, mock.factsSnapshot())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

type e2eLastNotify struct {
	SessionID uint32 `json:"session_id"`
	Title     string `json:"title"`
	Body      string `json:"body"`
}

func waitScheduledWarnNotify(t *testing.T, sessionID uint32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		raw, err := os.ReadFile(e2eLastNotifyPath)
		if err == nil {
			var n e2eLastNotify
			if json.Unmarshal(raw, &n) == nil &&
				n.SessionID == sessionID &&
				strings.Contains(strings.ToLower(n.Body), "close in") {
				t.Logf("warn notify ok session=%d title=%q body=%q", n.SessionID, n.Title, n.Body)
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected scheduled warn toast in console session %d before window; notify=%s", sessionID, string(raw))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

type e2eLaunchControl struct {
	Action       string           `json:"action"`
	SessionID    uint32           `json:"session_id"`
	Exe          string           `json:"exe"`
	Args         []string         `json:"args"`
	WaitMS       int              `json:"wait_ms"`
	LaunchResult *e2eLaunchResult `json:"launch_result"`
}

type e2eLaunchResult struct {
	OK        bool   `json:"ok"`
	PID       uint32 `json:"pid"`
	ExitCode  *int   `json:"exit_code"`
	Err       string `json:"err"`
	SessionID uint32 `json:"session_id"`
}

func e2eLaunchInSessionAsync(t *testing.T, sessionID uint32, exe string, args []string) (uint32, error) {
	t.Helper()
	res, err := e2eLaunchInSession(t, sessionID, exe, args, 0)
	if err != nil {
		return 0, err
	}
	if res.PID == 0 {
		return 0, fmt.Errorf("launch returned no pid: %+v", res)
	}
	return res.PID, nil
}

func e2eLaunchInSessionWait(t *testing.T, sessionID uint32, exe string, args []string, wait time.Duration) (pid uint32, exitCode int, err error) {
	t.Helper()
	res, err := e2eLaunchInSession(t, sessionID, exe, args, wait)
	if err != nil {
		return 0, 0, err
	}
	code := 0
	if res.ExitCode != nil {
		code = *res.ExitCode
	}
	if !res.OK {
		return res.PID, code, errors.New(res.Err)
	}
	return res.PID, code, nil
}

func e2eLaunchInSession(t *testing.T, sessionID uint32, exe string, args []string, wait time.Duration) (*e2eLaunchResult, error) {
	t.Helper()
	if sessionID == 0 {
		return nil, fmt.Errorf("refuse test launch into session 0")
	}
	req := e2eLaunchControl{
		Action:    "launch_as_session",
		SessionID: sessionID,
		Exe:       exe,
		Args:      args,
		WaitMS:    int(wait / time.Millisecond),
	}
	writeIPCControl(t, req)

	deadline := time.Now().Add(wait + 45*time.Second)
	if wait <= 0 {
		deadline = time.Now().Add(45 * time.Second)
	}
	for {
		raw, err := os.ReadFile(ipcControlPath)
		if err == nil {
			var ctrl e2eLaunchControl
			if json.Unmarshal(raw, &ctrl) == nil && ctrl.Action == "" && ctrl.LaunchResult != nil {
				res := ctrl.LaunchResult
				if res.Err != "" && !res.OK {
					return res, errors.New(res.Err)
				}
				if !res.OK {
					return res, fmt.Errorf("launch not ok: %+v", res)
				}
				return res, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for launch_as_session result; control=%s", string(raw))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func processSessionID(t *testing.T, pid uint32) uint32 {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$p = Get-CimInstance Win32_Process -Filter "ProcessId=%d"
if (-not $p) { throw 'gone' }
[uint32]$p.SessionId
`, pid))
	if err != nil {
		t.Fatalf("process session for pid=%d: %v\n%s", pid, err, out)
	}
	var sess uint32
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &sess); err != nil {
		t.Fatalf("parse session id %q: %v", out, err)
	}
	return sess
}

func assertConsoleSessionDeniedByAppLocker(t *testing.T, sessionID uint32, exe string, windowStart time.Time) {
	t.Helper()
	// Launch immediately after terminate was observed. Product guarantees
	// enforcement before kill — a successful create is a hard failure (no wait).
	deadline := time.Now().Add(45 * time.Second)
	var lastErr error
	for {
		_, exitCode, err := e2eLaunchInSessionWait(t, sessionID, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if isAppLockerCreateDenied(err) || isAppLockerCreateDeniedString(err) {
			t.Logf("console-session CreateProcessAsUser blocked by AppLocker as required: %v", err)
			assertAppLocker8004Since(t, windowStart)
			return
		}
		if err == nil {
			t.Fatalf("new launch in console session must be blocked by AppLocker/group policy (1260); got exit=%d (enforcement must already be in effect at terminate)", exitCode)
		}
		// Retry only IPC / transient non-AppLocker control errors, not successful creates.
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("new launch in console session must be blocked by AppLocker/group policy (1260); got err=%v", lastErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// dumpScheduledBlockDiagnostics logs agent facts and AppLocker 8001/8004 so a
// failed Pro run can quote confirm time, terminate time, and unconfirmed facts.
func dumpScheduledBlockDiagnostics(t *testing.T, mock *mockPolicyAPI, windowStart time.Time) {
	t.Helper()
	t.Logf("scheduled-block facts=%v", mock.factsSnapshot())
	since := windowStart.Add(-5 * time.Minute).UTC().Format(time.RFC3339Nano)
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$since = [datetime]::Parse(%s, [cultureinfo]::InvariantCulture).ToLocalTime()
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-AppLocker/EXE and DLL'
  Id = 8001,8004
  StartTime = $since
} -MaxEvents 30 -ErrorAction SilentlyContinue |
  Sort-Object TimeCreated |
  ForEach-Object { '{0:o} id={1} {2}' -f $_.TimeCreated.ToUniversalTime(), $_.Id, ($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(120, $_.Message.Length)) }
`, quotePS(since)))
	if err != nil {
		t.Logf("AppLocker 8001/8004 dump err=%v out=%s", err, out)
		return
	}
	t.Logf("AppLocker 8001/8004 since %s:\n%s", since, out)
}

func isAppLockerCreateDeniedString(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == windows.ERROR_ACCESS_DISABLED_BY_POLICY {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "blocked by group policy") ||
		strings.Contains(msg, "access is disabled") ||
		strings.Contains(msg, "1260")
}

func assertAppLocker8004Since(t *testing.T, windowStart time.Time) {
	t.Helper()
	// Count only 8004 events newer than the scheduled window start — a stale
	// 8004 from earlier in the run must not satisfy the assertion. The event
	// log can lag CreateProcess denial by ~0.5s; poll like the fact waits.
	since := windowStart.UTC().Format(time.RFC3339Nano)
	script := fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$since = [datetime]::Parse(%s, [cultureinfo]::InvariantCulture).ToLocalTime()
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-AppLocker/EXE and DLL'
  Id = 8004
  StartTime = $since
} -MaxEvents 5 -ErrorAction SilentlyContinue |
  Select-Object -First 1 |
  ForEach-Object { 'hit' }
`, quotePS(since))
	deadline := time.Now().Add(15 * time.Second)
	var out string
	var err error
	for {
		out, err = powershell(t, script)
		if err == nil && strings.Contains(out, "hit") {
			t.Logf("AppLocker 8004 newer than window start %s ok", since)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected AppLocker event 8004 newer than window start %s within 15s; out=%q err=%v", since, out, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func killProbeLeftovers(t *testing.T) {
	t.Helper()
	exe := filepath.Join(probeExeDir(), "probe.exe")
	_, _ = powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
Get-Process | Where-Object { $_.Path -eq %s } | Stop-Process -Force
`, quotePS(exe)))
}
