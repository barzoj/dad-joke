//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

// Windows 11 Pro interactive logon-hours cases. Off by default so hosted CI
// neither fails nor hangs: DAD_JOKE_E2E_WIN11_PRO unset → t.Skip (SKIP, not PASS).
// Reuses DAD_JOKE_E2E_WIN11_PRO=1 (T-26/T-27 gate).
//
// Precondition (when the gate is on): DAD_JOKE_E2E_CONSOLE_USER must name an
// already Active console standard user. The product and these tests never
// AutoLogon, never LogonUser to create an interactive session, and never unlock.
// Missing CONSOLE_USER or no Active session → t.Fatalf (an explicitly requested
// Pro run must not go green without testing).
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_E2E_CONSOLE_USER='child'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestLogonHoursPro_'
//
// These tests were NOT executed in this cloud agent environment (no local
// Windows 11 Pro workstation). Maintainers run them locally before merge.
func requireActiveConsoleUser(t *testing.T) (user, sid string, sessionID uint32) {
	t.Helper()
	win11ProInteractive(t)
	user = strings.TrimSpace(os.Getenv("DAD_JOKE_E2E_CONSOLE_USER"))
	if user == "" {
		t.Fatal("DAD_JOKE_E2E_CONSOLE_USER is required when DAD_JOKE_E2E_WIN11_PRO=1; name an already Active console standard user (tests never AutoLogon/LogonUser/unlock)")
	}
	sid = userSID(t, user)
	id, state, ok := findUserSession(t, user)
	if !ok || !strings.EqualFold(state, "Active") {
		t.Fatalf("DAD_JOKE_E2E_CONSOLE_USER=%q has no Active WTS session (state=%q); log that standard user on at the console first", user, state)
	}
	return user, sid, id
}

func findUserSession(t *testing.T, user string) (id uint32, state string, ok bool) {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$want = %s
quser 2>$null | ForEach-Object {
  $line = $_
  if ($line -match '^\s*(\S+)\s+(\S+)?\s+(\d+)\s+(\S+)') {
    $uname = $Matches[1].Trim()
    $sess = [uint32]$Matches[3]
    $st = $Matches[4].Trim()
    if ($uname -ieq $want -or $uname -ieq ('.\' + $want) -or $uname.EndsWith('\' + $want)) {
      Write-Output ("FOUND|" + $sess + "|" + $st)
    }
  }
}
`, quotePS(user)))
	if err != nil {
		t.Logf("quser: %v\n%s", err, out)
		return 0, "", false
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "FOUND|") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) != 3 {
			continue
		}
		var sess uint32
		if _, err := fmt.Sscanf(parts[1], "%d", &sess); err != nil {
			continue
		}
		return sess, parts[2], true
	}
	return 0, "", false
}

func sessionGone(t *testing.T, user string) bool {
	t.Helper()
	_, _, ok := findUserSession(t, user)
	return !ok
}

func startConsoleProbe(t *testing.T, user string) (pid int) {
	t.Helper()
	// Start a long-lived process in the existing console session via scheduled
	// task Interactive — does not create a new logon. Fail clearly if it cannot.
	probe := `C:\Windows\System32\ping.exe`
	task := "djlhpro_" + randomSuffix(4)
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$task = %s; $u = %s
Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute %s -Argument '-n 120 127.0.0.1'
$principal = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 2
# Windows PowerShell 5.1 CimInstance has no GetOwner() method — use Invoke-CimMethod.
$p = Get-CimInstance Win32_Process -Filter "Name='ping.exe'" |
  Where-Object {
    $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
    $owner.User -ieq $u
  } | Select-Object -First 1
if (-not $p) { throw 'probe not running in console user session' }
Write-Output $p.ProcessId
`, quotePS(task), quotePS(user), quotePS(probe)))
	t.Cleanup(func() {
		_, _ = powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
Unregister-ScheduledTask -TaskName %s -Confirm:$false
`, quotePS(task)))
	})
	if err != nil {
		t.Fatalf("start console probe: %v\n%s", err, out)
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &pid); err != nil || pid == 0 {
		t.Fatalf("probe pid: %q", out)
	}
	return pid
}

func processAliveByPID(t *testing.T, pid int) bool {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$p = Get-Process -Id %d -ErrorAction SilentlyContinue
if ($p) { 'alive' } else { 'dead' }
`, pid))
	return err == nil && strings.TrimSpace(out) == "alive"
}

func TestLogonHoursPro_ActiveForbiddenLogsOff(t *testing.T) {
	user, sid, sessionID := requireActiveConsoleUser(t)
	backupLocalGPO(t)
	_ = os.Remove(e2eLastNotifyPath)
	t.Cleanup(func() {
		_ = os.Remove(e2eLastNotifyPath)
		restoreUserHoursAll(t, user)
	})

	pid := startConsoleProbe(t, user)
	if !processAliveByPID(t, pid) {
		t.Fatal("probe not alive before apply")
	}

	// Phase 1: current hour still allowed, next hour forbidden, warn_minutes=60
	// so install is already inside the warn window (same pattern as scheduled-block).
	now := time.Now()
	mask := policy.AllAllowedHours()
	nextHour := (now.Hour() + 1) % 24
	nextDay := now.Weekday()
	if now.Hour() == 23 {
		nextDay = time.Weekday((int(now.Weekday()) + 1) % 7)
	}
	policy.SetHourBit(mask, nextDay, nextHour, false)

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, hoursDocForSIDWarn(sid, mask, 60))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	waitLogonHoursWarnNotify(t, sessionID, 90*time.Second)
	if sessionGone(t, user) {
		t.Fatal("session must still be present after warn (before forbidden apply)")
	}
	if !processAliveByPID(t, pid) {
		t.Fatal("probe must still be alive after warn")
	}

	// Phase 2: forbid now → WTSLogoffSession (logoff behaviour unchanged).
	mock.SetDocument(2, hoursDocForSID(sid, policy.AllDeniedHours()))
	mock.waitApplied(t, 2, 180*time.Second)

	deadline := time.Now().Add(90 * time.Second)
	for {
		if sessionGone(t, user) && !processAliveByPID(t, pid) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("session/process still present after forbidden mask; sessionGone=%v alive=%v", sessionGone(t, user), processAliveByPID(t, pid))
		}
		time.Sleep(time.Second)
	}

	// sshd / admin session must remain usable.
	if _, err := powershell(t, "hostname"); err != nil {
		t.Fatalf("admin/sshd session unusable: %v", err)
	}
	st, err := powershell(t, fmt.Sprintf(`(Get-Service -Name '%s').Status`, serviceName))
	if err != nil || !strings.EqualFold(strings.TrimSpace(st), "Running") {
		t.Fatalf("service status=%q err=%v", st, err)
	}
}

func waitLogonHoursWarnNotify(t *testing.T, sessionID uint32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var raw []byte
	for {
		var err error
		raw, err = os.ReadFile(e2eLastNotifyPath)
		if err == nil {
			var n e2eLastNotify
			if json.Unmarshal(raw, &n) == nil &&
				n.SessionID == sessionID &&
				(strings.Contains(n.Body, "выйдет из системы") ||
					strings.Contains(strings.ToLower(n.Body), "logoff") ||
					strings.Contains(n.Body, "мин")) {
				t.Logf("logon-hours warn notify ok session=%d title=%q body=%q", n.SessionID, n.Title, n.Body)
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected logon-hours warn toast in console session %d before logoff; notify=%s", sessionID, string(raw))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestLogonHoursPro_ActiveAllowedStays(t *testing.T) {
	user, sid, _ := requireActiveConsoleUser(t)
	backupLocalGPO(t)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, hoursDocForSID(sid, policy.AllAllowedHours()))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	time.Sleep(5 * time.Second)
	_, state, ok := findUserSession(t, user)
	if !ok || !strings.EqualFold(state, "Active") {
		t.Fatalf("session should remain Active; ok=%v state=%q", ok, state)
	}
}

func TestLogonHoursPro_AlreadyLoggedOffNoop(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djlhpro_")
	sid := userSID(t, user)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })
	_, _, ok := findUserSession(t, user)
	if ok {
		t.Fatalf("test user %q unexpectedly has a session; choose a logged-off account", user)
	}
	_ = pass

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, hoursDocForSID(sid, policy.AllDeniedHours()))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	// No-op: still no session; apply succeeded without hanging.
	_, _, ok = findUserSession(t, user)
	if ok {
		t.Fatal("agent must not create a session")
	}
}

func TestLogonHoursPro_DisconnectLeavesProcesses_AgentUsesLogoff(t *testing.T) {
	user, sid, sessID := requireActiveConsoleUser(t)
	backupLocalGPO(t)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	pid := startConsoleProbe(t, user)
	if !processAliveByPID(t, pid) {
		t.Fatal("probe not alive")
	}

	// Control: WTSDisconnectSession leaves processes alive (must not be enforcement).
	_, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WtsDisc {
  [DllImport("wtsapi32.dll", SetLastError=true)]
  public static extern bool WTSDisconnectSession(IntPtr h, int sessionId, bool wait);
}
"@
if (-not [WtsDisc]::WTSDisconnectSession([IntPtr]::Zero, %d, $false)) {
  throw "WTSDisconnectSession failed: $([ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message)"
}
Start-Sleep -Seconds 2
`, sessID))
	if err != nil {
		t.Fatalf("control disconnect: %v", err)
	}
	if !processAliveByPID(t, pid) {
		t.Fatal("control: after WTSDisconnectSession probe should still be alive (Disc keeps processes)")
	}

	// Agent path: apply forbidden mask → WTSLogoffSession → processes gone.
	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, hoursDocForSID(sid, policy.AllDeniedHours()))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	deadline := time.Now().Add(90 * time.Second)
	for {
		if !processAliveByPID(t, pid) && sessionGone(t, user) {
			t.Log("agent logoff path removed session and processes (not disconnect)")
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("after agent apply, processes/session still present — agent must WTSLogoffSession, not disconnect")
		}
		time.Sleep(time.Second)
	}
}
