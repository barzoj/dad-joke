//go:build e2e && windows

package e2e_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

// Windows 11 Pro interactive logon-hours cases. Off by default so hosted CI
// neither skip-fails nor hangs. Reuses DAD_JOKE_E2E_WIN11_PRO=1 (T-26/T-27 gate).
//
// Precondition: an Active console session of a standard test user must already
// exist. The product and these tests never AutoLogon, never LogonUser to create
// an interactive session, and never unlock. Name the logged-on standard user
// with DAD_JOKE_E2E_CONSOLE_USER (samAccount / local username). When the env
// var is unset or that user has no Active WTS session, the test skips with a
// clear message.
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
	if !win11ProInteractive(t) {
		return "", "", 0
	}
	user = strings.TrimSpace(os.Getenv("DAD_JOKE_E2E_CONSOLE_USER"))
	if user == "" {
		t.Skip("DAD_JOKE_E2E_CONSOLE_USER unset; need an already Active console standard user (tests never AutoLogon/LogonUser/unlock)")
	}
	sid = userSID(t, user)
	id, state, ok := findUserSession(t, user)
	if !ok || !strings.EqualFold(state, "Active") {
		t.Skipf("no Active WTS session for %q (state=%q); log that standard user on at the console first", user, state)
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
$p = Get-CimInstance Win32_Process -Filter "Name='ping.exe'" |
  Where-Object { $_.GetOwner().User -ieq $u } | Select-Object -First 1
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
	user, sid, _ := requireActiveConsoleUser(t)
	if user == "" {
		return
	}
	backupLocalGPO(t)
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	pid := startConsoleProbe(t, user)
	if !processAliveByPID(t, pid) {
		t.Fatal("probe not alive before apply")
	}

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, hoursDocForSID(sid, policy.AllDeniedHours()))
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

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

func TestLogonHoursPro_ActiveAllowedStays(t *testing.T) {
	user, sid, _ := requireActiveConsoleUser(t)
	if user == "" {
		return
	}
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
	if !win11ProInteractive(t) {
		return
	}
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
	if user == "" {
		return
	}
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
