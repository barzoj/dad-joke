//go:build e2e && windows

package e2e_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	createUnicodeEnvironment = 0x00000400
	// CREATE_NO_WINDOW: console apps (ping) must not require a window station.
	// CREATE_NEW_CONSOLE yields STATUS_DLL_INIT_FAILED (0xC0000142) under elevated
	// SSH / no interactive desktop on Windows 11 Pro; hosted windows-latest has a
	// session so NEW_CONSOLE happened to exit 0 there — NO_WINDOW works on both.
	createNoWindow   = 0x08000000
	logonWithProfile = 0x00000001

	statusDLLInitFailed = 0xC0000142
)

// createProcessFlags for CPWL/CPAU of probe/ping as a standard user.
const createProcessFlags = createUnicodeEnvironment | createNoWindow

var procCreateProcessWithLogonW = modAdvapi32.NewProc("CreateProcessWithLogonW")

func quoteArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// isAppLockerCreateDenied reports a CreateProcess failure caused by AppLocker /
// Software Restriction Policy (Win32 ERROR_ACCESS_DISABLED_BY_POLICY / 1260),
// including the localized "blocked by group policy" message. Other errors
// (1314 privilege, scheduled-task registration, etc.) are not AppLocker blocks.
func isAppLockerCreateDenied(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == windows.ERROR_ACCESS_DISABLED_BY_POLICY {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "blocked by group policy")
}

// runAsUserCreateProcess launches exe as user. Prefers CreateProcessWithLogonW
// (no SeAssignPrimaryTokenPrivilege). Falls back to CreateProcessAsUser, then
// to a password scheduled task only when CreateProcess itself fails to create
// a process for a non-AppLocker reason. If CreateProcess fails to create with
// ERROR_ACCESS_DISABLED_BY_POLICY / "blocked by group policy", that error is
// returned immediately (no CPAU / scheduled-task fallthrough). If CreateProcess
// succeeds but the process exits non-zero, that is returned and we do not fall
// through. A nil error means the probe image ran to exit 0.
func runAsUserCreateProcess(t *testing.T, user, pass, exe string, args []string, wait time.Duration) (exitCode int, err error) {
	t.Helper()
	code, created, err := createProcessWithLogonDetailed(t, user, pass, exe, args, wait)
	if created {
		t.Logf("CPWL created process exit=%d (0x%X) err=%v", code, uint32(code), err)
		return code, err
	}
	if isAppLockerCreateDenied(err) {
		t.Logf("CreateProcessWithLogonW blocked by AppLocker/group policy: %v", err)
		return -1, err
	}
	t.Logf("CreateProcessWithLogonW did not create process (%v); trying CreateProcessAsUser", err)
	code, created, err = createProcessAsUserDetailed(t, user, pass, exe, args, wait)
	if created {
		t.Logf("CPAU created process exit=%d (0x%X) err=%v", code, uint32(code), err)
		return code, err
	}
	if isAppLockerCreateDenied(err) {
		t.Logf("CreateProcessAsUser blocked by AppLocker/group policy: %v", err)
		return -1, err
	}
	t.Logf("CreateProcessAsUser did not create process (%v); falling back to scheduled task", err)
	return runAsUserViaTask(t, user, pass, exe, args, wait)
}

func exitCodeAsLaunchError(code int) error {
	if code == 0 {
		return nil
	}
	if uint32(code) == statusDLLInitFailed {
		return fmt.Errorf("launch exit=0xC0000142 (STATUS_DLL_INIT_FAILED / no window station — helper failure, not AppLocker)")
	}
	return fmt.Errorf("launch exit=%d (0x%X)", code, uint32(code))
}

func buildCmdline(exe string, args []string) (appName *uint16, cmdPtr *uint16, err error) {
	parts := []string{quoteArg(exe)}
	for _, a := range args {
		parts = append(parts, quoteArg(a))
	}
	cmdline := strings.Join(parts, " ")
	cmdPtr, err = syscall.UTF16PtrFromString(cmdline)
	if err != nil {
		return nil, nil, err
	}
	appName, err = syscall.UTF16PtrFromString(exe)
	return appName, cmdPtr, err
}

func waitProcessExit(pi *windows.ProcessInformation, wait time.Duration) (int, error) {
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)
	ev, err := windows.WaitForSingleObject(pi.Process, uint32(wait.Milliseconds()))
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return -1, err
	}
	if ev == uint32(windows.WAIT_TIMEOUT) {
		_ = windows.TerminateProcess(pi.Process, 1)
		return -1, fmt.Errorf("timeout waiting for process")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		return -1, err
	}
	return int(code), nil
}

func createProcessWithLogonDetailed(t *testing.T, user, pass, exe string, args []string, wait time.Duration) (code int, created bool, err error) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	u, err := syscall.UTF16PtrFromString(user)
	if err != nil {
		return -1, false, err
	}
	d, err := syscall.UTF16PtrFromString(".")
	if err != nil {
		return -1, false, err
	}
	p, err := syscall.UTF16PtrFromString(pass)
	if err != nil {
		return -1, false, err
	}
	appName, cmdPtr, err := buildCmdline(exe, args)
	if err != nil {
		return -1, false, err
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	r1, _, e1 := procCreateProcessWithLogonW.Call(
		uintptr(unsafe.Pointer(u)),
		uintptr(unsafe.Pointer(d)),
		uintptr(unsafe.Pointer(p)),
		uintptr(logonWithProfile),
		uintptr(unsafe.Pointer(appName)),
		uintptr(unsafe.Pointer(cmdPtr)),
		uintptr(createProcessFlags),
		0,
		0,
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		if e1 != nil {
			return -1, false, e1
		}
		return -1, false, syscall.EINVAL
	}
	code, waitErr := waitProcessExit(&pi, wait)
	if waitErr != nil {
		return code, true, waitErr
	}
	return code, true, exitCodeAsLaunchError(code)
}

func createProcessAsUserDetailed(t *testing.T, user, pass, exe string, args []string, wait time.Duration) (code int, created bool, err error) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	token, err := logonUser(user, ".", pass, logonInteractive)
	if err != nil {
		token, err = logonUser(user, ".", pass, logonNetwork)
		if err != nil {
			return -1, false, fmt.Errorf("LogonUser: %w", err)
		}
	}
	defer token.Close()

	var primary windows.Token
	if err := windows.DuplicateTokenEx(token, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &primary); err != nil {
		return -1, false, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primary.Close()

	appName, cmdPtr, err := buildCmdline(exe, args)
	if err != nil {
		return -1, false, err
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(
		primary,
		appName,
		cmdPtr,
		nil,
		nil,
		false,
		createProcessFlags,
		nil,
		nil,
		&si,
		&pi,
	); err != nil {
		return -1, false, err
	}
	code, waitErr := waitProcessExit(&pi, wait)
	if waitErr != nil {
		return code, true, waitErr
	}
	return code, true, exitCodeAsLaunchError(code)
}

func runAsUserViaTask(t *testing.T, user, pass, exe string, args []string, wait time.Duration) (int, error) {
	t.Helper()
	taskOutDir := filepath.Join(`C:\Windows\Temp`, "djal_task_"+randomSuffix(4))
	if err := os.MkdirAll(taskOutDir, 0o755); err != nil {
		return -1, err
	}
	t.Cleanup(func() { _ = os.RemoveAll(taskOutDir) })
	outFile := filepath.Join(taskOutDir, "out.txt")
	argLine := ""
	for _, a := range args {
		argLine += " " + quoteArg(a)
	}
	task := "djal_run_" + randomSuffix(6)
	// Use COMPUTERNAME\user — bare names often fail Register-ScheduledTask auth on hosted images.
	script := fmt.Sprintf(`
$ErrorActionPreference='Stop'
$task = %s
$u = %s; $p = %s
$exe = %s
$arg = %s
$out = %s
$acct = "$env:COMPUTERNAME\$u"
$wrap = '/C "' + $exe + ' ' + $arg + ' > "' + $out + '" 2>&1 & echo EXITCODE=%%ERRORLEVEL%%>> "' + $out + '"'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $wrap
$principal = New-ScheduledTaskPrincipal -UserId $acct -LogonType Password -RunLevel Limited
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -User $acct -Password $p -Force | Out-Null
try {
  Start-ScheduledTask -TaskName $task
  $deadline = (Get-Date).AddSeconds(%d)
  do {
    Start-Sleep -Milliseconds 200
    $i = Get-ScheduledTaskInfo -TaskName $task
  } while ($i.LastTaskResult -eq 267009 -and (Get-Date) -lt $deadline)
  Start-Sleep -Milliseconds 400
  if (-not (Test-Path -LiteralPath $out)) {
    throw ("NO_OUT lastResult=" + $i.LastTaskResult)
  }
  Get-Content -LiteralPath $out -Raw
} finally {
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
}
`, quotePS(task), quotePS(user), quotePS(pass), quotePS(exe), quotePS(strings.TrimSpace(argLine)), quotePS(outFile), int(wait.Seconds())+8)
	out, err := powershell(t, script)
	if err != nil {
		return -1, fmt.Errorf("scheduled task: %w (%s)", err, strings.TrimSpace(out))
	}
	code := 0
	if strings.Contains(out, "EXITCODE=") {
		_, _ = fmt.Sscanf(out[strings.LastIndex(out, "EXITCODE="):], "EXITCODE=%d", &code)
	} else {
		return -1, fmt.Errorf("scheduled task: missing EXITCODE in %q", truncateAL(out, 200))
	}
	if code != 0 {
		return code, fmt.Errorf("launch exit=%d (blocked or failed)", code)
	}
	return code, nil
}

func truncateAL(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// startAsUserAsync starts exe as user via CreateProcessWithLogonW and returns
// the PID without waiting. Does not use CreateProcessAsUser (needs
// SeAssignPrimaryTokenPrivilege, absent for elevated admin on Pro). Uses
// CREATE_NO_WINDOW so console probes run without an interactive window station.
func startAsUserAsync(t *testing.T, user, pass, exe string, args []string) (pid uint32, err error) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	u, err := syscall.UTF16PtrFromString(user)
	if err != nil {
		return 0, err
	}
	d, err := syscall.UTF16PtrFromString(".")
	if err != nil {
		return 0, err
	}
	p, err := syscall.UTF16PtrFromString(pass)
	if err != nil {
		return 0, err
	}
	appName, cmdPtr, err := buildCmdline(exe, args)
	if err != nil {
		return 0, err
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	r1, _, e1 := procCreateProcessWithLogonW.Call(
		uintptr(unsafe.Pointer(u)),
		uintptr(unsafe.Pointer(d)),
		uintptr(unsafe.Pointer(p)),
		uintptr(logonWithProfile),
		uintptr(unsafe.Pointer(appName)),
		uintptr(unsafe.Pointer(cmdPtr)),
		uintptr(createProcessFlags),
		0,
		0,
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		if e1 != nil {
			return 0, e1
		}
		return 0, syscall.EINVAL
	}
	_ = windows.CloseHandle(pi.Thread)
	pid = pi.ProcessId
	t.Cleanup(func() {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Process)
	})
	return pid, nil
}

func processAlive(t *testing.T, pid uint32) bool {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$p = Get-Process -Id %d -ErrorAction SilentlyContinue
if ($p) { 'alive' } else { 'gone' }
`, pid))
	return err == nil && strings.TrimSpace(out) == "alive"
}

func probeExeDir() string {
	return `C:\Program Files\DadJokeE2E`
}

// prepareProbeExe copies ping.exe under Program Files (not user-writable) and
// returns a FileHashRule Deny XML built by New-AppLockerPolicy so the hash
// encoding matches what AppIDSvc expects.
func prepareProbeExe(t *testing.T, denyGUID, userSID string) (exePath, denyHashRuleXML string) {
	t.Helper()
	dir := probeExeDir()
	exePath = filepath.Join(dir, "probe.exe")
	mustPowershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force -Path %s | Out-Null
Copy-Item -Force -Path $env:WINDIR\System32\ping.exe -Destination %s
`, quotePS(dir), quotePS(exePath)))
	t.Cleanup(func() {
		_, _ = powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
Get-Process | Where-Object { $_.Path -eq %s } | Stop-Process -Force
Remove-Item -LiteralPath %s -Recurse -Force
`, quotePS(exePath), quotePS(dir)))
	})
	out := mustPowershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$exe = %s
$sid = %s
$guid = %s
$fi = Get-AppLockerFileInformation -Path $exe
$pol = New-AppLockerPolicy -FileInformation $fi -RuleType Hash -User $sid -RuleNamePrefix 'DadJokeE2E'
$x = [xml]$pol.ToXml()
$rule = $x.AppLockerPolicy.RuleCollection.FileHashRule
if (-not $rule) { throw 'New-AppLockerPolicy produced no FileHashRule' }
$rule.SetAttribute('Id', $guid)
$rule.SetAttribute('Action', 'Deny')
$rule.SetAttribute('UserOrGroupSid', $sid)
Write-Output $rule.OuterXml
`, quotePS(exePath), quotePS(userSID), quotePS(denyGUID)))
	xml := strings.TrimSpace(out)
	if !strings.Contains(xml, "FileHashRule") || !strings.Contains(xml, "Deny") {
		t.Fatalf("unexpected hash rule XML: %q", truncateAL(xml, 300))
	}
	return exePath, xml
}

func clearAppLockerE2E(t *testing.T) {
	t.Helper()
	// Must run AppIdPolicyConverter after Set: otherwise user-mode NotConfigured
	// leaves the prior binary policy in appid.sys (ForeignRule's %WINDIR%\*-only
	// allow then blocks D:\a\... and go.exe for every later test).
	out, err := powershellTimeout(t, 120*time.Second, `
$ErrorActionPreference='Stop'
& sc.exe config AppIDSvc start= auto | Out-Null
& wevtutil.exe sl 'Microsoft-Windows-AppLocker/EXE and DLL' /e:true 2>&1 | Out-Null
$convTask = '\Microsoft\Windows\AppID\PolicyConverter'
& schtasks.exe /Change /TN $convTask /ENABLE 2>&1 | Out-Null
# First put an explicit Allow * so a failed convert cannot leave %WINDIR%\*-only.
$allowXml = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
    <FilePathRule Id="ffffffff-ffff-4fff-8fff-ffffffffffff" Name="E2E clear allow all" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
'@
$clearXml = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="NotConfigured">
  </RuleCollection>
</AppLockerPolicy>
'@
function Set-And-Convert([string]$xml) {
  $path = Join-Path $env:TEMP ('dadjoke_al_clear_' + [guid]::NewGuid().ToString() + '.xml')
  Set-Content -LiteralPath $path -Value $xml -Encoding Unicode
  try {
    Set-AppLockerPolicy -XmlPolicy $path
    & schtasks.exe /Run /TN $convTask | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "schtasks PolicyConverter run exit=$LASTEXITCODE" }
    $deadline = (Get-Date).AddSeconds(30)
    do {
      Start-Sleep -Milliseconds 400
      $st = (& schtasks.exe /Query /TN $convTask /FO LIST /V 2>&1 | Out-String)
      if ($st -match 'Status:\s+Ready') { break }
    } while ((Get-Date) -lt $deadline)
    Restart-Service -Name 'AppIDSvc' -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
  } finally {
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
  }
}
Set-And-Convert $allowXml
Set-And-Convert $clearXml
Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2' -Recurse -Force -ErrorAction SilentlyContinue
gpupdate.exe /force | Out-Null
`)
	if err != nil {
		t.Logf("clearAppLockerE2E: %v\n%s", err, out)
	}
}

func appIDSvcState(t *testing.T) string {
	t.Helper()
	out, _ := powershell(t, `
$s = Get-Service -Name 'AppIDSvc' -ErrorAction SilentlyContinue
if (-not $s) { 'absent' } else { $s.Status.ToString() }
`)
	return strings.TrimSpace(out)
}

func appIDSvcPID(t *testing.T) int {
	t.Helper()
	out, err := powershell(t, `
$ErrorActionPreference='Stop'
$s = Get-CimInstance Win32_Service -Filter "Name='AppIDSvc'"
if (-not $s) { '0'; return }
[string]$s.ProcessId
`)
	if err != nil {
		t.Fatalf("AppIDSvc PID: %v\n%s", err, out)
	}
	var pid int
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &pid); err != nil {
		t.Fatalf("AppIDSvc PID parse %q: %v", out, err)
	}
	return pid
}

// testAppLockerDecision returns PolicyDecision values from Test-AppLockerPolicy
// for exe as user (account name). Extra evidence only — not a substitute for
// CreateProcess of the probe failing.
func testAppLockerDecision(t *testing.T, user, exe string) string {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$pol = Get-AppLockerPolicy -Effective
$r = @(Test-AppLockerPolicy -PolicyObject $pol -Path %s -User %s -ErrorAction Stop)
($r | ForEach-Object { $_.PolicyDecision }) -join ','
`, quotePS(exe), quotePS(user)))
	if err != nil {
		return "error:" + strings.TrimSpace(out) + ":" + err.Error()
	}
	return strings.TrimSpace(out)
}

func powershellTimeout(t *testing.T, timeout time.Duration, script string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("powershell timeout after %s: %w", timeout, ctx.Err())
	}
	return strings.TrimSpace(string(out)), err
}

func dumpAppLockerLaunchDiagnostics(t *testing.T, user, pass, sid, exe string, code int, launchErr error) string {
	t.Helper()
	const to = 45 * time.Second
	local, _ := powershellTimeout(t, to, `try { (Get-AppLockerPolicy -Local).ToXml() } catch { $_.Exception.Message }`)
	eff, _ := powershellTimeout(t, to, `try { (Get-AppLockerPolicy -Effective).ToXml() } catch { $_.Exception.Message }`)
	decision := testAppLockerDecision(t, user, exe)
	fileInfo, _ := powershellTimeout(t, to, fmt.Sprintf(`
$ErrorActionPreference='Continue'
$exe = %s
'path=' + $exe
'exists=' + (Test-Path -LiteralPath $exe)
try {
  $fi = Get-AppLockerFileInformation -Path $exe
  'hash=' + ($fi.Hash | ForEach-Object { $_.HashType.ToString() + ':' + $_.HashData })
} catch { 'fileinfo_err=' + $_.Exception.Message }
`, quotePS(exe)))
	// whoami via CPWL of System32\whoami (Allow *), not Start-Process -Credential
	// (that hung for 19m on hosted runners).
	whoOut := filepath.Join(`C:\Windows\Temp`, "djal_whoami_"+randomSuffix(4)+".txt")
	_ = os.Remove(whoOut)
	// whoami via cmd redirect (Allow Path=* covers cmd/whoami; avoids hung Start-Process -Credential).
	wCode, wErr := runAsUserCreateProcess(t, user, pass, `C:\Windows\System32\cmd.exe`, []string{"/c", "whoami /user > " + whoOut + " 2>&1"}, 15*time.Second)
	whoBody, _ := os.ReadFile(whoOut)
	_ = os.Remove(whoOut)
	whoami := fmt.Sprintf("cmd_whoami exit=%d err=%v\n%s", wCode, wErr, string(whoBody))
	events, _ := powershellTimeout(t, to, `
$ErrorActionPreference='SilentlyContinue'
$log = 'Microsoft-Windows-AppLocker/EXE and DLL'
$l = Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue
if (-not $l) { 'events=log-absent'; return }
'log_enabled=' + $l.IsEnabled + ' records=' + $l.RecordCount
Get-WinEvent -LogName $log -MaxEvents 20 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in 8000,8001,8002,8003,8004 } |
  ForEach-Object { 'id=' + $_.Id + ' time=' + $_.TimeCreated.ToString('o') + ' ' + (($_.Message -replace "\r|\n"," ").Substring(0, [Math]::Min(200, $_.Message.Length))) }
`)
	appid, _ := powershellTimeout(t, 20*time.Second, `
$ErrorActionPreference='Continue'
$s = Get-Service AppIDSvc -ErrorAction SilentlyContinue
'AppIDSvc status=' + $(if ($s) { $s.Status.ToString() + ' start=' + $s.StartType.ToString() } else { 'absent' })
$sc = (& sc.exe qc AppIDSvc 2>&1 | Out-String) -replace "\r|\n"," | "
'sc_qc=' + $sc.Substring(0, [Math]::Min(300, $sc.Length))
$drv = (& sc.exe query AppID 2>&1 | Out-String) -replace "\r|\n"," | "
'sc_appid_driver=' + $drv.Substring(0, [Math]::Min(200, $drv.Length))
$conv = Join-Path $env:WINDIR 'System32\AppIdPolicyConverter.exe'
'converter_exe_exists=' + (Test-Path -LiteralPath $conv)
$tq = (& schtasks.exe /Query /TN '\Microsoft\Windows\AppID\PolicyConverter' /FO LIST /V 2>&1 | Out-String) -replace "\r|\n"," | "
'policy_converter_task=' + $tq.Substring(0, [Math]::Min(400, $tq.Length))
`)
	admins, _ := powershellTimeout(t, 20*time.Second, fmt.Sprintf(`
$ErrorActionPreference='Continue'
$u = %s
$in = net localgroup Administrators | Select-String -Pattern ('(?i)^\s*' + [regex]::Escape($u) + '\s*$')
'in_administrators=' + [bool]$in
'rule_sid=%s'
'user_sid_lookup=' + (New-Object System.Security.Principal.NTAccount($u)).Translate([System.Security.Principal.SecurityIdentifier]).Value
`, quotePS(user), sid))
	return fmt.Sprintf("launch code=%d err=%v decision=%s\n%s\n--- file ---\n%s\n--- whoami ---\n%s\n--- admins/sid ---\n%s\n--- events ---\n%s\n--- local ---\n%s\n--- effective ---\n%s",
		code, launchErr, decision, strings.TrimSpace(appid), strings.TrimSpace(fileInfo), strings.TrimSpace(whoami), strings.TrimSpace(admins), strings.TrimSpace(events), local, eff)
}

// controlDirectSetAppLocker re-applies Effective policy via Set-AppLockerPolicy
// outside the agent (with AppIDSvc auto + restart) and retries CPWL. Also tries
// a Path=* Deny for the same SID to see if ANY CreateProcess deny works.
func controlDirectSetAppLocker(t *testing.T, user, pass, sid, exe string) string {
	t.Helper()
	out, err := powershellTimeout(t, 90*time.Second, `
$ErrorActionPreference='Stop'
& sc.exe config AppIDSvc start= auto | Out-Null
& wevtutil.exe sl 'Microsoft-Windows-AppLocker/EXE and DLL' /e:true 2>&1 | Out-Null
& schtasks.exe /Change /TN '\Microsoft\Windows\AppID\PolicyConverter' /ENABLE 2>&1 | Out-Null
$xml = (Get-AppLockerPolicy -Effective).ToXml()
$path = Join-Path $env:TEMP ('djal_ctrl_' + [guid]::NewGuid().ToString() + '.xml')
Set-Content -LiteralPath $path -Value $xml -Encoding Unicode
Set-AppLockerPolicy -XmlPolicy $path
$pol = Get-AppLockerPolicy -Local
Set-AppLockerPolicy -PolicyObject $pol
& schtasks.exe /Run /TN '\Microsoft\Windows\AppID\PolicyConverter' | Out-Null
$convExit = 'schtasks:' + $LASTEXITCODE
$deadline = (Get-Date).AddSeconds(30)
do {
  Start-Sleep -Milliseconds 400
  $st = (& schtasks.exe /Query /TN '\Microsoft\Windows\AppID\PolicyConverter' /FO LIST /V 2>&1 | Out-String)
  if ($st -match 'Status:\s+Ready') { break }
} while ((Get-Date) -lt $deadline)
Restart-Service AppIDSvc -Force
Start-Sleep -Seconds 2
Remove-Item $path -Force
'control_set_ok start=' + (Get-Service AppIDSvc).StartType.ToString() + ' converter_exit=' + $convExit
`)
	if err != nil {
		return fmt.Sprintf("control_set_err=%v out=%s", err, out)
	}
	code, launchErr := runAsUserCreateProcess(t, user, pass, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
	savedXML := ""
	if x, e := powershellTimeout(t, 30*time.Second, `try { (Get-AppLockerPolicy -Local).ToXml() } catch { '' }`); e == nil {
		savedXML = x
	}
	// Nuclear: Deny Path=* for this SID (Allow * for Everyone kept) — Deny wins.
	nuke, nukeErr := powershellTimeout(t, 60*time.Second, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$allowId = [guid]::NewGuid().ToString(); $denyId = [guid]::NewGuid().ToString()
$xml = '<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled">' +
  '<FilePathRule Id="' + $allowId + '" Name="Allow All" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>' +
  '<FilePathRule Id="' + $denyId + '" Name="Deny all for user" Description="" UserOrGroupSid="%s" Action="Deny"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>' +
  '</RuleCollection></AppLockerPolicy>'
$path = Join-Path $env:TEMP ('djal_nuke_' + [guid]::NewGuid().ToString() + '.xml')
Set-Content -LiteralPath $path -Value $xml -Encoding Unicode
Set-AppLockerPolicy -XmlPolicy $path
& schtasks.exe /Change /TN '\Microsoft\Windows\AppID\PolicyConverter' /ENABLE 2>&1 | Out-Null
& schtasks.exe /Run /TN '\Microsoft\Windows\AppID\PolicyConverter' | Out-Null
$deadline = (Get-Date).AddSeconds(30)
do {
  Start-Sleep -Milliseconds 400
  $st = (& schtasks.exe /Query /TN '\Microsoft\Windows\AppID\PolicyConverter' /FO LIST /V 2>&1 | Out-String)
  if ($st -match 'Status:\s+Ready') { break }
} while ((Get-Date) -lt $deadline)
Restart-Service AppIDSvc -Force
Start-Sleep -Seconds 2
Remove-Item $path -Force
'nuke_set_ok'
`, sid))
	nCode, nErr := runAsUserCreateProcess(t, user, pass, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
	if savedXML != "" {
		rpath := filepath.Join(`C:\Windows\Temp`, "djal_restore_"+randomSuffix(4)+".xml")
		if werr := os.WriteFile(rpath, []byte(savedXML), 0o644); werr == nil {
			_, _ = powershellTimeout(t, 45*time.Second, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
Set-AppLockerPolicy -XmlPolicy %s
Restart-Service AppIDSvc -Force
Remove-Item -LiteralPath %s -Force
`, quotePS(rpath), quotePS(rpath)))
		}
	}
	return fmt.Sprintf("control_set=%s after_direct_set exit=%d err=%v; nuke=%v/%s after_nuke exit=%d err=%v",
		out, code, launchErr, nukeErr, nuke, nCode, nErr)
}

// assertUserDeniedByAppLocker requires CreateProcess of the probe as the target
// user to fail to create with AppLocker / group policy (Win32 1260 /
// ERROR_ACCESS_DISABLED_BY_POLICY, or "blocked by group policy"). Enforcement
// can lag Set-AppLockerPolicy by a few seconds, so exit=0 is retried briefly.
// 1314, Register-ScheduledTask failures, and other errs are not a pass.
// Test-AppLockerPolicy and Effective XML are failure diagnostics only.
func assertUserDeniedByAppLocker(t *testing.T, user, pass, sid, exe string, denyGUIDs ...string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var code int
	var err error
	for {
		code, err = runAsUserCreateProcess(t, user, pass, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if isAppLockerCreateDenied(err) {
			t.Logf("probe CreateProcess blocked by AppLocker as required: %v", err)
			return
		}
		if err == nil {
			// Still allowed — wait for appid.sys to pick up the deny.
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(250 * time.Millisecond)
			continue
		}
		// Non-AppLocker error is not a block (do not soft-pass on task/1314).
		ctrl := controlDirectSetAppLocker(t, user, pass, sid, exe)
		diag := dumpAppLockerLaunchDiagnostics(t, user, pass, sid, exe, code, err)
		for _, id := range denyGUIDs {
			if id != "" && !strings.Contains(strings.ToLower(diag), strings.ToLower(id)) {
				t.Logf("note: deny GUID %s not found in diagnostic dump", id)
			}
		}
		t.Fatalf("target user CreateProcess of probe must fail with AppLocker/group policy (1260); got exit=%d err=%v; %s\ndiagnostics:\n%s", code, err, ctrl, diag)
	}
	ctrl := controlDirectSetAppLocker(t, user, pass, sid, exe)
	diag := dumpAppLockerLaunchDiagnostics(t, user, pass, sid, exe, code, err)
	for _, id := range denyGUIDs {
		if id != "" && !strings.Contains(strings.ToLower(diag), strings.ToLower(id)) {
			t.Logf("note: deny GUID %s not found in diagnostic dump", id)
		}
	}
	t.Fatalf("target user CreateProcess of probe must fail with AppLocker/group policy (1260) after deny (got exit=0); %s\ndiagnostics:\n%s", ctrl, diag)
}

func ensureFileExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

// runAsConsoleSession launches exe in the already-Active console session via
// WTSQueryUserToken + CreateProcessAsUser (no password, no logoff).
func runAsConsoleSession(t *testing.T, sessionID uint32, exe string, args []string, wait time.Duration) (exitCode int, err error) {
	t.Helper()
	if sessionID == 0 {
		return -1, fmt.Errorf("console session id is 0")
	}
	var token windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &token); err != nil {
		return -1, fmt.Errorf("WTSQueryUserToken(%d): %w (run elevated with SeTcbPrivilege / as SYSTEM for console-session launches)", sessionID, err)
	}
	defer token.Close()

	var primary windows.Token
	if err := windows.DuplicateTokenEx(token, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &primary); err != nil {
		return -1, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primary.Close()

	appName, cmdPtr, err := buildCmdline(exe, args)
	if err != nil {
		return -1, err
	}
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(
		primary,
		appName,
		cmdPtr,
		nil,
		nil,
		false,
		createProcessFlags,
		nil,
		nil,
		&si,
		&pi,
	); err != nil {
		return -1, err
	}
	code, waitErr := waitProcessExit(&pi, wait)
	if waitErr != nil {
		return code, waitErr
	}
	return code, exitCodeAsLaunchError(code)
}

func assertConsoleSessionDeniedByAppLocker(t *testing.T, sessionID uint32, user, exe string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var code int
	var err error
	for {
		code, err = runAsConsoleSession(t, sessionID, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if isAppLockerCreateDenied(err) {
			t.Logf("console user %s CreateProcess blocked by AppLocker as required: %v", user, err)
			return
		}
		if err == nil {
			if time.Now().After(deadline) {
				t.Fatalf("console user %s launch must be blocked by AppLocker/group policy (1260); got exit=0", user)
			}
			time.Sleep(250 * time.Millisecond)
			continue
		}
		t.Fatalf("console user %s launch must be blocked by AppLocker/group policy (1260); got exit=%d err=%v", user, code, err)
	}
}

func assertConsoleSessionMustLaunch(t *testing.T, sessionID uint32, user, exe, when string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	var code int
	var err error
	for {
		code, err = runAsConsoleSession(t, sessionID, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s, console user %s must launch (create+exit=0): exit=%d err=%v", when, user, code, err)
		}
		time.Sleep(2 * time.Second)
	}
}
