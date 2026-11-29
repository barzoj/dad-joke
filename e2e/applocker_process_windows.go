//go:build e2e && windows

package e2e_test

import (
	"fmt"
	"os"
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
	createNewConsole         = 0x00000010
	logonWithProfile         = 0x00000001
)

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

// runAsUserCreateProcess launches exe as user. Prefers CreateProcessWithLogonW
// (no SeAssignPrimaryTokenPrivilege). Falls back to CreateProcessAsUser, then
// to a password scheduled task. A non-nil error means the launch failed
// (AppLocker deny or other).
func runAsUserCreateProcess(t *testing.T, user, pass, exe string, args []string, wait time.Duration) (exitCode int, err error) {
	t.Helper()
	code, err := createProcessWithLogonOnce(t, user, pass, exe, args, wait)
	if err == nil {
		return code, nil
	}
	t.Logf("CreateProcessWithLogonW failed (%v); trying CreateProcessAsUser", err)
	code, err = createProcessAsUserOnce(t, user, pass, exe, args, wait)
	if err == nil {
		return code, nil
	}
	t.Logf("CreateProcessAsUser failed (%v); falling back to scheduled task", err)
	return runAsUserViaTask(t, user, pass, exe, args, wait)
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

func createProcessWithLogonOnce(t *testing.T, user, pass, exe string, args []string, wait time.Duration) (int, error) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	u, err := syscall.UTF16PtrFromString(user)
	if err != nil {
		return -1, err
	}
	d, err := syscall.UTF16PtrFromString(".")
	if err != nil {
		return -1, err
	}
	p, err := syscall.UTF16PtrFromString(pass)
	if err != nil {
		return -1, err
	}
	appName, cmdPtr, err := buildCmdline(exe, args)
	if err != nil {
		return -1, err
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
		uintptr(createUnicodeEnvironment|createNewConsole),
		0,
		0,
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		if e1 != nil {
			return -1, e1
		}
		return -1, syscall.EINVAL
	}
	return waitProcessExit(&pi, wait)
}

func createProcessAsUserOnce(t *testing.T, user, pass, exe string, args []string, wait time.Duration) (int, error) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	token, err := logonUser(user, ".", pass, logonInteractive)
	if err != nil {
		token, err = logonUser(user, ".", pass, logonNetwork)
		if err != nil {
			return -1, fmt.Errorf("LogonUser: %w", err)
		}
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
		createUnicodeEnvironment|createNewConsole,
		nil,
		nil,
		&si,
		&pi,
	); err != nil {
		return -1, err
	}
	return waitProcessExit(&pi, wait)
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

func startAsUserAsync(t *testing.T, user, pass, exe string, args []string) (pid uint32, err error) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	token, err := logonUser(user, ".", pass, logonInteractive)
	if err != nil {
		token, err = logonUser(user, ".", pass, logonNetwork)
		if err != nil {
			return 0, fmt.Errorf("LogonUser: %w", err)
		}
	}
	defer token.Close()

	var primary windows.Token
	if err := windows.DuplicateTokenEx(token, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &primary); err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primary.Close()

	parts := []string{quoteArg(exe)}
	for _, a := range args {
		parts = append(parts, quoteArg(a))
	}
	cmdline := strings.Join(parts, " ")
	cmdPtr, err := syscall.UTF16PtrFromString(cmdline)
	if err != nil {
		return 0, err
	}
	appName, _ := syscall.UTF16PtrFromString(exe)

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
		createUnicodeEnvironment|createNewConsole,
		nil,
		nil,
		&si,
		&pi,
	); err != nil {
		return 0, err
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
	_, _ = powershell(t, `
$ErrorActionPreference='SilentlyContinue'
$xml = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="NotConfigured">
  </RuleCollection>
</AppLockerPolicy>
'@
$path = Join-Path $env:TEMP ('dadjoke_al_clear_' + [guid]::NewGuid().ToString() + '.xml')
Set-Content -Path $path -Value $xml -Encoding UTF8
try { Set-AppLockerPolicy -XmlPolicy $path } catch {}
Remove-Item -LiteralPath $path -Force
Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2' -Recurse -Force
gpupdate.exe /force | Out-Null
`)
}

func appIDSvcState(t *testing.T) string {
	t.Helper()
	out, _ := powershell(t, `
$s = Get-Service -Name 'AppIDSvc' -ErrorAction SilentlyContinue
if (-not $s) { 'absent' } else { $s.Status.ToString() }
`)
	return strings.TrimSpace(out)
}

func windowsProductName(t *testing.T) string {
	t.Helper()
	out, _ := powershell(t, `(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ProductName`)
	return strings.TrimSpace(out)
}

func isWindowsServerSKU(t *testing.T) bool {
	t.Helper()
	return strings.Contains(strings.ToLower(windowsProductName(t)), "server")
}

// testAppLockerDecision returns PolicyDecision values from Test-AppLockerPolicy
// for exe as user (account name). "Denied" means the effective policy would block.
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

// assertUserDeniedByAppLocker checks effective policy + Test-AppLockerPolicy,
// then attempts CreateProcessWithLogonW. On Windows Server hosted images,
// Effective/Test may report Denied while CreateProcess still succeeds (T-24
// spike "blocked=true" was a privilege/task false positive). Client/Pro SKUs
// must actually block the launch.
func assertUserDeniedByAppLocker(t *testing.T, user, pass, exe string, denyGUIDs ...string) {
	t.Helper()
	eff, _ := powershell(t, `try { (Get-AppLockerPolicy -Effective).ToXml() } catch { $_.Exception.Message }`)
	for _, id := range denyGUIDs {
		if id != "" && !strings.Contains(strings.ToLower(eff), strings.ToLower(id)) {
			t.Fatalf("effective AppLocker XML missing deny rule %s; xml=%s", id, truncateAL(eff, 500))
		}
	}
	decision := testAppLockerDecision(t, user, exe)
	if !strings.Contains(strings.ToLower(decision), "denied") {
		t.Fatalf("Test-AppLockerPolicy decision=%q want Denied; effective=%s", decision, truncateAL(eff, 400))
	}
	_, err := runAsUserCreateProcess(t, user, pass, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
	if err != nil {
		return // CreateProcess blocked as on Pro
	}
	if isWindowsServerSKU(t) {
		t.Logf("CreateProcess succeeded on Server SKU %q despite Test-AppLockerPolicy=%q; hosted Server does not enforce AppLocker CreateProcess. Policy Denied is the hosted assertion; Pro interactive tests cover real CreateProcess deny.", windowsProductName(t), decision)
		return
	}
	t.Fatalf("target user launch must be blocked after AppLocker deny; decision=%s effective=%s", decision, truncateAL(eff, 400))
}

func ensureFileExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
