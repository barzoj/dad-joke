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
	logonInteractive = 2
	logonNetwork     = 3
	providerDefault  = 0

	createUnicodeEnvironment = 0x00000400
	createNewConsole         = 0x00000010
)

var (
	modAdvapi32    = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserW = modAdvapi32.NewProc("LogonUserW")
)

func logonUser(user, domain, pass string, logonType uint32) (windows.Token, error) {
	u, err := syscall.UTF16PtrFromString(user)
	if err != nil {
		return 0, err
	}
	d, err := syscall.UTF16PtrFromString(domain)
	if err != nil {
		return 0, err
	}
	p, err := syscall.UTF16PtrFromString(pass)
	if err != nil {
		return 0, err
	}
	var token windows.Handle
	r1, _, e1 := syscall.Syscall6(
		procLogonUserW.Addr(),
		6,
		uintptr(unsafe.Pointer(u)),
		uintptr(unsafe.Pointer(d)),
		uintptr(unsafe.Pointer(p)),
		uintptr(logonType),
		uintptr(providerDefault),
		uintptr(unsafe.Pointer(&token)),
	)
	if r1 == 0 {
		if e1 != 0 {
			return 0, error(e1)
		}
		return 0, syscall.EINVAL
	}
	return windows.Token(token), nil
}

func quoteArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// runAsUserCreateProcess launches exe as user via LogonUser + CreateProcessAsUser.
// A non-nil error means CreateProcess failed (typical AppLocker deny).
func runAsUserCreateProcess(t testing.TB, user, pass, exe string, args []string, wait time.Duration) (exitCode int, err error) {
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

	parts := []string{quoteArg(exe)}
	for _, a := range args {
		parts = append(parts, quoteArg(a))
	}
	cmdline := strings.Join(parts, " ")
	cmdPtr, err := syscall.UTF16PtrFromString(cmdline)
	if err != nil {
		return -1, err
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
		return -1, err
	}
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

func startAsUserAsync(t testing.TB, user, pass, exe string, args []string) (pid uint32, err error) {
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

func processAlive(t testing.TB, pid uint32) bool {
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

func prepareProbeExe(t *testing.T) (exePath, hashHex string, sourceLen int) {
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
$i = Get-AppLockerFileInformation -Path %s
$h = $i.Hash
# Hash may be FileHash object with HashType/HashData or a formatted string.
if ($null -eq $h) { throw 'no hash' }
$data = $null
if ($h.PSObject.Properties.Name -contains 'HashData') {
  $bytes = $h.HashData
  $data = '0x' + (($bytes | ForEach-Object { $_.ToString('X2') }) -join '')
} elseif ($h.ToString() -match '0x[0-9A-Fa-f]+') {
  $data = $Matches[0]
} else {
  $data = $h.ToString()
}
$len = (Get-Item -LiteralPath %s).Length
Write-Output ($data + '|' + $len)
`, quotePS(exePath), quotePS(exePath)))
	parts := strings.SplitN(strings.TrimSpace(out), "|", 2)
	if len(parts) != 2 || !strings.HasPrefix(strings.ToUpper(parts[0]), "0X") {
		t.Fatalf("unexpected hash output: %q", out)
	}
	var n int
	_, _ = fmt.Sscanf(parts[1], "%d", &n)
	return exePath, parts[0], n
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

func ensureFileExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
