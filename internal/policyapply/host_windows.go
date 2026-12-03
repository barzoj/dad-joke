//go:build windows

package policyapply

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/barzoj/dad-joke/internal/acl"
	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/winsess"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func platformHost() Host { return osHost{} }

func (osHost) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) } // #nosec G304

func (osHost) WriteFile(path string, data []byte) error { return writeFileAtomic(path, data) }

func (osHost) MkdirAll(path string) error { return os.MkdirAll(path, 0o700) }

func (osHost) ApplyACL(path string) error { return acl.Apply(path) }

func (osHost) HiveLoaded(sid string) bool {
	if sid == "" {
		return false
	}
	k, err := registry.OpenKey(registry.USERS, sid, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

func (h osHost) ApplyLive(scope LiveScope, sid string, desired []gpreg.Entry, previous []gpreg.Owned) error {
	root, prefix, err := liveRoot(scope, sid)
	if err != nil {
		return err
	}
	desiredID := map[gpregIdent]struct{}{}
	for _, e := range desired {
		desiredID[liveID(e)] = struct{}{}
		if err := applyLiveEntry(root, prefix, e); err != nil {
			return err
		}
	}
	for _, o := range previous {
		if _, keep := desiredID[liveID(o.Entry)]; keep {
			continue
		}
		if o.Previous != nil && o.Previous.Present {
			if err := applyLiveEntry(root, prefix, o.Previous.Entry); err != nil {
				return err
			}
			continue
		}
		if err := removeLiveEntry(root, prefix, o.Entry); err != nil {
			return err
		}
	}
	return nil
}

func (osHost) ReadLive(scope LiveScope, sid, key, value string) (uint32, []byte, bool, error) {
	root, prefix, err := liveRoot(scope, sid)
	if err != nil {
		return 0, nil, false, err
	}
	k, err := registry.OpenKey(root, prefix+key, registry.QUERY_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return 0, nil, false, nil
		}
		return 0, nil, false, err
	}
	defer k.Close()
	_, typ, err := k.GetValue(value, nil)
	if err == registry.ErrNotExist {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	switch typ {
	case registry.DWORD:
		var buf [4]byte
		_, _, err := k.GetValue(value, buf[:])
		if err != nil {
			return 0, nil, false, err
		}
		return gpreg.TypeDWORD, append([]byte(nil), buf[:]...), true, nil
	case registry.QWORD:
		var buf [8]byte
		_, _, err := k.GetValue(value, buf[:])
		if err != nil {
			return 0, nil, false, err
		}
		return gpreg.TypeQWORD, append([]byte(nil), buf[:]...), true, nil
	case registry.SZ:
		s, _, err := k.GetStringValue(value)
		if err != nil {
			return 0, nil, false, err
		}
		return gpreg.TypeSZ, gpreg.SZData(s), true, nil
	case registry.EXPAND_SZ:
		s, _, err := k.GetStringValue(value)
		if err != nil {
			return 0, nil, false, err
		}
		return gpreg.TypeExpandSZ, gpreg.SZData(s), true, nil
	case registry.BINARY:
		b, _, err := k.GetBinaryValue(value)
		if err != nil {
			return 0, nil, false, err
		}
		return gpreg.TypeBinary, append([]byte(nil), b...), true, nil
	case registry.MULTI_SZ:
		ss, _, err := k.GetStringsValue(value)
		if err != nil {
			return 0, nil, false, err
		}
		return gpreg.TypeMultiSZ, gpreg.MultiSZData(ss), true, nil
	default:
		return 0, nil, false, fmt.Errorf("policyapply: unsupported live type %d", typ)
	}
}

func (osHost) RefreshMachine(ctx context.Context) error {
	return runGPUpdate(ctx, []string{"/target:computer", "/force"})
}

func (osHost) EnsureAppIDRunning(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// AppIDSvc is a protected process on modern Windows: Services.msc / Set-Service
	// cannot set StartupType=Automatic. Microsoft docs require sc.exe config.
	script := `
$ErrorActionPreference='Stop'
$cfg = & sc.exe config AppIDSvc start= auto 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) { throw "sc config AppIDSvc start=auto failed: $cfg" }
$s = Get-Service -Name 'AppIDSvc' -ErrorAction Stop
if ($s.Status -ne 'Running') {
  Start-Service -Name 'AppIDSvc'
}
$s = Get-Service -Name 'AppIDSvc'
if ($s.Status -ne 'Running') { throw "AppIDSvc status=$($s.Status)" }
# Ensure EXE/DLL AppLocker channel can record 8001/8002/8004 (diagnosis + enforce path).
& wevtutil.exe sl 'Microsoft-Windows-AppLocker/EXE and DLL' /e:true 2>&1 | Out-Null
# PolicyConverter is Disabled by default; enable so Set-AppLockerPolicy can notify appid.sys.
& schtasks.exe /Change /TN '\Microsoft\Windows\AppID\PolicyConverter' /ENABLE 2>&1 | Out-Null
`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("AppIDSvc: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (osHost) GetAppLockerPolicyXML(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	script := `
$ErrorActionPreference='Stop'
$p = Get-AppLockerPolicy -Local -ErrorAction Stop
$p.ToXml()
`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("Get-AppLockerPolicy: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (osHost) SetAppLockerPolicyXML(ctx context.Context, xml string) error {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	dir := os.TempDir()
	f, err := os.CreateTemp(dir, "dadjoke-applocker-*.xml")
	if err != nil {
		return err
	}
	path := f.Name()
	defer func() { _ = os.Remove(path) }()
	if _, err := f.WriteString(xml); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// UTF-16 LE (Unicode) matches how secpol/AppLocker MMC writes policy XML.
	// Set-AppLockerPolicy updates the user-mode store (Get/Test-AppLockerPolicy).
	// Kernel enforcement needs AppIdPolicyConverter to push binary policy into
	// appid.sys (event 8001). The \Microsoft\Windows\AppID\PolicyConverter task
	// is Disabled by default on Server images — enable + run the converter.
	// Do not Restart-Service AppIDSvc: restart is not an apply mechanism and can
	// leave the kernel enforcing a prior binary policy while Local/Effective
	// already show the new rules (issue #62). EnsureAppIDRunning starts a
	// stopped service before this path; a Running service stays Running.
	script := fmt.Sprintf(`
$ErrorActionPreference='Stop'
$utf8Path = %s
$unicodePath = Join-Path $env:TEMP ('dadjoke-applocker-u-' + [guid]::NewGuid().ToString() + '.xml')
$raw = Get-Content -LiteralPath $utf8Path -Raw -Encoding UTF8
Set-Content -LiteralPath $unicodePath -Value $raw -Encoding Unicode
try {
  & wevtutil.exe sl 'Microsoft-Windows-AppLocker/EXE and DLL' /e:true 2>&1 | Out-Null
  # Stamp before Set: Set-AppLockerPolicy / an async converter may rewrite
  # Exe.AppLocker before Invoke runs; that rewrite must still count as fresh.
  $convertStarted = Get-Date
  Set-AppLockerPolicy -XmlPolicy $unicodePath
  $pol = Get-AppLockerPolicy -Local
  Set-AppLockerPolicy -PolicyObject $pol
  Invoke-DadJokeAppIDPolicyConvert -Started $convertStarted
  $evDeadline = (Get-Date).AddSeconds(10)
  do {
    $ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/EXE and DLL'; Id=8001; StartTime=(Get-Date).AddMinutes(-2)} -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($ev) { break }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $evDeadline)
} finally {
  Remove-Item -LiteralPath $unicodePath -Force -ErrorAction SilentlyContinue
}
`, powershellQuote(path))
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", appIDPolicyConvertFn+script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Set-AppLockerPolicy: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// appIDPolicyConvertFn is prepended to Set/Flush scripts. Converts XML AppLocker
// policy into the binary form appid.sys enforces. Prefer the SYSTEM scheduled
// task: direct AppIdPolicyConverter.exe returns ERROR_ACCESS_DENIED (5) for
// non-SYSTEM callers (hosted E2E clear ran as the runner admin).
//
// After each converter run, require Exe.AppLocker mtime newer than -Started
// (callers stamp before Set-AppLockerPolicy / gpupdate so a rewrite from those
// steps still counts). Otherwise wait ~1s and re-run (bounded). The first
// converter after Set-AppLockerPolicy can log 8001 without rewriting the cache
// (issue #70).
const appIDPolicyConvertFn = `
function Invoke-DadJokeAppIDPolicyConvert {
  param(
    [Parameter(Mandatory=$false)]
    [datetime]$Started
  )
  $ErrorActionPreference='Stop'
  $cache = Join-Path $env:WINDIR 'System32\AppLocker\Exe.AppLocker'
  if ($PSBoundParameters.ContainsKey('Started')) {
    $started = $Started
  } else {
    $started = Get-Date
  }
  $maxTries = 5
  $convTask = '\Microsoft\Windows\AppID\PolicyConverter'
  for ($try = 1; $try -le $maxTries; $try++) {
    $chg = & schtasks.exe /Change /TN $convTask /ENABLE 2>&1 | Out-String
    $run = & schtasks.exe /Run /TN $convTask 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
      $convExe = Join-Path $env:WINDIR 'System32\AppIdPolicyConverter.exe'
      if (-not (Test-Path -LiteralPath $convExe)) {
        throw "PolicyConverter schtasks failed exit=$LASTEXITCODE enable=$chg run=$run; converter exe missing"
      }
      $p = Start-Process -FilePath $convExe -Wait -PassThru -WindowStyle Hidden
      if ($null -ne $p.ExitCode -and $p.ExitCode -ne 0) {
        throw "PolicyConverter schtasks failed; AppIdPolicyConverter.exe exit=$($p.ExitCode) enable=$chg run=$run"
      }
    } else {
      $deadline = (Get-Date).AddSeconds(30)
      do {
        Start-Sleep -Milliseconds 400
        $st = (& schtasks.exe /Query /TN $convTask /FO LIST /V 2>&1 | Out-String)
        if ($st -match 'Status:\s+Ready' -or $st -match 'Status:\s+Disabled') { break }
      } while ((Get-Date) -lt $deadline)
    }
    if (Test-Path -LiteralPath $cache) {
      $mtime = (Get-Item -LiteralPath $cache).LastWriteTime
      if ($mtime -gt $started) { return }
    }
    if ($try -eq $maxTries) {
      throw ("AppLocker Exe.AppLocker cache still stale after {0} PolicyConverter runs (started={1})" -f $maxTries, $started.ToString('o'))
    }
    Start-Sleep -Seconds 1
  }
}
`

func (osHost) FlushAppLockerCache(ctx context.Context) error {
	// Clearing local policy alone leaves AppIDSvc's effective cache; gpupdate
	// /force was measured to actually clear enforcement (T-24 / issue #62).
	// Also re-run policy conversion so appid.sys drops the prior binary deny.
	// Do not Restart-Service AppIDSvc on flush (issue #62): restart is forbidden.
	// Stamp before gpupdate: CSE / an async converter may rewrite Exe.AppLocker
	// before Invoke runs; that rewrite must still count as fresh (issue #70).
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	script := appIDPolicyConvertFn + `
$ErrorActionPreference='Stop'
$convertStarted = Get-Date
$gp = & gpupdate.exe /force 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) { throw "gpupdate /force failed: $gp" }
Invoke-DadJokeAppIDPolicyConvert -Started $convertStarted
`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("AppLocker flush convert: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (osHost) AppLockerPolicyAppliedSince(ctx context.Context, since time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Event 8001 = AppLocker policy was applied to the computer (kernel path).
	// StartTime must be the apply moment so a stale 8001 cannot satisfy confirm.
	// Exe.AppLocker mtime must also be strictly after since (issue #70).
	if since.IsZero() {
		since = time.Now().Add(-2 * time.Minute)
	}
	script := fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
& wevtutil.exe sl 'Microsoft-Windows-AppLocker/EXE and DLL' /e:true 2>&1 | Out-Null
$since = [datetime]::Parse(%s, [cultureinfo]::InvariantCulture).ToLocalTime()
$cache = Join-Path $env:WINDIR 'System32\AppLocker\Exe.AppLocker'
if (-not (Test-Path -LiteralPath $cache)) { return }
$mtime = (Get-Item -LiteralPath $cache).LastWriteTime
if ($mtime -le $since) { return }
# StartTime= is inclusive; Host contract is strictly after the apply moment.
$ev = Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-AppLocker/EXE and DLL'
  Id = 8001
  StartTime = $since
} -MaxEvents 8 -ErrorAction SilentlyContinue |
  Where-Object { $_.TimeCreated -gt $since } |
  Select-Object -First 1
if ($ev) { 'hit' }
`, powershellQuote(since.UTC().Format(time.RFC3339Nano)))
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Missing channel / no events is "not yet", not a hard failure.
		if strings.Contains(strings.ToLower(string(out)), "hit") {
			return true, nil
		}
		return false, nil
	}
	return strings.Contains(string(out), "hit"), nil
}

func powershellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func runHiddenPowerShell(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (h osHost) RefreshUser(ctx context.Context, sid string) error {
	if sid == "" {
		return nil
	}
	sessions, err := winsess.Default().Sessions(ctx)
	if err != nil {
		return err
	}
	var sessionID uint32
	found := false
	for _, s := range sessions {
		if s.ID == 0 {
			continue
		}
		if !strings.EqualFold(s.UserSID, sid) {
			continue
		}
		sessionID = s.ID
		found = true
		break
	}
	if !found {
		return nil // logged off: per-user .pol applies at next logon
	}
	tok, err := winsess.QueryUserToken(sessionID)
	if err != nil {
		return err
	}
	defer windows.Token(tok).Close()
	child, err := winsess.CreateProcessAsUser(tok, gpupdateExe, []string{gpupdateExe, "/force", "/target:user"}, sessionID)
	if err != nil {
		return err
	}
	defer child.Close()
	waitCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return child.Wait(waitCtx)
}

func runGPUpdate(ctx context.Context, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gpupdateExe, args...) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("gpupdate %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func liveRoot(scope LiveScope, sid string) (registry.Key, string, error) {
	switch scope {
	case LiveMachine:
		return registry.LOCAL_MACHINE, "", nil
	case LiveUser:
		if sid == "" {
			return 0, "", fmt.Errorf("policyapply: empty SID")
		}
		return registry.USERS, sid + `\`, nil
	default:
		return 0, "", fmt.Errorf("policyapply: unknown live scope")
	}
}

func applyLiveEntry(root registry.Key, prefix string, e gpreg.Entry) error {
	val := e.Value
	switch {
	case strings.EqualFold(val, "**delvals."):
		return deleteAllValues(root, prefix+e.Key)
	case strings.EqualFold(val, "**DeleteKeys"):
		return deleteSubkeys(root, prefix+e.Key, decodeSZ(e.Data))
	case strings.HasPrefix(strings.ToLower(val), "**del."):
		name := e.Value[len("**del."):]
		return deleteValue(root, prefix+e.Key, name)
	default:
		return setValue(root, prefix+e.Key, e.Value, e.Type, e.Data)
	}
}

func removeLiveEntry(root registry.Key, prefix string, e gpreg.Entry) error {
	val := e.Value
	if strings.EqualFold(val, "**delvals.") || strings.EqualFold(val, "**DeleteKeys") || strings.HasPrefix(strings.ToLower(val), "**del.") {
		return nil
	}
	return deleteValue(root, prefix+e.Key, e.Value)
}

func setValue(root registry.Key, keyPath, name string, typ uint32, data []byte) error {
	k, _, err := registry.CreateKey(root, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	switch typ {
	case gpreg.TypeDWORD:
		if len(data) < 4 {
			return fmt.Errorf("policyapply: DWORD too short")
		}
		return k.SetDWordValue(name, binary.LittleEndian.Uint32(data))
	case gpreg.TypeQWORD:
		if len(data) < 8 {
			return fmt.Errorf("policyapply: QWORD too short")
		}
		return k.SetQWordValue(name, binary.LittleEndian.Uint64(data))
	case gpreg.TypeSZ:
		return k.SetStringValue(name, decodeSZ(data))
	case gpreg.TypeExpandSZ:
		return k.SetExpandStringValue(name, decodeSZ(data))
	case gpreg.TypeMultiSZ:
		return k.SetStringsValue(name, decodeMultiSZ(data))
	case gpreg.TypeBinary:
		return k.SetBinaryValue(name, data)
	default:
		return fmt.Errorf("policyapply: unsupported live type %d", typ)
	}
}

func deleteValue(root registry.Key, keyPath, name string) error {
	k, err := registry.OpenKey(root, keyPath, registry.SET_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	defer k.Close()
	err = k.DeleteValue(name)
	if err == registry.ErrNotExist {
		return nil
	}
	return err
}

func deleteAllValues(root registry.Key, keyPath string) error {
	k, err := registry.OpenKey(root, keyPath, registry.SET_VALUE|registry.READ)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := k.DeleteValue(n); err != nil && err != registry.ErrNotExist {
			return err
		}
	}
	return nil
}

func deleteSubkeys(root registry.Key, keyPath, names string) error {
	for _, name := range strings.Split(names, ";") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		_ = registry.DeleteKey(root, keyPath+`\`+name)
	}
	return nil
}

func decodeSZ(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	n := len(data) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(data[i*2]) | uint16(data[i*2+1])<<8
		if u[i] == 0 {
			u = u[:i]
			break
		}
	}
	return string(utf16.Decode(u))
}

func decodeMultiSZ(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	var out []string
	start := 0
	n := len(data) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(data[i*2]) | uint16(data[i*2+1])<<8
	}
	for i, v := range u {
		if v != 0 {
			continue
		}
		if i == start {
			break
		}
		out = append(out, string(utf16.Decode(u[start:i])))
		start = i + 1
	}
	return out
}
