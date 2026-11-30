//go:build windows

package policyapply

import (
	"context"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/winsess"
	"golang.org/x/sys/windows"
)

var (
	modWtsapi32          = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSLogoffSession = modWtsapi32.NewProc("WTSLogoffSession")
)

const wtsCurrentServer = 0

func (osHost) GetLogonHours(sid string) ([]byte, error) {
	name, err := sidToAccountName(sid)
	if err != nil {
		return nil, err
	}
	// WinNT ADSI LoginHours (21-byte SAM bitfield). SetLogonHours writes ADSI too.
	script := fmt.Sprintf(`
$ErrorActionPreference='Stop'
$u = %s
$user = [ADSI]('WinNT://./' + $u + ',user')
$hours = $user.LoginHours.Value
if ($null -eq $hours) { Write-Output ('HEX=' + ('ff' * 21)); exit 0 }
$hex = ($hours | ForEach-Object { $_.ToString('x2') }) -join ''
Write-Output ('HEX=' + $hex)
`, powershellQuote(name))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := runHiddenPowerShell(ctx, script)
	if err != nil {
		return nil, fmt.Errorf("GetLogonHours(%s): %w (%s)", name, err, strings.TrimSpace(out))
	}
	hexStr := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HEX=") {
			hexStr = strings.TrimPrefix(line, "HEX=")
			break
		}
	}
	if len(hexStr) != policy.LogonHoursBytes*2 {
		return nil, fmt.Errorf("GetLogonHours(%s): bad LoginHours hex %q", name, hexStr)
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) != policy.LogonHoursBytes {
		return nil, fmt.Errorf("GetLogonHours(%s): decode: %v", name, err)
	}
	return raw, nil
}

func (osHost) SetLogonHours(sid string, hours []byte) error {
	if len(hours) != policy.LogonHoursBytes {
		return fmt.Errorf("logon hours must be %d bytes", policy.LogonHoursBytes)
	}
	name, err := sidToAccountName(sid)
	if err != nil {
		return err
	}
	spec, err := policy.NetUserTimesSpec(hours)
	if err != nil {
		return err
	}
	// Read path is ADSI LoginHours; LSA follows `net user /times:`. Writing only
	// via net user left ADSI lagging so removal could skip. Write both: net user
	// first (LSA), then ADSI Put of the same 21 bytes so Get agrees with Set.
	hexStr := hex.EncodeToString(hours)
	script := fmt.Sprintf(`
$ErrorActionPreference='Stop'
$u = %s
$spec = %s
$hex = %s
$n = %d
net user $u /times:$spec
if ($LASTEXITCODE -ne 0) { throw ("net user /times failed: exit=" + $LASTEXITCODE) }
$bytes = New-Object byte[] $n
for ($i = 0; $i -lt $n; $i++) {
  $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
}
$user = [ADSI]('WinNT://./' + $u + ',user')
$user.Put('LoginHours', $bytes)
$user.SetInfo()
`, powershellQuote(name), powershellQuote(spec), powershellQuote(hexStr), policy.LogonHoursBytes)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := runHiddenPowerShell(ctx, script)
	if err != nil {
		return fmt.Errorf("SetLogonHours(%s): %w (%s)", name, err, strings.TrimSpace(out))
	}
	return nil
}

func runHiddenPowerShell(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (osHost) EnumerateSessions(ctx context.Context) ([]HostSession, error) {
	sessions, err := winsess.Default().Sessions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]HostSession, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, HostSession{
			ID:      s.ID,
			UserSID: s.UserSID,
			State:   string(s.State),
		})
	}
	return out, nil
}

func (osHost) LogoffSession(_ context.Context, sessionID uint32) error {
	// WTSLogoffSession — never WTSDisconnectSession (Disc leaves processes alive).
	r1, _, e1 := procWTSLogoffSession.Call(wtsCurrentServer, uintptr(sessionID), 0)
	if r1 == 0 {
		if e1 != windows.ERROR_SUCCESS {
			return fmt.Errorf("WTSLogoffSession(%d): %w", sessionID, e1)
		}
		return fmt.Errorf("WTSLogoffSession(%d) failed", sessionID)
	}
	return nil
}

func (osHost) CurrentProcessSID() (string, error) {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	tokUser, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tokUser.User.Sid.String(), nil
}

func sidToAccountName(sid string) (string, error) {
	sidObj, err := windows.StringToSid(sid)
	if err != nil {
		return "", fmt.Errorf("SID %s: %w", sid, err)
	}
	name, _, _, err := sidObj.LookupAccount("")
	if err != nil {
		return "", fmt.Errorf("LookupAccount(%s): %w", sid, err)
	}
	if name == "" {
		return "", fmt.Errorf("LookupAccount(%s): empty name", sid)
	}
	return name, nil
}
