//go:build windows

package policyapply

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/barzoj/dad-joke/internal/winsess"
	"golang.org/x/sys/windows"
)

func (osHost) EnumerateProcesses(ctx context.Context) ([]HostProcess, error) {
	procs, err := winsess.Default().Processes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]HostProcess, 0, len(procs))
	for _, p := range procs {
		path := p.Exe
		protected := false
		// Prefer QUERY_LIMITED; fall back to QUERY_INFORMATION for image path.
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.PID)
		if err != nil {
			h, err = windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, p.PID)
		}
		if err != nil {
			protected = true
		} else {
			if img, err := queryImagePath(h); err == nil && img != "" {
				path = img
			}
			_ = windows.CloseHandle(h)
			if isProcessCritical(p.PID) {
				protected = true
			}
		}
		out = append(out, HostProcess{
			PID:       p.PID,
			SessionID: p.SessionID,
			OwnerSID:  p.OwnerSID,
			Path:      path,
			Protected: protected,
		})
	}
	return out, nil
}

func (osHost) TerminateProcess(_ context.Context, pid uint32) error {
	if pid == 0 {
		return fmt.Errorf("refuse pid 0")
	}
	if uint32(os.Getpid()) == pid {
		return fmt.Errorf("refuse to terminate self")
	}
	if isProcessCritical(pid) {
		return fmt.Errorf("refuse critical process %d", pid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("TerminateProcess(%d): %w", pid, err)
	}
	return nil
}

func (osHost) FileSHA256(path string) (string, error) {
	// AppLocker FileHash Data is not raw content SHA-256; use the same
	// Get-AppLockerFileInformation hash the policy converter expects.
	script := fmt.Sprintf(
		`$ErrorActionPreference='Stop'; $fi=Get-AppLockerFileInformation -Path %s; foreach($h in @($fi.Hash)){ $d=[string]$h.HashData; if($d){ Write-Output $d; break } }`,
		powershellQuote(path),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := runHiddenPowerShell(ctx, script)
	if err != nil {
		return "", err
	}
	hash := strings.TrimSpace(out)
	if hash == "" {
		return "", fmt.Errorf("no AppLocker SHA256 for %s", path)
	}
	if idx := strings.IndexAny(hash, "\r\n"); idx >= 0 {
		hash = strings.TrimSpace(hash[:idx])
	}
	if !strings.HasPrefix(strings.ToLower(hash), "0x") {
		hash = "0x" + hash
	}
	return hash, nil
}

func (osHost) FilePublisher(path string) (string, error) {
	script := fmt.Sprintf(
		`$ErrorActionPreference='SilentlyContinue'; $s=Get-AuthenticodeSignature -FilePath %s; if($s -and $s.SignerCertificate){ $s.SignerCertificate.Subject }`,
		powershellQuote(path),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := runHiddenPowerShell(ctx, script)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (osHost) FileIdent(path string) (FileIdent, error) {
	st, err := os.Stat(path) // #nosec G304 -- process image path
	if err != nil {
		return FileIdent{}, err
	}
	return FileIdent{Size: st.Size(), ModTime: st.ModTime()}, nil
}

func (osHost) NotifySession(ctx context.Context, sessionID uint32, title, body string) error {
	if sessionID == 0 {
		return fmt.Errorf("refuse notify session 0")
	}
	tok, err := winsess.QueryUserToken(sessionID)
	if err != nil {
		return err
	}
	defer windows.Token(tok).Close()

	ps := fmt.Sprintf(`
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Information
$n.BalloonTipTitle = %s
$n.BalloonTipText = %s
$n.Visible = $true
$n.ShowBalloonTip(10000)
Start-Sleep -Seconds 8
$n.Dispose()
`, powershellQuote(title), powershellQuote(body))

	powershell := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	args := []string{powershell, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps}
	child, err := winsess.CreateProcessAsUser(tok, powershell, args, sessionID)
	if err != nil {
		return err
	}
	defer child.Close()
	waitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_ = child.Wait(waitCtx)
	e2eRecordNotify(sessionID, title, body)
	return nil
}

func queryImagePath(h windows.Handle) (string, error) {
	var buf [32768]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

var (
	modKernel32Crit       = windows.NewLazySystemDLL("kernel32.dll")
	procIsProcessCritical = modKernel32Crit.NewProc("IsProcessCritical")
)

func isProcessCritical(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	var critical int32
	r1, _, _ := procIsProcessCritical.Call(uintptr(h), uintptr(unsafe.Pointer(&critical)))
	if r1 == 0 {
		return false
	}
	return critical != 0
}
