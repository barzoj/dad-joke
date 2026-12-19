//go:build windows

package fileident

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Platform is the production Windows Lookup using AppLocker / Authenticode.
type Platform struct{}

// FileIdent implements Lookup.
func (Platform) FileIdent(path string) (Ident, error) {
	st, err := os.Stat(path) // #nosec G304 -- process image path
	if err != nil {
		return Ident{}, err
	}
	return Ident{Size: st.Size(), ModTime: st.ModTime()}, nil
}

// FileSHA256 returns AppLocker FileHash Data (0x + 64 hex), not content SHA-256.
func (Platform) FileSHA256(path string) (string, error) {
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

// FilePublisher returns Authenticode SignerCertificate.Subject, or "".
func (Platform) FilePublisher(path string) (string, error) {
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

// Default returns the platform Lookup.
func Default() Lookup { return Platform{} }

func powershellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func runHiddenPowerShell(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
