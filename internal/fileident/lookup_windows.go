//go:build windows

package fileident

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const platformLookupTimeout = 30 * time.Second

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
//
// Get-AppLockerFileInformation exposes HashData as a byte[]; casting that
// array with [string] yields Unicode garbage (or empty), which then fails
// ParseAppLockerHash and produced empty fg.sample sha256 on real Windows
// (#145). Prefer HashDataString when present; otherwise hex-encode HashData.
func (Platform) FileSHA256(ctx context.Context, path string) (string, error) {
	script := fmt.Sprintf(
		`$ErrorActionPreference='Stop'; $fi=Get-AppLockerFileInformation -Path %s; foreach($h in @($fi.Hash)){ if($null -eq $h){ continue }; $d=$null; $p=$h.PSObject.Properties['HashDataString']; if($p -and $p.Value){ $d=[string]$p.Value } elseif($h.HashData -is [byte[]] -and $h.HashData.Length -gt 0){ $d='0x'+[System.BitConverter]::ToString($h.HashData).Replace('-','') }; if($d){ Write-Output $d; break } }`,
		powershellQuote(path),
	)
	ctx, cancel := withLookupTimeout(ctx)
	defer cancel()
	out, err := runHiddenPowerShell(ctx, script)
	if err != nil {
		return "", err
	}
	hash, err := ParseAppLockerHash(out)
	if err != nil {
		return "", fmt.Errorf("no AppLocker SHA256 for %s: %w", path, err)
	}
	return hash, nil
}

// FilePublisher returns Authenticode SignerCertificate.Subject, or "".
func (Platform) FilePublisher(ctx context.Context, path string) (string, error) {
	script := fmt.Sprintf(
		`$ErrorActionPreference='SilentlyContinue'; try { $s=Get-AuthenticodeSignature -FilePath %s; if($s -and $s.SignerCertificate -and $s.SignerCertificate.Subject){ [string]$s.SignerCertificate.Subject } } catch {}; exit 0`,
		powershellQuote(path),
	)
	ctx, cancel := withLookupTimeout(ctx)
	defer cancel()
	out, err := runHiddenPowerShell(ctx, script)
	if err != nil {
		return "", err
	}
	return ParsePublisherSubject(out), nil
}

// Default returns the platform Lookup.
func Default() Lookup { return Platform{} }

func powershellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func withLookupTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, platformLookupTimeout)
}

func runHiddenPowerShell(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return stdout.String(), fmt.Errorf("%w: %s", err, msg)
		}
		return stdout.String(), err
	}
	return stdout.String(), nil
}
