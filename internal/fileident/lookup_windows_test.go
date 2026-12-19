//go:build windows

package fileident_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/fileident"
)

var appLockerXMLHashRE = regexp.MustCompile(`(?i)Data="(0x)?([0-9a-f]{64})"`)

func TestPlatform_FileSHA256_MatchesNewAppLockerPolicy(t *testing.T) {
	windir := os.Getenv("WINDIR")
	if windir == "" {
		windir = `C:\Windows`
	}
	path := filepath.Join(windir, "System32", "notepad.exe")
	if _, err := os.Stat(path); err != nil {
		t.Skip("notepad.exe missing:", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	got, err := fileident.Platform{}.FileSHA256(ctx, path)
	if err != nil {
		t.Fatalf("FileSHA256(%s): %v", path, err)
	}
	if !fileident.ValidAppLockerHash(got) {
		t.Fatalf("invalid AppLocker hash %q", got)
	}
	if got == "" {
		t.Fatal("sha256 must not be empty for an existing System32 PE")
	}

	want := appLockerHashViaNewPolicy(t, path)
	g := strings.ToLower(strings.TrimPrefix(got, "0x"))
	w := strings.ToLower(strings.TrimPrefix(want, "0x"))
	if g != w {
		t.Fatalf("FileSHA256=%q New-AppLockerPolicy Data=%q", got, want)
	}

	pub, err := fileident.Platform{}.FilePublisher(ctx, path)
	if err != nil {
		t.Fatalf("FilePublisher: %v", err)
	}
	// Publisher may be empty on unsigned/catalog-only SKUs; a lookup error must not occur.
	_ = pub
}

func TestPlatform_FileSHA256_MissingAndNonPE(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	missing := filepath.Join(t.TempDir(), "gone.exe")
	if _, err := (fileident.Platform{}).FileSHA256(ctx, missing); err == nil {
		t.Fatal("missing path must error")
	}

	nonPE := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(nonPE, []byte("not a pe"), 0o600); err != nil {
		t.Fatal(err)
	}
	// AppLocker may hash non-PE files on some SKUs, or refuse them. Either
	// outcome is acceptable; a successful result must still be FileHash Data.
	if hash, err := (fileident.Platform{}).FileSHA256(ctx, nonPE); err == nil {
		if !fileident.ValidAppLockerHash(hash) {
			t.Fatalf("non-PE hash %q is not AppLocker FileHash Data", hash)
		}
	}
}

func TestPlatform_FileSHA256_UserWritableExe(t *testing.T) {
	// Unsigned PE copied under Temp must still produce AppLocker FileHash Data
	// (publisher may be empty; sha256 must not).
	windir := os.Getenv("WINDIR")
	if windir == "" {
		windir = `C:\Windows`
	}
	src := filepath.Join(windir, "System32", "cmd.exe")
	if _, err := os.Stat(src); err != nil {
		t.Skip("cmd.exe missing:", err)
	}
	dst := filepath.Join(t.TempDir(), "user-cmd.exe")
	in, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, in, 0o700); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	got, err := fileident.Platform{}.FileSHA256(ctx, dst)
	if err != nil {
		t.Fatalf("FileSHA256 user-writable: %v", err)
	}
	if !fileident.ValidAppLockerHash(got) || got == "" {
		t.Fatalf("user-writable sha256=%q", got)
	}
}

func appLockerHashViaNewPolicy(t *testing.T, exe string) string {
	t.Helper()
	script := `
$ErrorActionPreference='Stop'
$fi = Get-AppLockerFileInformation -Path '` + strings.ReplaceAll(exe, "'", "''") + `'
$pol = New-AppLockerPolicy -FileInformation $fi -RuleType Hash -User Everyone -RuleNamePrefix 'DadJokeFileIdent'
$x = [xml]$pol.ToXml()
$rule = $x.AppLockerPolicy.RuleCollection.FileHashRule
if (-not $rule) { throw 'no FileHashRule' }
Write-Output $rule.OuterXml
`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("New-AppLockerPolicy: %v\n%s", err, out)
	}
	m := appLockerXMLHashRE.FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("no FileHash Data in XML: %q", truncate(string(out), 300))
	}
	return m[2]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
