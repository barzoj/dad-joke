//go:build e2e

package e2e_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// TestVersionInfoResource asserts the Windows VERSIONINFO resource embedded in
// the CI-built dad-joke.exe (Issue #39). FileDescription / ProductName /
// CompanyName / LegalCopyright / OriginalFilename are non-empty project
// constants; FileVersion and ProductVersion match DAD_JOKE_EXPECT_VERSION.
func TestVersionInfoResource(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("VERSIONINFO is a Windows PE resource")
	}

	bin := os.Getenv("DAD_JOKE_BIN")
	if bin == "" {
		t.Fatal("DAD_JOKE_BIN is required (path to dad-joke.exe)")
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatalf("abs bin: %v", err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("binary not found at %s: %v", bin, err)
	}

	wantVersion := os.Getenv("DAD_JOKE_EXPECT_VERSION")
	if wantVersion == "" {
		wantVersion = "0.0.1-dev"
	}

	modRoot := moduleRoot(t)
	script := filepath.Join(modRoot, "scripts", "verify-versioninfo.ps1")
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-File", script,
		"-Exe", bin, "-Version", wantVersion)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify-versioninfo.ps1 failed: %v\n%s", err, out)
	}
	t.Log(string(out))
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	modRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(modRoot, "go.mod")); err != nil {
		modRoot, err = filepath.Abs(".")
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(modRoot, "go.mod")); err != nil {
		t.Fatalf("go.mod not found from %s: %v", modRoot, err)
	}
	return modRoot
}
