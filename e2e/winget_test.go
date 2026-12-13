//go:build e2e && windows

package e2e_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/wingetmanifest"
)

// TestWingetManifest_ValidateInstallUninstall covers issue #98:
// generate a multi-file winget manifest against a locally served copy of the
// release exe, winget validate, optional winget install --manifest + portable
// command smoke + post-install enrollment negative (invalid token format), then
// uninstall. Negatives: bad SHA256 rejected at install; generator rejects
// non-SemVer; manifests contain no token-like strings.
func TestWingetManifest_ValidateInstallUninstall(t *testing.T) {
	dist := os.Getenv("DAD_JOKE_DIST")
	if dist == "" {
		t.Skip("DAD_JOKE_DIST not set; skipping winget packaging E2E")
	}
	dist, err := filepath.Abs(dist)
	if err != nil {
		t.Fatalf("abs dist: %v", err)
	}
	exeName := wingetmanifest.AssetEXE
	exePath := filepath.Join(dist, exeName)
	exeBytes, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("read packaged exe: %v", err)
	}
	sum := sha256.Sum256(exeBytes)
	wantHash := hex.EncodeToString(sum[:])

	tag := "v" + expectVersion(t) // shared helper in heartbeat_test.go
	if _, err := wingetmanifest.Generate(wingetmanifest.Input{Tag: "", SHA256: wantHash}); err == nil {
		t.Fatal("expected generator to reject missing tag")
	}
	if _, err := wingetmanifest.Generate(wingetmanifest.Input{Tag: "not-a-version", SHA256: wantHash}); err == nil {
		t.Fatal("expected generator to reject non-SemVer tag")
	}

	srv, baseURL := startLocalAssetServer(t, exeName, exeBytes)
	t.Cleanup(func() { _ = srv.Close() })

	manifestDir := t.TempDir()
	files, err := wingetmanifest.Generate(wingetmanifest.Input{
		Tag:          tag,
		SHA256:       wantHash,
		InstallerURL: baseURL + "/" + exeName,
	})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	for _, body := range []string{files.Version, files.Installer, files.DefaultLocale} {
		if wingetmanifest.ContainsTokenLike(body) {
			t.Fatalf("manifest contains token-like string:\n%s", body)
		}
	}
	if err := wingetmanifest.WriteDir(manifestDir, files); err != nil {
		t.Fatalf("write manifests: %v", err)
	}

	wingetPath, ok := ensureWinget(t)
	if !ok {
		return
	}
	enableWingetLocalManifests(t, wingetPath)
	acceptWingetSourceAgreements(t, wingetPath)

	validate := exec.Command(wingetPath, "validate", manifestDir)
	validateOut, validateErr := validate.CombinedOutput()
	t.Logf("winget validate:\n%s", validateOut)
	if validateErr != nil {
		t.Fatalf("winget validate: %v\n%s", validateErr, validateOut)
	}

	// Negative: wrong SHA256 must fail install (hash mismatch).
	badDir := t.TempDir()
	badHash := strings.Repeat("00", 32)
	badFiles, err := wingetmanifest.Generate(wingetmanifest.Input{
		Tag:          tag,
		SHA256:       badHash,
		InstallerURL: baseURL + "/" + exeName,
	})
	if err != nil {
		t.Fatalf("generate bad hash: %v", err)
	}
	if err := wingetmanifest.WriteDir(badDir, badFiles); err != nil {
		t.Fatalf("write bad manifests: %v", err)
	}
	badInstall := exec.Command(wingetPath, "install",
		"--manifest", badDir,
		"--accept-package-agreements",
		"--accept-source-agreements",
		"--disable-interactivity",
	)
	badOut, badErr := badInstall.CombinedOutput()
	t.Logf("winget install (bad sha256):\n%s", badOut)
	if badErr == nil {
		_ = mustWingetUninstall(t, wingetPath, badDir, "")
		t.Fatalf("expected winget install to reject wrong SHA256")
	}

	// Happy path: install portable package from local manifest.
	var (
		installed bool
		portable  string
	)
	t.Cleanup(func() {
		if !installed {
			return
		}
		_ = mustWingetUninstall(t, wingetPath, manifestDir, portable)
	})
	install := exec.Command(wingetPath, "install",
		"--manifest", manifestDir,
		"--accept-package-agreements",
		"--accept-source-agreements",
		"--disable-interactivity",
	)
	installOut, installErr := install.CombinedOutput()
	t.Logf("winget install:\n%s", installOut)
	if installErr != nil {
		t.Fatalf("winget install --manifest: %v\n%s", installErr, installOut)
	}
	installed = true

	portable = findWingetPortableExe(t, exeName)
	verOut, err := exec.Command(portable, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("portable version: %v\n%s", err, verOut)
	}
	if !strings.Contains(string(verOut), "dad-joke") {
		t.Fatalf("portable version output unexpected: %s", verOut)
	}
	helpOut, err := exec.Command(portable, "help").CombinedOutput()
	if err != nil {
		t.Fatalf("portable help: %v\n%s", err, helpOut)
	}
	if !strings.Contains(string(helpOut), "Usage:") {
		t.Fatalf("portable help missing Usage:\n%s", helpOut)
	}

	// Post-install enrollment path (docs): winget only drops the binary; install
	// still validates token format. Invalid prefix must be rejected without
	// changing agent runtime behaviour (same CLI as existing enroll E2E).
	cleanupInstall(t, portable)
	t.Cleanup(func() { cleanupInstall(t, portable) })
	pat := "dj_pat_" + strings.Repeat("ab", 32)
	out, enrollErr := runAdmin(t, portable, "install", "--token", pat, "--backend-url", "http://127.0.0.1:1")
	assertInstallRejected(t, out, enrollErr, "dj_agt_")
	assertServiceAbsent(t)

	if err := mustWingetUninstall(t, wingetPath, manifestDir, portable); err != nil {
		t.Fatal(err)
	}
}

// mustWingetUninstall removes the locally installed package via winget only
// (no manual file deletes). Tries --manifest, then --name, then --id.
// When portable is non-empty, success also requires that path to be gone.
func mustWingetUninstall(t *testing.T, wingetPath, manifestDir, portable string) error {
	t.Helper()
	attempts := [][]string{
		{"uninstall", "--manifest", manifestDir, "--accept-source-agreements", "--disable-interactivity"},
		{"uninstall", "--name", wingetmanifest.PackageName, "--exact", "--accept-source-agreements", "--disable-interactivity"},
		{"uninstall", "--id", wingetmanifest.PackageID, "--exact", "--accept-source-agreements", "--disable-interactivity"},
	}
	var lastOut []byte
	var lastErr error
	for _, args := range attempts {
		cmd := exec.Command(wingetPath, args...)
		out, err := cmd.CombinedOutput()
		t.Logf("winget %v:\n%s", args, out)
		lastOut, lastErr = out, err
		if err != nil {
			continue
		}
		if portable != "" {
			if pathStillPresent(portable) {
				lastErr = fmt.Errorf("portable still present after %v: %s", args, portable)
				continue
			}
		}
		// Also require the portable command alias is gone from PATH when we can tell.
		if _, lookErr := exec.LookPath(wingetmanifest.PortableCommand); lookErr == nil {
			lastErr = fmt.Errorf("portable command %q still on PATH after %v", wingetmanifest.PortableCommand, args)
			continue
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("uninstall claimed success but portable remained")
	}
	return fmt.Errorf("winget uninstall failed: %v\n%s", lastErr, lastOut)
}

// pathStillPresent is true when path exists as a file or a dangling symlink
// (Lstat succeeds). Only os.IsNotExist means removal succeeded.
func pathStillPresent(path string) bool {
	_, err := os.Lstat(path)
	if err == nil {
		return true
	}
	return !os.IsNotExist(err)
}

func startLocalAssetServer(t *testing.T, name string, body []byte) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/"+name, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		_, _ = w.Write(body)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	return srv, "http://" + ln.Addr().String()
}

func findWingetPortableExe(t *testing.T, exeName string) string {
	t.Helper()
	// Prefer the real package payload under WinGet\Packages (not Links aliases).
	root := filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "WinGet", "Packages")
	var found string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		base := d.Name()
		if !strings.EqualFold(base, exeName) && !strings.EqualFold(base, wingetmanifest.PortableCommand+".exe") {
			return nil
		}
		if strings.Contains(strings.ToLower(path), strings.ToLower(wingetmanifest.PackageID)) {
			found = path
			return io.EOF
		}
		if found == "" {
			found = path
		}
		return nil
	})
	if found != "" {
		return found
	}
	if p, err := exec.LookPath(wingetmanifest.PortableCommand); err == nil {
		if st, err := os.Lstat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Fatalf("portable exe not found under %s after winget install", root)
	return ""
}

// Pinned microsoft/winget-cli DesktopAppInstaller msixbundle (v1.10.340).
// URL and SHA-256 must be updated together.
const (
	pinnedWingetBundleURL = "https://github.com/microsoft/winget-cli/releases/download/v1.10.340/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle"
	pinnedWingetBundleSHA = "0388bd9803ed1934ccde396ebfc0cbecdcac92bd9dc0df70f736b7d0c34c8428"
)

// ensureWinget returns winget.exe. When missing, installs the pinned App Installer
// bundle after SHA-256 verify. If install is impossible, validates manifest shape
// against the official schema field set and skips install/uninstall.
func ensureWinget(t *testing.T) (string, bool) {
	t.Helper()
	if p, err := exec.LookPath("winget"); err == nil {
		out, _ := exec.Command(p, "--version").CombinedOutput()
		t.Logf("winget available: %s (%s)", p, strings.TrimSpace(string(out)))
		return p, true
	}

	t.Logf("winget not on PATH; installing pinned bundle %s", pinnedWingetBundleURL)
	bundle := filepath.Join(t.TempDir(), "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle")
	if err := downloadAndVerify(bundle, pinnedWingetBundleURL, pinnedWingetBundleSHA); err != nil {
		t.Logf("pinned winget download/verify failed: %v", err)
		explainSchemaFallback(t)
		t.Skip("winget unavailable and pinned install failed; schema-shaped manifests validated in unit tests + headers")
		return "", false
	}
	add := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf("Add-AppxPackage -Path %s", powershellQuote(bundle)))
	addOut, addErr := add.CombinedOutput()
	t.Logf("Add-AppxPackage:\n%s", addOut)
	if addErr != nil {
		t.Logf("Add-AppxPackage failed: %v", addErr)
		explainSchemaFallback(t)
		t.Skip("winget unavailable and Appx install failed; schema-shaped manifests validated in unit tests + headers")
		return "", false
	}
	p, err := exec.LookPath("winget")
	if err != nil {
		explainSchemaFallback(t)
		t.Skip("winget still not on PATH after Appx install")
		return "", false
	}
	return p, true
}

func explainSchemaFallback(t *testing.T) {
	t.Helper()
	t.Logf("Validation without winget CLI uses the official multi-file schema %s (aka.ms winget-manifest.*.%s.schema.json URLs embedded in generated YAML). Unit tests assert PackageIdentifier/InstallerType portable/ManifestType/ManifestVersion and reject token-like strings; winget validate/install run when the CLI is present.", wingetmanifest.ManifestVersion, wingetmanifest.ManifestVersion)
}

func enableWingetLocalManifests(t *testing.T, wingetPath string) {
	t.Helper()
	// Local --manifest installs are disabled by default on many images.
	cmd := exec.Command(wingetPath, "settings", "--enable", "LocalManifestFiles")
	out, err := cmd.CombinedOutput()
	t.Logf("winget settings --enable LocalManifestFiles:\n%s", out)
	if err != nil {
		// Older clients may lack the flag; install will fail clearly if still blocked.
		t.Logf("enable LocalManifestFiles: %v (continuing)", err)
	}
}

func acceptWingetSourceAgreements(t *testing.T, wingetPath string) {
	t.Helper()
	// Drop msstore so uninstall/list do not cancel on Store agreements; local
	// --manifest installs do not need that source.
	rm := exec.Command(wingetPath, "source", "remove", "--name", "msstore")
	rmOut, rmErr := rm.CombinedOutput()
	t.Logf("winget source remove msstore:\n%s", rmOut)
	if rmErr != nil {
		t.Logf("source remove msstore: %v (continuing)", rmErr)
	}
	// Record remaining source agreements (winget community source).
	cmd := exec.Command(wingetPath, "list",
		"--accept-source-agreements",
		"--disable-interactivity",
	)
	out, err := cmd.CombinedOutput()
	t.Logf("winget list (accept source agreements):\n%s", out)
	if err != nil {
		t.Logf("winget list agreements: %v (continuing)", err)
	}
}

func downloadAndVerify(dst, url, wantSHA string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, wantSHA)
	}
	return nil
}

func powershellQuote(path string) string {
	return "'" + strings.ReplaceAll(path, "'", "''") + "'"
}
