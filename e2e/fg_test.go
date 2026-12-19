//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/internal/fileident"
	"github.com/barzoj/dad-joke/internal/ipc"
	"github.com/barzoj/dad-joke/internal/store"
)

const fgWinExe = "e2efgwin.exe"

type fgWin struct {
	pid       int
	titleFile string
	quitFile  string
}

// TestT23_ForegroundSampler covers Issue #46 Windows E2E acceptance
// (foreground app + title sampling and session attribution), Issue #133
// (test-owned window instead of Notepad), and Issue #145 (AppLocker
// FileHash sha256 must be non-empty when path names an existing executable).
//
// Hosted CI runs this test. On Windows 11 Pro:
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestT23_ForegroundSampler'
func TestT23_ForegroundSampler(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(os.TempDir(), "dadjoke-ipc-cmd"))
	})

	mock := startMockFactsAPI(t)
	token := agentToken("e2e-fg-token-" + randomSuffix(8))

	pinNoSelfUpdate(t)
	out, err := runAdmin(t, bin,
		"install",
		"--token", token,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "2",
		"--sample-interval", "15",
	)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	waitServiceState(t, "Running", 60*time.Second)
	requireInteractiveSession(t)

	pid := waitSessionAgent(t, 45*time.Second)
	status := waitIPCConnected(t, 45*time.Second)
	sessionID := firstConnectedSession(t, status)

	longTitle := strings.Repeat("あ", 200) + strings.Repeat("😀", 50) + strings.Repeat("x", 50)
	if utf8.RuneCountInString(longTitle) < 300 {
		t.Fatalf("fixture title runes=%d", utf8.RuneCountInString(longTitle))
	}
	win := launchFgWindow(t, longTitle)

	mock.clearHits()
	sample := waitForFgSample(t, mock, func(f fgFact) bool {
		return isFgWinFact(f, win.pid)
	}, 45*time.Second)
	assertFgIdentityEnriched(t, sample, win.pid)

	if utf8.RuneCountInString(sample.Title) > store.FactTitleMaxLen {
		t.Fatalf("title runes=%d", utf8.RuneCountInString(sample.Title))
	}
	if utf8.RuneCountInString(sample.Title) != store.FactTitleMaxLen {
		// Title may be truncated; must be exactly 256 when source was ≥256.
		t.Fatalf("title runes=%d want %d (%q)", utf8.RuneCountInString(sample.Title), store.FactTitleMaxLen, sample.Title)
	}
	wantPrefix := string([]rune(longTitle)[:32])
	if !strings.HasPrefix(sample.Title, wantPrefix) {
		t.Fatalf("title prefix=%q want prefix %q (%q)", sample.Title, wantPrefix, sample.Title)
	}
	if sample.IdleS < 0 {
		t.Fatalf("idle_s=%d", sample.IdleS)
	}
	if sample.SessionID == "" {
		t.Fatal("missing session_id")
	}
	if sample.UserSID == "" {
		t.Fatal("missing user_sid")
	}

	// Title change while sampling: next fg.sample for this window must land
	// on the new title with the same session attribution.
	changedTitle := "e2e-fg-title-changed"
	setFgWindowTitle(t, win, changedTitle)
	restoreFgWindow(t, win, changedTitle)
	mock.clearHits()
	changed := waitForFgSample(t, mock, func(f fgFact) bool {
		return isFgWinFact(f, win.pid) && f.Title == changedTitle
	}, 45*time.Second)
	assertFgIdentityEnriched(t, changed, win.pid)
	if changed.Title != changedTitle {
		t.Fatalf("title after change=%q want %q", changed.Title, changedTitle)
	}
	if changed.SessionID == "" {
		t.Fatal("missing session_id after title change")
	}
	if changed.UserSID == "" {
		t.Fatal("missing user_sid after title change")
	}
	if changed.SessionID != sample.SessionID {
		t.Fatalf("session_id after title change=%q want %q", changed.SessionID, sample.SessionID)
	}
	if changed.UserSID != sample.UserSID {
		t.Fatalf("user_sid after title change=%q want %q", changed.UserSID, sample.UserSID)
	}

	// No-foreground: minimise the helper; never see a fresh helper sample after
	// it is no longer foreground (empty or other exe is fine).
	minimizePID(t, win.pid)
	time.Sleep(2 * time.Second)
	mock.clearHits()
	// Wait slightly more than one sample interval; helper must not reappear.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, f := range collectFgFacts(mock) {
			if isFgWinFact(f, win.pid) {
				t.Fatalf("stale helper fg.sample after minimise: %+v", f)
			}
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Kill session agent → gap with no fg.sample; then resume.
	mustPowershell(t, fmt.Sprintf(`Stop-Process -Id %d -Force`, pid))
	waitIPCStat(t, func(s ipcStatus) bool { return !anyConnected(s) }, 20*time.Second, "disconnected after kill")
	// Drain any in-flight uploads from samples already queued before the kill.
	time.Sleep(3 * time.Second)
	mock.clearHits()
	gapUntil := time.Now().Add(12 * time.Second)
	for time.Now().Before(gapUntil) {
		for _, f := range collectFgFacts(mock) {
			t.Fatalf("fg.sample during agent gap: %+v", f)
		}
		time.Sleep(300 * time.Millisecond)
	}
	_ = waitSessionAgentNot(t, pid, 45*time.Second)
	waitIPCConnected(t, 45*time.Second)

	// Spoof: wrong PID cannot inject fg.sample (refused before frames).
	refusedBefore := readIPCStatus(t).Stats.RefusedClient
	setHoldReconnect(t, true)
	t.Cleanup(func() { setHoldReconnect(t, false) })
	writeIPCControl(t, map[string]any{"action": "drop"})
	waitIPCStat(t, func(s ipcStatus) bool { return !anyConnected(s) }, 15*time.Second, "disconnected before spoof")
	spoofHello(t, ipc.PipeName(sessionID), sessionID, uint32(pid+100000))
	waitIPCStat(t, func(s ipcStatus) bool {
		return s.Stats.RefusedClient > refusedBefore
	}, 15*time.Second, "refused_client")
	setHoldReconnect(t, false)
	waitIPCConnected(t, 45*time.Second)

	// idle_s raw: wait ≥5s without input, then synthetic input.
	// Next sample may land up to one interval (~15s) after SendInput, so
	// "small" means strictly below the sample interval (not <5).
	restoreFgWindow(t, win, "idle-check")
	time.Sleep(6 * time.Second)
	mock.clearHits()
	idleSample := waitForFgSample(t, mock, func(f fgFact) bool {
		return isFgWinFact(f, win.pid) && f.IdleS >= 5
	}, 45*time.Second)
	assertFgIdentityEnriched(t, idleSample, win.pid)
	if idleSample.IdleS < 5 {
		t.Fatalf("idle_s=%d want ≥5", idleSample.IdleS)
	}
	restoreFgWindow(t, win, "idle-check")
	sendSyntheticInput(t)
	mock.clearHits()
	// Hosted runners sometimes miss a single SendInput; re-nudge while waiting.
	afterDeadline := time.Now().Add(45 * time.Second)
	var after fgFact
	foundAfter := false
	for time.Now().Before(afterDeadline) {
		for _, f := range collectFgFacts(mock) {
			if isFgWinFact(f, win.pid) && f.IdleS < 15 {
				after = f
				foundAfter = true
				break
			}
		}
		if foundAfter {
			break
		}
		restoreFgWindow(t, win, "idle-check")
		sendSyntheticInput(t)
		time.Sleep(time.Second)
	}
	if !foundAfter {
		facts := collectFgFacts(mock)
		t.Fatalf("timed out waiting for fg.sample after input; hits=%d fg=%d facts=%+v", len(mock.Hits()), len(facts), facts)
	}
	if after.IdleS >= idleSample.IdleS {
		t.Fatalf("idle_s after input=%d; before=%d (want decrease)", after.IdleS, idleSample.IdleS)
	}

	// Window closed while sampling: next fg.sample must not attribute the
	// closed helper (empty or another exe). Session attribution still lands.
	closeFgWindow(t, win)
	time.Sleep(2 * time.Second)
	mock.clearHits()
	landed := waitForFgSample(t, mock, func(f fgFact) bool {
		return f.PID != win.pid
	}, 45*time.Second)
	if isFgWinFact(landed, win.pid) {
		t.Fatalf("closed window still sampled: %+v", landed)
	}
	if landed.SessionID == "" {
		t.Fatal("missing session_id after window close")
	}
	if landed.UserSID == "" {
		t.Fatal("missing user_sid after window close")
	}
	if landed.SessionID != sample.SessionID {
		t.Fatalf("session_id after close=%q want %q", landed.SessionID, sample.SessionID)
	}
	if landed.UserSID != sample.UserSID {
		t.Fatalf("user_sid after close=%q want %q", landed.UserSID, sample.UserSID)
	}
	staleUntil := time.Now().Add(5 * time.Second)
	for time.Now().Before(staleUntil) {
		for _, f := range collectFgFacts(mock) {
			if isFgWinFact(f, win.pid) {
				t.Fatalf("stale helper fg.sample after close: %+v", f)
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func isFgWinFact(f fgFact, pid int) bool {
	return strings.EqualFold(f.Exe, fgWinExe) && f.PID == pid
}

type fgFact struct {
	Exe       string
	Path      string
	Publisher string
	Sha256    string
	PID       int
	Title     string
	IdleS     int
	SessionID string
	UserSID   string
	DurS      int
}

// assertFgIdentityEnriched fails when an existing foreground executable is
// sampled without AppLocker FileHash Data (regression for #145).
func assertFgIdentityEnriched(t *testing.T, f fgFact, pid int) {
	t.Helper()
	if !isFgWinFact(f, pid) {
		t.Fatalf("not helper fg.sample: %+v", f)
	}
	if strings.TrimSpace(f.Path) == "" {
		t.Fatalf("path empty on existing foreground exe: %+v", f)
	}
	if _, err := os.Stat(f.Path); err != nil {
		t.Fatalf("sampled path %q missing: %v", f.Path, err)
	}
	// e2efgwin is unsigned (go build); publisher may be empty. sha256 must not.
	if strings.TrimSpace(f.Sha256) == "" {
		t.Fatalf("sha256 empty on existing foreground exe (path=%q publisher=%q): %+v", f.Path, f.Publisher, f)
	}
	if !fileident.ValidAppLockerHash(f.Sha256) {
		t.Fatalf("sha256 %q is not AppLocker FileHash Data: %+v", f.Sha256, f)
	}
}

func collectFgFacts(mock *mockFactsAPI) []fgFact {
	var out []fgFact
	for _, h := range mock.Hits() {
		var body struct {
			Facts []struct {
				Kind    string `json:"kind"`
				DurS    int    `json:"dur_s"`
				UserSID string `json:"user_sid"`
				Data    struct {
					Exe       string `json:"exe"`
					Path      string `json:"path"`
					Publisher string `json:"publisher"`
					Sha256    string `json:"sha256"`
					PID       int    `json:"pid"`
					Title     string `json:"title"`
					IdleS     int    `json:"idle_s"`
					SessionID string `json:"session_id"`
				} `json:"data"`
			} `json:"facts"`
		}
		if err := json.Unmarshal([]byte(h.Body), &body); err != nil {
			continue
		}
		for _, f := range body.Facts {
			if f.Kind != "fg.sample" {
				continue
			}
			out = append(out, fgFact{
				Exe: f.Data.Exe, Path: f.Data.Path,
				Publisher: f.Data.Publisher, Sha256: f.Data.Sha256,
				PID: f.Data.PID, Title: f.Data.Title, IdleS: f.Data.IdleS,
				SessionID: f.Data.SessionID, UserSID: f.UserSID, DurS: f.DurS,
			})
		}
	}
	return out
}

func waitForFgSample(t *testing.T, mock *mockFactsAPI, match func(fgFact) bool, timeout time.Duration) fgFact {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, f := range collectFgFacts(mock) {
			if match(f) {
				return f
			}
		}
		if time.Now().After(deadline) {
			facts := collectFgFacts(mock)
			t.Fatalf("timed out waiting for fg.sample; hits=%d fg=%d facts=%+v", len(mock.Hits()), len(facts), facts)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func e2eRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(wd) == "e2e" {
		root := filepath.Dir(wd)
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			return root
		}
	}
	if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
		return wd
	}
	t.Fatalf("repo root from cwd %s", wd)
	return ""
}

func buildFgWin(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), fgWinExe)
	cmd := exec.Command("go", "build", "-ldflags", "-H=windowsgui", "-o", out, "./e2e/fgwin")
	cmd.Dir = e2eRepoRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build e2e/fgwin: %v\n%s", err, raw)
	}
	return out
}

func launchFgWindow(t *testing.T, title string) fgWin {
	t.Helper()
	dir := t.TempDir()
	win := fgWin{
		titleFile: filepath.Join(dir, "title.txt"),
		quitFile:  filepath.Join(dir, "quit"),
	}
	setFgWindowTitle(t, win, title)
	exe := buildFgWin(t)
	cmd := exec.Command(exe, win.titleFile, win.quitFile)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start e2efgwin: %v", err)
	}
	win.pid = cmd.Process.Pid
	t.Cleanup(func() {
		_ = os.WriteFile(win.quitFile, []byte("1"), 0o600)
		time.Sleep(200 * time.Millisecond)
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	waitFgWinReady(t, win)
	showFgWindow(t, win.pid)
	return win
}

func waitFgWinReady(t *testing.T, win fgWin) {
	t.Helper()
	readyPath := win.titleFile + ".ready"
	errPath := win.titleFile + ".err"
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(errPath); err == nil && len(b) > 0 {
			t.Fatalf("e2efgwin failed: %s", b)
		}
		if _, err := os.Stat(readyPath); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	extra := ""
	if b, err := os.ReadFile(errPath); err == nil {
		extra = string(b)
	}
	t.Fatalf("e2efgwin window not ready; err=%q", extra)
}

func setFgWindowTitle(t *testing.T, win fgWin, title string) {
	t.Helper()
	// Overwrite in place. Remove+Rename races the helper's ReadFile on Windows
	// (delete fails while the path is open, then Rename cannot replace).
	if err := os.WriteFile(win.titleFile, []byte(title), 0o600); err != nil {
		t.Fatal(err)
	}
}

func showFgWindow(t *testing.T, pid int) {
	t.Helper()
	mustPowershell(t, fmt.Sprintf(`
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class FgShow {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
"@
$p = Get-Process -Id %d
$h = $p.MainWindowHandle
if ($h -eq [IntPtr]::Zero) { Start-Sleep -Milliseconds 400; $p.Refresh(); $h = $p.MainWindowHandle }
[void][FgShow]::ShowWindow($h, 9) # SW_RESTORE
[void][FgShow]::SetForegroundWindow($h)
`, pid))
}

func restoreFgWindow(t *testing.T, win fgWin, title string) {
	t.Helper()
	setFgWindowTitle(t, win, title)
	showFgWindow(t, win.pid)
}

func closeFgWindow(t *testing.T, win fgWin) {
	t.Helper()
	if err := os.WriteFile(win.quitFile, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		alive := mustPowershell(t, fmt.Sprintf(`if (Get-Process -Id %d -ErrorAction SilentlyContinue) { '1' } else { '0' }`, win.pid))
		if strings.TrimSpace(alive) == "0" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = exec.Command("taskkill", "/PID", fmt.Sprintf("%d", win.pid), "/F").Run()
}

func minimizePID(t *testing.T, pid int) {
	t.Helper()
	mustPowershell(t, fmt.Sprintf(`
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class FgMin {
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
"@
$p = Get-Process -Id %d
[void][FgMin]::ShowWindow($p.MainWindowHandle, 6)
`, pid))
}

func sendSyntheticInput(t *testing.T) {
	t.Helper()
	// Non-zero mouse move + a key up so GetLastInputInfo advances for this session.
	mustPowershell(t, `
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class FgInput {
  [StructLayout(LayoutKind.Sequential)] public struct INPUT {
    public uint type;
    public INPUTUNION u;
  }
  [StructLayout(LayoutKind.Explicit)] public struct INPUTUNION {
    [FieldOffset(0)] public MOUSEINPUT mi;
    [FieldOffset(0)] public KEYBDINPUT ki;
  }
  [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT {
    public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo;
  }
  [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT {
    public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo;
  }
  [DllImport("user32.dll", SetLastError=true)] public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
}
"@
$mouse = New-Object FgInput+INPUT
$mouse.type = 0
$mouse.u.mi.dx = 1
$mouse.u.mi.dy = 1
$mouse.u.mi.dwFlags = 1 # MOUSEEVENTF_MOVE
$key = New-Object FgInput+INPUT
$key.type = 1
$key.u.ki.wVk = 0x11 # VK_CONTROL
$key.u.ki.dwFlags = 2 # KEYEVENTF_KEYUP
$size = [System.Runtime.InteropServices.Marshal]::SizeOf([type][FgInput+INPUT])
$n = [FgInput]::SendInput(2, @($mouse, $key), $size)
if ($n -lt 1) { throw "SendInput failed" }
`)
}
