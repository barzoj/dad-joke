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

	"github.com/barzoj/dad-joke/internal/ipc"
	"github.com/barzoj/dad-joke/internal/store"
)

// TestT23_ForegroundSampler covers Issue #46 Windows E2E acceptance.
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
	notePID := launchNotepadForeground(t, longTitle)
	t.Cleanup(func() {
		_ = exec.Command("taskkill", "/PID", fmt.Sprintf("%d", notePID), "/F").Run()
	})

	mock.clearHits()
	sample := waitForFgSample(t, mock, func(f fgFact) bool {
		return strings.EqualFold(f.Exe, "notepad.exe") && f.PID == notePID
	}, 45*time.Second)

	if utf8.RuneCountInString(sample.Title) > store.FactTitleMaxLen {
		t.Fatalf("title runes=%d", utf8.RuneCountInString(sample.Title))
	}
	if utf8.RuneCountInString(sample.Title) != store.FactTitleMaxLen {
		// Title may be truncated; must be exactly 256 when source was ≥256.
		t.Fatalf("title runes=%d want %d (%q)", utf8.RuneCountInString(sample.Title), store.FactTitleMaxLen, sample.Title)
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

	// No-foreground: minimise notepad; never see a fresh notepad sample after
	// it is no longer foreground (empty or other exe is fine).
	minimizePID(t, notePID)
	time.Sleep(2 * time.Second)
	mock.clearHits()
	// Wait slightly more than one sample interval; notepad must not reappear.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, f := range collectFgFacts(mock) {
			if strings.EqualFold(f.Exe, "notepad.exe") && f.PID == notePID {
				t.Fatalf("stale notepad fg.sample after minimise: %+v", f)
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
	restoreNotepadForeground(t, notePID, "idle-check")
	time.Sleep(6 * time.Second)
	mock.clearHits()
	idleSample := waitForFgSample(t, mock, func(f fgFact) bool {
		return strings.EqualFold(f.Exe, "notepad.exe") && f.PID == notePID && f.IdleS >= 5
	}, 45*time.Second)
	if idleSample.IdleS < 5 {
		t.Fatalf("idle_s=%d want ≥5", idleSample.IdleS)
	}
	restoreNotepadForeground(t, notePID, "idle-check")
	sendSyntheticInput(t)
	mock.clearHits()
	// Hosted runners sometimes miss a single SendInput; re-nudge while waiting.
	afterDeadline := time.Now().Add(45 * time.Second)
	var after fgFact
	foundAfter := false
	for time.Now().Before(afterDeadline) {
		for _, f := range collectFgFacts(mock) {
			if strings.EqualFold(f.Exe, "notepad.exe") && f.PID == notePID && f.IdleS < 15 {
				after = f
				foundAfter = true
				break
			}
		}
		if foundAfter {
			break
		}
		restoreNotepadForeground(t, notePID, "idle-check")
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
}

type fgFact struct {
	Exe       string
	Path      string
	PID       int
	Title     string
	IdleS     int
	SessionID string
	UserSID   string
	DurS      int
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
				Exe: f.Data.Exe, Path: f.Data.Path, PID: f.Data.PID,
				Title: f.Data.Title, IdleS: f.Data.IdleS,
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

func launchNotepadForeground(t *testing.T, title string) int {
	t.Helper()
	// Escape for PowerShell single-quoted string.
	esc := strings.ReplaceAll(title, "'", "''")
	script := fmt.Sprintf(`
$p = Start-Process -FilePath "$env:WINDIR\System32\notepad.exe" -PassThru
Start-Sleep -Milliseconds 800
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class FgWin {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool SetWindowText(IntPtr hWnd, string text);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
"@
$h = $p.MainWindowHandle
if ($h -eq [IntPtr]::Zero) { Start-Sleep -Milliseconds 800; $p.Refresh(); $h = $p.MainWindowHandle }
[void][FgWin]::ShowWindow($h, 5)
[void][FgWin]::SetForegroundWindow($h)
$title = '%s'
$ok = $false
for ($i = 0; $i -lt 10; $i++) {
  [void][FgWin]::SetWindowText($h, $title)
  Start-Sleep -Milliseconds 200
  $p.Refresh(); $h = $p.MainWindowHandle
  $sb = New-Object System.Text.StringBuilder 1024
  [void][FgWin]::GetWindowText($h, $sb, $sb.Capacity)
  if ($sb.ToString() -eq $title) { $ok = $true; break }
}
if (-not $ok) { throw ("SetWindowText failed; got='" + $sb.ToString() + "'") }
Write-Output $p.Id
`, esc)
	out := mustPowershell(t, script)
	var pid int
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, err := fmt.Sscanf(line, "%d", &pid); err == nil && pid > 0 {
			return pid
		}
	}
	t.Fatalf("notepad pid from: %q", out)
	return 0
}

func restoreNotepadForeground(t *testing.T, pid int, title string) {
	t.Helper()
	esc := strings.ReplaceAll(title, "'", "''")
	mustPowershell(t, fmt.Sprintf(`
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class FgWin2 {
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool SetWindowText(IntPtr hWnd, string text);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
"@
$p = Get-Process -Id %d
$h = $p.MainWindowHandle
[void][FgWin2]::ShowWindow($h, 5)
[void][FgWin2]::SetForegroundWindow($h)
[void][FgWin2]::SetWindowText($h, '%s')
`, pid, esc))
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
