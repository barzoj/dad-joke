//go:build e2e && windows

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/bootstrap"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store/memory"
)

const policyDocumentPath = `C:\ProgramData\DadJoke\policy\document.json`

// liveControlPlane is the real HTTP control plane (memory store) used by the
// Pro daily-quota telemetry scenario. Quota stamps come from server evaluation
// of ingested fg.sample facts, not from a mock document.
type liveControlPlane struct {
	base     string
	pat      string
	agentTok string
	cancel   context.CancelFunc
	ln       net.Listener
}

func startLiveControlPlane(t *testing.T) *liveControlPlane {
	t.Helper()
	st := memory.New()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := policycatalog.Seed(ctx, st); err != nil {
		t.Fatalf("seed catalog: %v", err)
	}
	if _, err := policyprofile.Seed(ctx, st); err != nil {
		t.Fatalf("seed profiles: %v", err)
	}
	boot, err := bootstrap.Run(ctx, st, "e2e-quota-"+randomSuffix(8))
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	secure := false
	allow := true
	srv, err := server.New(server.Config{
		Addr:         "127.0.0.1:0",
		Store:        st,
		CookieSecure: &secure,
		AllowSignup:  &allow,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, serveCancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(serveCtx, ln) }()
	cp := &liveControlPlane{
		base:   "http://" + ln.Addr().String(),
		pat:    boot.RawKey,
		cancel: serveCancel,
		ln:     ln,
	}
	t.Cleanup(cp.Close)
	code, raw := cp.do(t, http.MethodPost, "/v1/agent-tokens", cp.pat, map[string]any{"name": "e2e-quota-agent"})
	if code != http.StatusCreated {
		t.Fatalf("create agent token: %d %s", code, raw)
	}
	var created struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "dj_agt_") {
		t.Fatalf("agent token prefix: %q", created.Token)
	}
	cp.agentTok = created.Token
	return cp
}

func (c *liveControlPlane) Close() {
	if c == nil {
		return
	}
	if c.cancel != nil {
		c.cancel()
		c.cancel = nil
	}
	if c.ln != nil {
		_ = c.ln.Close()
		c.ln = nil
	}
}

func (c *liveControlPlane) URL() string { return c.base }

func (c *liveControlPlane) do(t *testing.T, method, path, bearer string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.base, "/")+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, raw
}

func (c *liveControlPlane) assignDailyQuota(t *testing.T, machineID, sid, hash string, limitMinutes, warnMinutes int) {
	t.Helper()
	code, raw := c.do(t, http.MethodPut, "/v1/machines/"+machineID+"/assignment", c.pat, map[string]any{
		"expected_version": 0,
		"profile_ids":      []string{},
		"overrides": []any{
			map[string]any{
				"definition_id": policycatalog.IDAppLockerDailyAppQuota,
				"state":         "enabled",
				"params": map[string]any{
					"sid":           sid,
					"limit_minutes": limitMinutes,
					"warn_minutes":  warnMinutes,
					"rules": []any{
						map[string]any{"sha256": hash},
					},
				},
			},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("PUT assignment: %d %s", code, raw)
	}
}

func (c *liveControlPlane) policyStatus(t *testing.T, machineID string) map[string]any {
	t.Helper()
	code, raw := c.do(t, http.MethodGet, "/v1/machines/"+machineID+"/policy-status", c.pat, nil)
	if code != http.StatusOK {
		t.Fatalf("GET policy-status: %d %s", code, raw)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("policy-status json: %v %s", err, raw)
	}
	return st
}

func (c *liveControlPlane) compiledQuota(t *testing.T, machineID string) map[string]any {
	t.Helper()
	code, raw := c.do(t, http.MethodGet, "/v1/machines/"+machineID+"/policy", c.pat, nil)
	if code != http.StatusOK {
		t.Fatalf("GET policy: %d %s", code, raw)
	}
	var pol map[string]any
	if err := json.Unmarshal(raw, &pol); err != nil {
		t.Fatalf("policy json: %v %s", err, raw)
	}
	doc, _ := pol["document"].(map[string]any)
	extras, _ := doc["extras"].(map[string]any)
	qs, _ := extras["daily_app_quotas"].([]any)
	if len(qs) != 1 {
		t.Fatalf("compiled daily_app_quotas=%v", extras)
	}
	q, _ := qs[0].(map[string]any)
	if q == nil {
		t.Fatalf("compiled quota entry=%v", qs[0])
	}
	return q
}

func (c *liveControlPlane) waitApplied(t *testing.T, machineID string, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last map[string]any
	for {
		last = c.policyStatus(t, machineID)
		desired := jsonIntAny(last["desired_version"])
		applied := jsonIntAny(last["applied_version"])
		if desired > 0 && applied == desired {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for applied==desired; status=%v", last)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (c *liveControlPlane) waitQuotaState(t *testing.T, machineID, want string, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last map[string]any
	for {
		st := c.policyStatus(t, machineID)
		rows, _ := st["daily_app_quotas"].([]any)
		if len(rows) == 1 {
			row, _ := rows[0].(map[string]any)
			last = row
			if row != nil && row["state"] == want {
				return row
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for quota state %q; last=%v status=%v", want, last, st)
		}
		time.Sleep(time.Second)
	}
}

func (c *liveControlPlane) listFGFacts(t *testing.T, machineID string, from, to time.Time) []map[string]any {
	t.Helper()
	q := url.Values{}
	q.Set("from", from.UTC().Format(time.RFC3339))
	q.Set("to", to.UTC().Format(time.RFC3339))
	q.Set("kind", "fg.sample")
	code, raw := c.do(t, http.MethodGet, "/v1/machines/"+machineID+"/facts?"+q.Encode(), c.pat, nil)
	if code != http.StatusOK {
		t.Fatalf("GET facts: %d %s", code, raw)
	}
	var page map[string]any
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("facts json: %v %s", err, raw)
	}
	rows, _ := page["facts"].([]any)
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		m, _ := row.(map[string]any)
		if m != nil {
			out = append(out, m)
		}
	}
	return out
}

func (c *liveControlPlane) getUsage(t *testing.T, machineID, date string) map[string]any {
	t.Helper()
	code, raw := c.do(t, http.MethodGet, "/v1/machines/"+machineID+"/usage?date="+url.QueryEscape(date), c.pat, nil)
	if code != http.StatusOK {
		t.Fatalf("GET usage: %d %s", code, raw)
	}
	var usage map[string]any
	if err := json.Unmarshal(raw, &usage); err != nil {
		t.Fatalf("usage json: %v %s", err, raw)
	}
	return usage
}

func installLivePolicyAgent(t *testing.T, backendURL, token string) {
	t.Helper()
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })
	pinNoSelfUpdate(t)
	out, err := runAdmin(t, bin,
		"install",
		"--token", token,
		"--backend-url", backendURL,
		"--heartbeat-interval", "2",
		"--sample-interval", "15",
	)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	waitServiceState(t, "Running", 60*time.Second)
}

func waitMachineRegistered(t *testing.T, cp *liveControlPlane, machineID string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		code, raw := cp.do(t, http.MethodGet, "/v1/machines/"+machineID, cp.pat, nil)
		if code == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("machine %s not registered; last GET %d %s", machineID, code, raw)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// signedForegroundExe returns a resident signed Win32 GUI path that stays open
// in an interactive session until terminated. Launch in place from System32 —
// copying charmap/osk/magnify out of System32 without MUI/SXS resources makes
// them exit immediately (breaking quota foreground accounting). Paint/WordPad/
// Calculator are often Store stubs with a different path/hash, so unused here.
func signedForegroundExe(t *testing.T) string {
	t.Helper()
	for _, p := range []string{
		`C:\Windows\System32\charmap.exe`,
		`C:\Windows\System32\osk.exe`,
		`C:\Windows\System32\magnify.exe`,
	} {
		info, err := os.Stat(p)
		if err != nil || info.Size() < 50*1024 {
			continue
		}
		t.Cleanup(func() { killProcessesAtPath(t, p) })
		return p
	}
	t.Fatal("no resident signed GUI executable found for foreground quota telemetry (charmap/osk/magnify)")
	return ""
}

func appLockerHashForPath(t *testing.T, exePath, userSID string) string {
	t.Helper()
	out := mustPowershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$exe = %s
$sid = %s
$fi = Get-AppLockerFileInformation -Path $exe
$pol = New-AppLockerPolicy -FileInformation $fi -RuleType Hash -User $sid -RuleNamePrefix 'DadJokeE2EQuota'
$x = [xml]$pol.ToXml()
$rule = $x.AppLockerPolicy.RuleCollection.FileHashRule
if (-not $rule) { throw 'New-AppLockerPolicy produced no FileHashRule' }
Write-Output $rule.Conditions.FileHashCondition.FileHash.Data
`, quotePS(exePath), quotePS(userSID)))
	hash := strings.TrimSpace(out)
	hash = strings.TrimPrefix(strings.ToLower(hash), "0x")
	if len(hash) != 64 {
		t.Fatalf("AppLocker hash for %s = %q", exePath, out)
	}
	return hash
}

// focusProcessWindow brings the target PID's main window to the foreground
// from *inside* the interactive console session. Session-0 PowerShell cannot
// SetForegroundWindow across session boundaries (SearchHost often keeps focus).
func focusProcessWindow(t *testing.T, sessionID, pid uint32) {
	t.Helper()
	if sessionID == 0 || pid == 0 {
		return
	}
	script := ensureQuotaFocusScript(t)
	ps := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	args := []string{
		"-NoProfile",
		"-WindowStyle", "Hidden",
		"-ExecutionPolicy", "Bypass",
		"-File", script,
		"-TargetPid", fmt.Sprintf("%d", pid),
	}
	// Soft: focus is best-effort while waiting for fg.sample; do not fail the test
	// if the short-lived helper races with window creation.
	if _, _, err := e2eLaunchInSessionWait(t, sessionID, ps, args, 15*time.Second); err != nil {
		t.Logf("in-session focus helper for pid=%d: %v", pid, err)
	}
}

var (
	quotaFocusScriptOnce sync.Once
	quotaFocusScriptPath string
	quotaFocusScriptErr  error
)

func ensureQuotaFocusScript(t *testing.T) string {
	t.Helper()
	quotaFocusScriptOnce.Do(func() {
		dir := probeExeDir()
		path := filepath.Join(dir, "quota-focus.ps1")
		const body = "param([Parameter(Mandatory=$true)][int]$TargetPid)\r\n" +
			"$ErrorActionPreference = 'SilentlyContinue'\r\n" +
			"Add-Type -TypeDefinition @\"\r\n" +
			"using System;\r\n" +
			"using System.Runtime.InteropServices;\r\n" +
			"public class QuotaFgFocus {\r\n" +
			"  [DllImport(\"user32.dll\")] public static extern bool SetForegroundWindow(IntPtr hWnd);\r\n" +
			"  [DllImport(\"user32.dll\")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);\r\n" +
			"  [DllImport(\"user32.dll\")] public static extern bool BringWindowToTop(IntPtr hWnd);\r\n" +
			"  [DllImport(\"user32.dll\")] public static extern IntPtr GetForegroundWindow();\r\n" +
			"  [DllImport(\"user32.dll\")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);\r\n" +
			"  [DllImport(\"user32.dll\")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);\r\n" +
			"  [DllImport(\"kernel32.dll\")] public static extern uint GetCurrentThreadId();\r\n" +
			"  [DllImport(\"user32.dll\")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);\r\n" +
			"  const int SW_RESTORE = 9;\r\n" +
			"  const byte VK_MENU = 0x12;\r\n" +
			"  const byte VK_ESCAPE = 0x1B;\r\n" +
			"  const uint KEYEVENTF_KEYUP = 0x0002;\r\n" +
			"  public static void Focus(IntPtr h) {\r\n" +
			"    keybd_event(VK_ESCAPE, 0, 0, UIntPtr.Zero);\r\n" +
			"    keybd_event(VK_ESCAPE, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);\r\n" +
			"    ShowWindow(h, SW_RESTORE);\r\n" +
			"    keybd_event(VK_MENU, 0, 0, UIntPtr.Zero);\r\n" +
			"    keybd_event(VK_MENU, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);\r\n" +
			"    uint fgPid;\r\n" +
			"    IntPtr fg = GetForegroundWindow();\r\n" +
			"    uint fgTid = GetWindowThreadProcessId(fg, out fgPid);\r\n" +
			"    uint cur = GetCurrentThreadId();\r\n" +
			"    if (fgTid != 0 && fgTid != cur) { AttachThreadInput(cur, fgTid, true); }\r\n" +
			"    BringWindowToTop(h);\r\n" +
			"    SetForegroundWindow(h);\r\n" +
			"    if (fgTid != 0 && fgTid != cur) { AttachThreadInput(cur, fgTid, false); }\r\n" +
			"  }\r\n" +
			"}\r\n" +
			"\"@\r\n" +
			"$deadline = (Get-Date).AddSeconds(8)\r\n" +
			"$h = [IntPtr]::Zero\r\n" +
			"while ((Get-Date) -lt $deadline) {\r\n" +
			"  $p = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue\r\n" +
			"  if (-not $p) { exit 0 }\r\n" +
			"  $p.Refresh()\r\n" +
			"  $h = $p.MainWindowHandle\r\n" +
			"  if ($h -ne [IntPtr]::Zero) { break }\r\n" +
			"  Start-Sleep -Milliseconds 200\r\n" +
			"}\r\n" +
			"if ($h -eq [IntPtr]::Zero) { exit 0 }\r\n" +
			"[QuotaFgFocus]::Focus($h)\r\n" +
			"try { (New-Object -ComObject WScript.Shell).AppActivate($TargetPid) | Out-Null } catch {}\r\n" +
			"Start-Sleep -Milliseconds 150\r\n" +
			"exit 0\r\n"
		_, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force -Path %s | Out-Null
`, quotePS(dir)))
		if err != nil {
			quotaFocusScriptErr = err
			return
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			quotaFocusScriptErr = err
			return
		}
		quotaFocusScriptPath = path
	})
	if quotaFocusScriptErr != nil {
		t.Fatalf("write quota focus script: %v", quotaFocusScriptErr)
	}
	return quotaFocusScriptPath
}

func processImagePath(t *testing.T, pid uint32) string {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$p = Get-CimInstance Win32_Process -Filter "ProcessId=%d"
if (-not $p) { throw 'gone' }
$p.ExecutablePath
`, pid))
	if err != nil {
		t.Fatalf("process path for pid=%d: %v\n%s", pid, err, out)
	}
	return strings.TrimSpace(out)
}

func killProcessesAtPath(t *testing.T, exe string) {
	t.Helper()
	_, _ = powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
Get-Process | Where-Object { $_.Path -eq %s } | Stop-Process -Force
`, quotePS(exe)))
}

func normalizeSHA256(s string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
}

func jsonIntAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int32:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}

func waitEnrichedFGSample(t *testing.T, cp *liveControlPlane, machineID, sid, exePath, wantHash string, sessionID, pid uint32, since time.Time, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	wantHash = normalizeSHA256(wantHash)
	var last []map[string]any
	for {
		focusProcessWindow(t, sessionID, pid)
		last = cp.listFGFacts(t, machineID, since.Add(-time.Minute), time.Now().Add(time.Minute))
		for _, f := range last {
			if f["kind"] != "fg.sample" {
				continue
			}
			path, _ := f["path"].(string)
			pub, _ := f["publisher"].(string)
			sha, _ := f["sha256"].(string)
			user, _ := f["user_sid"].(string)
			dur := jsonIntAny(f["dur_s"])
			if !strings.EqualFold(path, exePath) {
				continue
			}
			// Enrichment is best-effort: skip incomplete samples and keep
			// waiting for a later fact that has publisher, hash, and duration.
			if strings.TrimSpace(pub) == "" || normalizeSHA256(sha) != wantHash || dur <= 0 {
				continue
			}
			if user != "" && !strings.EqualFold(user, sid) {
				continue
			}
			return f
		}
		if time.Now().After(deadline) {
			t.Fatalf("enriched fg.sample for %s not reported within %s; facts=%v", exePath, timeout, last)
		}
		time.Sleep(time.Second)
	}
}

func assertUsageHasForeground(t *testing.T, usage map[string]any, exePath, wantHash string) {
	t.Helper()
	wantHash = normalizeSHA256(wantHash)
	apps, _ := usage["apps"].([]any)
	for _, app := range apps {
		m, _ := app.(map[string]any)
		if m == nil {
			continue
		}
		obs, _ := m["observations"].([]any)
		for _, o := range obs {
			om, _ := o.(map[string]any)
			if om == nil {
				continue
			}
			path, _ := om["path"].(string)
			pub, _ := om["publisher"].(string)
			sha, _ := om["sha256"].(string)
			fg := jsonIntAny(om["fg_seconds"])
			if strings.EqualFold(path, exePath) && strings.TrimSpace(pub) != "" && normalizeSHA256(sha) == wantHash && fg > 0 {
				return
			}
		}
		if jsonIntAny(m["fg_seconds"]) > 0 && strings.EqualFold(fmt.Sprint(m["exe"]), filepathBase(exePath)) {
			// App row without a matching enriched observation is not enough.
			continue
		}
	}
	t.Fatalf("get_usage missing enriched foreground observation for %s hash=%s usage=%v", exePath, wantHash, usage)
}

func filepathBase(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	if i := strings.LastIndex(p, `\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func rewriteCachedQuotaBlockedDate(t *testing.T, blockedDate string) {
	t.Helper()
	raw, err := os.ReadFile(policyDocumentPath)
	if err != nil {
		t.Fatalf("read cached document.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode cached document.json: %v", err)
	}
	extras, _ := doc["extras"].(map[string]any)
	qs, _ := extras["daily_app_quotas"].([]any)
	if len(qs) != 1 {
		t.Fatalf("cached document missing daily_app_quotas: %s", raw)
	}
	q, _ := qs[0].(map[string]any)
	if q == nil {
		t.Fatalf("cached quota entry=%v", qs[0])
	}
	q["blocked_date"] = blockedDate
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyDocumentPath, out, 0o600); err != nil {
		t.Fatalf("rewrite cached document.json: %v", err)
	}
}

func assertBackendUnreachable(t *testing.T, backendURL string) {
	t.Helper()
	u, err := url.Parse(backendURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("AgentAPI %s is still reachable; offline unblock requires the server to be down", backendURL)
	}
}
