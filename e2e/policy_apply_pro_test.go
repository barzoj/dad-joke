//go:build e2e && windows

package e2e_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// win11ProInteractive gates Windows 11 Pro interactive cases. Off by default
// so hosted CI neither fails nor hangs: when DAD_JOKE_E2E_WIN11_PRO is not "1",
// it calls t.Skip (SKIP, never vacuous PASS). Local Pro workstation (elevated);
// DAD_JOKE_BIN must be an absolute path (go test cwd is e2e).
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -tags=e2e -timeout 30m ./e2e -run 'TestPolicyApplyPro_'
//
// TestPolicyApplyPro_LoggedOffThenLogonMaterializesHKU is unattended: the
// harness temporarily enables Winlogon AutoLogon for a throwaway user, logs
// off SESSIONNAME=console only (SSH/go test must not be on the console), waits
// for HKU materialization, then scrubs AutoAdminLogon/DefaultPassword. The
// product never AutoLogon / LogonUser-to-create-session / unlock.
func win11ProInteractive(t *testing.T) {
	t.Helper()
	if os.Getenv("DAD_JOKE_E2E_WIN11_PRO") != "1" {
		t.Skip("DAD_JOKE_E2E_WIN11_PRO is not 1; Windows 11 Pro interactive cases not run")
	}
}

func consoleUserSID(t *testing.T) string {
	t.Helper()
	out, err := powershell(t, `
$ErrorActionPreference='SilentlyContinue'
Get-ChildItem 'Registry::HKEY_USERS' |
  Where-Object { $_.PSChildName -match '^S-1-5-21-' -and $_.PSChildName -notmatch '_Classes$' } |
  ForEach-Object {
    $sid = $_.PSChildName
    $vol = Test-Path -LiteralPath ("Registry::HKEY_USERS\$sid\Volatile Environment")
    if ($vol) { $sid }
  }
`)
	if err != nil {
		t.Fatalf("enumerate loaded hives: %v\n%s", err, out)
	}
	for _, sid := range strings.Fields(out) {
		sid = strings.TrimSpace(sid)
		if !strings.HasPrefix(strings.ToUpper(sid), "S-1-5-21-") {
			continue
		}
		if strings.HasSuffix(sid, "-500") {
			continue
		}
		return sid
	}
	t.Fatal("no interactive standard-user hive loaded; log a standard user on at the console and re-run")
	return ""
}

func TestPolicyApplyPro_LoggedOnDisableTaskMgrAndControlPanel(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	sid := consoleUserSID(t)
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid))
	})
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["users"] = map[string]any{
		sid: []any{
			e2eDWORD(`Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1),
			e2eDWORD(`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoControlPanel", 1),
		},
	}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	waitRegDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1, 120*time.Second)
	waitRegDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoControlPanel", 1, 120*time.Second)

	adminDisable, _ := regDWORD(t, `HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr")
	if adminDisable {
		t.Fatal("admin HKCU DisableTaskMgr must remain unset")
	}
	if _, err := powershell(t, "hostname"); err != nil {
		t.Fatalf("admin session unusable: %v", err)
	}
}

func TestPolicyApplyPro_LoggedOffThenLogonMaterializesHKU(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djpro_")
	sid := userSID(t, user)
	cleanupThrowawayLogonUser(t, user, sid)

	hkuSystem := `Registry::HKEY_USERS\` + sid + `\Software\Microsoft\Windows\CurrentVersion\Policies\System`
	hkuExplorer := `Registry::HKEY_USERS\` + sid + `\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
	loaded, _ := regDWORD(t, hkuSystem, "DisableTaskMgr")
	if loaded {
		t.Fatal("test user hive must not be loaded at start")
	}
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["users"] = map[string]any{
		sid: []any{
			e2eDWORD(`Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1),
			e2eDWORD(`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoControlPanel", 1),
		},
	}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	pol := filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid, "User", "Registry.pol")
	if !polHas(t, pol, "DisableTaskMgr") {
		t.Fatal(".pol missing while user is logged off")
	}

	// Harness-only AutoLogon (never product code). Scrub is registered via
	// t.Cleanup before logoff so a wait timeout still removes DefaultPassword.
	enableTempAutoLogon(t, user, pass)
	logoffConsoleSession(t)
	sess := waitUserSessionActive(t, user, 3*time.Minute)
	t.Logf("throwaway user %s Active in session %d; waiting for HKU policy materialization", user, sess)
	waitRegDWORD(t, hkuSystem, "DisableTaskMgr", 1, 3*time.Minute)
	waitRegDWORD(t, hkuExplorer, "NoControlPanel", 1, 120*time.Second)

	// Scrub credentials as soon as logon succeeded (cleanup also verifies).
	scrubAutoLogon(t)
	assertAutoLogonScrubbed(t)

	// Removal while still logged on must clear live HKU (agent refreshes user GP).
	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 120*time.Second)
	deadline := time.Now().Add(120 * time.Second)
	for {
		okSys, _ := regDWORD(t, hkuSystem, "DisableTaskMgr")
		okExp, _ := regDWORD(t, hkuExplorer, "NoControlPanel")
		if !okSys && !okExp {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after policy removal, HKU DisableTaskMgr/NoControlPanel must be absent (sys=%v exp=%v)", okSys, okExp)
		}
		time.Sleep(2 * time.Second)
	}

	// Leave the console at the login screen (no AutoLogon, throwaway logged off).
	logoffUserSession(t, user)
	if _, _, still := findUserSession(t, user); still {
		t.Fatalf("throwaway user %s still has a WTS session after logoff", user)
	}
	assertAutoLogonScrubbed(t)
	if _, _, consoleUp := consoleSessionID(t); consoleUp {
		t.Fatal("console still has an Active session after cleanup; expected login screen")
	}
	t.Log("console at login screen; AutoLogon scrubbed; HKU apply+removal asserted")
}

// TestPolicyApplyPro_TempAutoLogonScrubVerified covers the harness scrub path
// without taking the console: enable temporary AutoLogon for a throwaway user,
// scrub immediately, and assert DefaultPassword / AutoAdminLogon are gone.
// Simulates the cleanup guarantee when a later logon wait would time out.
func TestPolicyApplyPro_TempAutoLogonScrubVerified(t *testing.T) {
	win11ProInteractive(t)
	user, pass := createStandardUser(t, "djalo_")
	enableTempAutoLogon(t, user, pass)
	out := mustPowershell(t, `
$ErrorActionPreference='Stop'
$p = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ([string]$p.AutoAdminLogon -ne '1') { throw 'AutoAdminLogon not set' }
$props = @(Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object -ExpandProperty Property)
if ($props -notcontains 'DefaultPassword') { throw 'DefaultPassword missing after enable' }
Write-Output 'armed'
`)
	if strings.TrimSpace(out) != "armed" {
		t.Fatalf("enable check: %q", out)
	}
	scrubAutoLogon(t)
	assertAutoLogonScrubbed(t)
}

func TestPolicyApplyPro_RemoveOursKeepsForeign(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	seedForeignMachinePol(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(e2eMachineKey, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 120*time.Second)
	if polHas(t, machinePolPath, e2eMachineValue) {
		t.Fatal("ours still in pol")
	}
	if !polHas(t, machinePolPath, e2eForeignValue) {
		t.Fatal("foreign missing")
	}
}

func TestPolicyApplyPro_KeyOutsideAllowlistRefused(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(`HKLM\Software\Policies\DadJokeE2E`, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	deadline := time.Now().Add(45 * time.Second)
	for {
		if mock.hasFactError() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("agent must refuse a document with a key outside the allowlist")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestPolicyApplyPro_AdminSessionRemainsUsable(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(e2eMachineKey, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	out, err := powershell(t, `(Get-Service -Name 'DadJoke').Status`)
	if err != nil || !strings.EqualFold(strings.TrimSpace(out), "Running") {
		t.Fatalf("service status=%q err=%v", out, err)
	}
	if _, err := powershell(t, "hostname"); err != nil {
		t.Fatalf("admin session unusable: %v", err)
	}
}
