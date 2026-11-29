//go:build e2e && windows

package e2e_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// win11ProInteractive is off by default so hosted CI neither skip-fails nor hangs.
// Local Windows 11 Pro workstation (elevated). DAD_JOKE_BIN must be an absolute
// path; go test's working directory is e2e, so a relative .\dad-joke.exe misses
// the binary. A standard user must be at the console for the logged-on cases:
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -tags=e2e -timeout 30m ./e2e -run 'TestPolicyApplyPro_'
func win11ProInteractive(t *testing.T) bool {
	t.Helper()
	if os.Getenv("DAD_JOKE_E2E_WIN11_PRO") != "1" {
		t.Log("DAD_JOKE_E2E_WIN11_PRO is not 1; Windows 11 Pro interactive cases not run")
		return false
	}
	return true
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
	if !win11ProInteractive(t) {
		return
	}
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
	if !win11ProInteractive(t) {
		return
	}
	backupLocalGPO(t)
	user, _ := createStandardUser(t, "djpro_")
	sid := userSID(t, user)
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid))
	})
	loaded, _ := regDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr")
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
	t.Logf("log on %s at the console; waiting for HKU hive", user)
	deadline := time.Now().Add(3 * time.Minute)
	for {
		ok, v := regDWORD(t, `Registry::HKEY_USERS\`+sid+`\Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr")
		if ok && v == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after logon, HKU\\%s Policies\\System\\DisableTaskMgr must be 1", sid)
		}
		time.Sleep(2 * time.Second)
	}
}

func TestPolicyApplyPro_RemoveOursKeepsForeign(t *testing.T) {
	if !win11ProInteractive(t) {
		return
	}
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
	if !win11ProInteractive(t) {
		return
	}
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
	if !win11ProInteractive(t) {
		return
	}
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
