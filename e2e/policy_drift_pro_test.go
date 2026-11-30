//go:build e2e && windows

package e2e_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Windows 11 Pro interactive drift case. Off by default so hosted CI neither
// fails nor hangs: DAD_JOKE_E2E_WIN11_PRO unset → t.Skip (SKIP, not PASS).
//
// Precondition (when the gate is on): DAD_JOKE_E2E_CONSOLE_USER must name an
// already Active console standard user. The product and these tests never
// AutoLogon, never LogonUser to create an interactive session, and never unlock.
// Missing CONSOLE_USER or no Active session → t.Fatalf.
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_E2E_CONSOLE_USER='child'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestPolicyDriftPro_'
//
// These tests were NOT executed in this cloud agent environment (no local
// Windows 11 Pro workstation). Maintainers run them locally before merge.
// Drift of a registry value must not log the console user off.
func TestPolicyDriftPro_LoggedOnHKURestoredStillLoggedOn(t *testing.T) {
	user, sid, _ := requireActiveConsoleUser(t)
	backupLocalGPO(t)
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(`C:\Windows\System32\GroupPolicyUsers`, sid))
	})

	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["users"] = map[string]any{
		sid: []any{
			e2eDWORD(`Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1),
		},
	}
	mock.SetDocument(1, doc)
	installPolicyAgentShortDrift(t, mock)
	mock.waitApplied(t, 1, 120*time.Second)
	hkuPath := `Registry::HKEY_USERS\` + sid + `\Software\Microsoft\Windows\CurrentVersion\Policies\System`
	waitRegDWORD(t, hkuPath, "DisableTaskMgr", 1, 120*time.Second)

	driftBefore := mock.countFactKind("policy.drift")
	mustPowershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
Remove-ItemProperty -LiteralPath %s -Name 'DisableTaskMgr' -Force
`, quotePS(hkuPath)))
	ok, _ := regDWORD(t, hkuPath, "DisableTaskMgr")
	if ok {
		t.Fatal("HKU value still present after delete")
	}

	waitRegDWORD(t, hkuPath, "DisableTaskMgr", 1, 90*time.Second)
	mock.waitFactKind(t, "policy.drift", driftBefore+1, 30*time.Second)
	if n := mock.countFactKind("policy.drift"); n != driftBefore+1 {
		t.Fatalf("policy.drift count=%d want %d", n, driftBefore+1)
	}

	// User must still be logged on — registry drift must never WTSLogoffSession.
	id, state, still := findUserSession(t, user)
	if !still || !strings.EqualFold(state, "Active") {
		t.Fatalf("console user %q no longer Active after registry drift restore (session=%d state=%q); drift must not log off", user, id, state)
	}
	t.Logf("Pro HKU drift restored; user %s still Active; policy.drift=%d", user, mock.countFactKind("policy.drift"))
}
