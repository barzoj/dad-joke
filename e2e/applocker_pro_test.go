//go:build e2e && windows

package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Windows 11 Pro interactive AppLocker cases. Off by default so hosted CI
// neither skip-fails nor hangs. Reuses DAD_JOKE_E2E_WIN11_PRO=1 (T-26 gate).
//
//	$env:DAD_JOKE_E2E_WIN11_PRO='1'
//	$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
//	go test -tags=e2e -timeout 30m ./e2e -run 'TestAppLockerPro_'
//
// These tests were NOT executed in this cloud agent environment (no local
// Windows 11 Pro workstation). Run them on Pro after CI is green and record
// the result in the PR.
func TestAppLockerPro_AlreadyRunningSurvivesDeny(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	backupAppLocker(t)
	user, pass := createStandardUser(t, "djalp_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)

	pid, err := startAsUserAsync(t, user, pass, probe, []string{"-n", "120", "127.0.0.1"})
	if err != nil {
		t.Fatalf("pre-start probe: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pid) {
		t.Fatal("probe exited before deny apply")
	}

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alDenyGUID:  denyXML,
	})
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	if !processAlive(t, pid) {
		t.Fatal("already-running probe must still be alive after AppLocker deny (not a failure of the product — assert this)")
	}
	assertProUserDeniedByAppLocker(t, user, pass, probe)

	// Event 8004 on Microsoft-Windows-AppLocker/EXE and DLL.
	deadline := time.Now().Add(30 * time.Second)
	found := false
	for {
		out, _ := powershell(t, `
$ErrorActionPreference='SilentlyContinue'
$e = Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 20 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -eq 8004 } | Select-Object -First 1
if ($e) { 'found' } else { 'missing' }
`)
		if strings.TrimSpace(out) == "found" {
			found = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	if !found {
		t.Fatal("expected AppLocker event 8004 after blocked launch")
	}

	out, err := powershell(t, fmt.Sprintf(`& %s -n 1 127.0.0.1`, quotePS(probe)))
	if err != nil {
		t.Fatalf("admin launch must be allowed: %v\n%s", err, out)
	}
}

func TestAppLockerPro_TeardownFlushRequired(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	backupAppLocker(t)
	user, pass := createStandardUser(t, "djalp2_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alDenyGUID:  denyXML,
	})
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertProUserDeniedByAppLocker(t, user, pass, probe)

	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 180*time.Second)
	assertProUserMustLaunch(t, user, pass, probe, "after agent teardown+flush")

	// Control: re-apply deny until blocked, then Set Exe NotConfigured WITHOUT
	// gpupdate /force. Uses the product SetAppLockerPolicyXML path (stamp
	// before Set, convert-until-fresh Exe.AppLocker; no AppIDSvc restart) so
	// launch is allowed within 10 s (issue #82). Do not assert a lingering
	// deny after that Set (issue #62). Convert-until-fresh also makes the
	// re-applied deny enforceable inside the existing 10 s retry (issue #70).
	mock.SetDocument(3, doc)
	mock.waitApplied(t, 3, 180*time.Second)
	assertProUserDeniedByAppLocker(t, user, pass, probe)
	mustSetAppLockerXMLConvert(t, `<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="NotConfigured">
  </RuleCollection>
</AppLockerPolicy>`)
	assertProUserMustLaunch(t, user, pass, probe, "after Set Exe NotConfigured without gpupdate")
	clearAppLockerE2E(t)
}

// assertProUserDeniedByAppLocker requires CPWL create-fail with AppLocker /
// group policy (1260). Any other err (1314, 0xC0000142, task registration) is
// not a deny pass.
func assertProUserDeniedByAppLocker(t *testing.T, user, pass, exe string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var code int
	var err error
	for {
		code, err = runAsUserCreateProcess(t, user, pass, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if isAppLockerCreateDenied(err) {
			t.Logf("probe CreateProcess blocked by AppLocker as required: %v", err)
			return
		}
		if err == nil {
			if time.Now().After(deadline) {
				t.Fatalf("new launch by target user must be blocked by AppLocker/group policy (1260); got exit=0")
			}
			time.Sleep(250 * time.Millisecond)
			continue
		}
		t.Fatalf("new launch by target user must be blocked by AppLocker/group policy (1260); got exit=%d err=%v", code, err)
	}
}

// assertProUserMustLaunch requires process create AND exit 0 within 10 s.
// 0xC0000142 is a helper failure (no window station), not a successful launch
// and not AppLocker. Restore/clear uses product convert-until-fresh so the
// restored control must not need a long stale-cache wait (issue #82).
func assertProUserMustLaunch(t *testing.T, user, pass, exe, when string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var code int
	var err error
	for {
		code, err = runAsUserCreateProcess(t, user, pass, exe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s, user must launch (create+exit=0): exit=%d err=%v", when, code, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func TestAppLockerPro_AdminSessionUnaffected(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	backupAppLocker(t)
	user, _ := createStandardUser(t, "djalp3_")
	sid := userSID(t, user)
	_, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alDenyGUID:  denyXML,
	})
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	if _, err := powershell(t, "hostname"); err != nil {
		t.Fatalf("admin/sshd session unusable: %v", err)
	}
	st, err := powershell(t, fmt.Sprintf(`(Get-Service -Name '%s').Status`, serviceName))
	if err != nil || !strings.EqualFold(strings.TrimSpace(st), "Running") {
		t.Fatalf("service status=%q err=%v", st, err)
	}
}
