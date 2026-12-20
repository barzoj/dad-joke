//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/store"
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
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alDenyGUID: denyXML,
	}))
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
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alDenyGUID: denyXML,
	}))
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
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alDenyGUID: denyXML,
	}))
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

// TestAppLockerPro_PackagedShellBaselineUnderEnforce verifies the catalog
// baseline (Exe Everyone + AppContainer Path=* Allows + SrpV2\Appx signed
// packaged Allow) is applied under enforce, denied Win32 EXEs stay blocked
// (8004/1260), and StartMenuExperienceHost can restart in an already-active
// console session without Event 8027 / Exe 8004 (issue #147).
func TestAppLockerPro_PackagedShellBaselineUnderEnforce(t *testing.T) {
	consoleUser, _, sessionID := requireActiveConsoleUser(t)
	_ = consoleUser
	backupLocalGPO(t)
	backupAppLocker(t)

	user, pass := createStandardUser(t, "djalu_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)

	blockDoc := resolveAssignmentDoc(t, []string{policyprofile.IDBlockExe}, store.AssignmentVars{
		ChildSID:  sid,
		ExeSHA256: hash,
	})
	assertCompiledBlockExeHasAppContainerAllows(t, blockDoc)

	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, blockDoc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	assertEffectiveAppLockerHasAppContainerAllows(t)
	assertProUserDeniedByAppLocker(t, user, pass, probe)
	assertAppLocker8004Since(t, time.Now().Add(-2*time.Minute))

	_ = startMenuExperienceHostPath(t) // fail closed if inbox shell host is missing
	beforePIDs := sessionProcessPIDs(t, sessionID, "StartMenuExperienceHost")
	if len(beforePIDs) == 0 {
		t.Fatal("StartMenuExperienceHost not running in console session before restart probe")
	}
	since := time.Now()
	mustPowershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
Get-Process -Id %s -ErrorAction Stop | Stop-Process -Force
`, joinInts(beforePIDs, ",")))
	deadline := time.Now().Add(60 * time.Second)
	var afterPIDs []int
	for {
		afterPIDs = sessionProcessPIDs(t, sessionID, "StartMenuExperienceHost")
		if len(afterPIDs) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("StartMenuExperienceHost did not restart in console session under AppLocker enforce")
		}
		time.Sleep(time.Second)
	}
	restarted := false
	for _, pid := range afterPIDs {
		same := false
		for _, old := range beforePIDs {
			if pid == old {
				same = true
				break
			}
		}
		if !same {
			restarted = true
			break
		}
	}
	if !restarted {
		t.Fatalf("StartMenuExperienceHost pids did not change after stop; before=%v after=%v", beforePIDs, afterPIDs)
	}
	assertNoAppLocker8004ForImageSince(t, since, "StartMenuExperienceHost")
	assertNoAppLocker8027Since(t, since)
	// Denied Win32 probe must still be blocked after shell restart.
	assertProUserDeniedByAppLocker(t, user, pass, probe)
}

// TestAppLockerFreshLogonPro_PackagedShellUnderEnforce applies catalog AppLocker
// enforce, then harness-AutoLogons a throwaway user into a fresh session and
// asserts StartMenuExperienceHost starts without Event 8027 / Exe 8004 while
// the denied probe remains blocked (issue #147).
//
// Isolated from TestAppLockerPro_* (like LoggedOff): it logs off the Active
// console and leaves the login screen, so it must NOT run under
// `-run 'TestAppLockerPro_'` / the full Pro suite recipe — see docs/DEVELOPMENT.md.
func TestAppLockerFreshLogonPro_PackagedShellUnderEnforce(t *testing.T) {
	win11ProInteractive(t)
	backupLocalGPO(t)
	backupAppLocker(t)

	user, pass := createStandardUser(t, "djaluf_")
	sid := userSID(t, user)
	cleanupThrowawayLogonUser(t, user, sid)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)

	blockDoc := resolveAssignmentDoc(t, []string{policyprofile.IDBlockExe}, store.AssignmentVars{
		ChildSID:  sid,
		ExeSHA256: hash,
	})
	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, blockDoc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	assertEffectiveAppLockerHasAppContainerAllows(t)
	assertProUserDeniedByAppLocker(t, user, pass, probe)

	enableTempAutoLogon(t, user, pass)
	since := time.Now()
	logoffConsoleSession(t)
	sess := waitUserSessionActive(t, user, 3*time.Minute)
	t.Logf("throwaway user %s Active in session %d under AppLocker enforce", user, sess)
	scrubAutoLogon(t)
	assertAutoLogonScrubbed(t)

	deadline := time.Now().Add(90 * time.Second)
	var pids []int
	for {
		pids = sessionProcessPIDs(t, sess, "StartMenuExperienceHost")
		if len(pids) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("StartMenuExperienceHost never started after fresh logon under AppLocker enforce; session=%d", sess)
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("StartMenuExperienceHost pids after fresh logon: %v", pids)
	assertNoAppLocker8004ForImageSince(t, since, "StartMenuExperienceHost")
	assertNoAppLocker8027Since(t, since)
	assertProUserDeniedByAppLocker(t, user, pass, probe)

	logoffUserSession(t, user)
	if _, _, still := findUserSession(t, user); still {
		t.Fatalf("throwaway user %s still has a WTS session after logoff", user)
	}
	assertAutoLogonScrubbed(t)
}

func assertEffectiveAppLockerHasAppContainerAllows(t *testing.T) {
	t.Helper()
	out := mustPowershell(t, `
$ErrorActionPreference='Stop'
(Get-AppLockerPolicy -Local).ToXml()
`)
	for _, need := range []string{
		`UserOrGroupSid="S-1-15-2-1"`,
		`UserOrGroupSid="S-1-15-2-2"`,
		`Action="Allow"`,
		"00000000-0000-4000-8000-0000000000a2",
		"00000000-0000-4000-8000-0000000000a3",
		"00000000-0000-4000-8000-0000000000b1",
		`Type="Appx"`,
		`PublisherName="*"`,
	} {
		if !strings.Contains(out, need) {
			t.Fatalf("effective AppLocker missing %q; xml=%s", need, truncateAL(out, 1000))
		}
	}
}

func startMenuExperienceHostPath(t *testing.T) string {
	t.Helper()
	out := mustPowershell(t, `
$ErrorActionPreference='Stop'
$p = Get-ChildItem -Path "$env:windir\SystemApps" -Recurse -Filter 'StartMenuExperienceHost.exe' -ErrorAction SilentlyContinue |
  Select-Object -First 1 -ExpandProperty FullName
if (-not $p) { throw 'StartMenuExperienceHost.exe not found under SystemApps' }
$p
`)
	p := strings.TrimSpace(out)
	if p == "" {
		t.Fatal("empty StartMenuExperienceHost path")
	}
	return p
}

func sessionProcessPIDs(t *testing.T, sessionID uint32, imageBase string) []int {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
Get-Process -Name %s |
  Where-Object { $_.SessionId -eq %d } |
  ForEach-Object { $_.Id }
`, quotePS(strings.TrimSuffix(imageBase, ".exe")), sessionID))
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Fields(out) {
		var id int
		if _, err := fmt.Sscanf(line, "%d", &id); err == nil && id > 0 {
			pids = append(pids, id)
		}
	}
	return pids
}

func joinInts(vals []int, sep string) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, fmt.Sprintf("%d", v))
	}
	return strings.Join(parts, sep)
}

func assertCompiledBlockExeHasAppContainerAllows(t *testing.T, doc map[string]any) {
	t.Helper()
	machine, _ := doc["machine"].([]any)
	if len(machine) == 0 {
		t.Fatalf("compiled block_exe document has empty machine[]; doc=%v", doc)
	}
	need := map[string]bool{
		`UserOrGroupSid="S-1-1-0"`:             false,
		`UserOrGroupSid="S-1-15-2-1"`:          false,
		`UserOrGroupSid="S-1-15-2-2"`:          false,
		"00000000-0000-4000-8000-0000000000a1": false,
		"00000000-0000-4000-8000-0000000000a2": false,
		"00000000-0000-4000-8000-0000000000a3": false,
		"00000000-0000-4000-8000-0000000000b1": false,
		`SrpV2\Appx`: false,
		`PublisherName="*"`: false,
	}
	for _, e := range machine {
		m, _ := e.(map[string]any)
		data, _ := m["data"].(string)
		key, _ := m["key"].(string)
		blob := data + " " + key
		for k := range need {
			if strings.Contains(blob, k) {
				need[k] = true
			}
		}
	}
	for k, ok := range need {
		if !ok {
			b, _ := json.Marshal(machine)
			t.Fatalf("compiled block_exe document missing %q; machine=%s", k, truncateAL(string(b), 800))
		}
	}
}

func assertNoAppLocker8004ForImageSince(t *testing.T, since time.Time, imageHint string) {
	t.Helper()
	// Brief settle so a racing 8004 would have been logged.
	time.Sleep(3 * time.Second)
	out, _ := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$since = [datetime]'%s'
$e = Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/EXE and DLL' -MaxEvents 80 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -eq 8004 -and $_.TimeCreated -ge $since -and $_.Message -match %s } |
  Select-Object -First 1
if ($e) { $e.Message } else { 'none' }
`, since.UTC().Format(time.RFC3339), quotePS(imageHint)))
	if strings.TrimSpace(out) != "none" {
		t.Fatalf("AppLocker 8004 must not fire for packaged shell %q under enforce; got %s", imageHint, truncateAL(out, 400))
	}
}

func assertNoAppLocker8027Since(t *testing.T, since time.Time) {
	t.Helper()
	time.Sleep(2 * time.Second)
	out, _ := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$since = [datetime]'%s'
$e = Get-WinEvent -LogName 'Microsoft-Windows-AppLocker/Packaged app-Execution' -MaxEvents 80 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -eq 8027 -and $_.TimeCreated -ge $since } |
  Select-Object -First 1
if ($e) { $e.Message } else { 'none' }
`, since.UTC().Format(time.RFC3339)))
	if strings.TrimSpace(out) != "none" {
		t.Fatalf("AppLocker Event 8027 must not fire under enforce with SrpV2\\Appx configured; got %s", truncateAL(out, 400))
	}
}
