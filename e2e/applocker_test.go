//go:build e2e && windows

package e2e_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	// Product T-27 / ImportRev baseline GUIDs (same as policycatalog).
	alAllowGUID         = "00000000-0000-4000-8000-0000000000a1" // Exe Everyone
	alAppPackagesGUID   = "00000000-0000-4000-8000-0000000000a2" // Exe ALL APPLICATION PACKAGES
	alRestrictedAppGUID = "00000000-0000-4000-8000-0000000000a3" // Exe ALL RESTRICTED APPLICATION PACKAGES
	alAppxPackagedGUID  = "00000000-0000-4000-8000-0000000000b1" // Appx Everyone signed apps
	alDenyGUID          = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	alPathGUID          = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	alForeignGUID       = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

func allowPathRuleXML(id, sid, name string) string {
	return fmt.Sprintf(`<FilePathRule Id="%s" Name="%s" Description="" UserOrGroupSid="%s" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>`, id, name, sid)
}

func allowAllRuleXML(id string) string {
	return allowPathRuleXML(id, "S-1-1-0", "Allow All")
}

func allowAppxPackagedRuleXML(id string) string {
	return fmt.Sprintf(`<FilePublisherRule Id="%s" Name="Allow All signed packaged apps" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="0.0.0.0" HighSection="*" /></FilePublisherCondition></Conditions></FilePublisherRule>`, id)
}

// e2eAllowBaselineRules is the product T-27 Exe allow baseline used by E2E docs:
// Everyone + AppContainer Path=* Allows. Appx is paired via srpExeDoc (issue #147 / Event 8027).
func e2eAllowBaselineRules() map[string]string {
	return map[string]string{
		alAllowGUID:         allowPathRuleXML(alAllowGUID, "S-1-1-0", "Allow All"),
		alAppPackagesGUID:   allowPathRuleXML(alAppPackagesGUID, "S-1-15-2-1", "Allow All Application Packages"),
		alRestrictedAppGUID: allowPathRuleXML(alRestrictedAppGUID, "S-1-15-2-2", "Allow All Restricted Application Packages"),
	}
}

func withE2EAllowBaseline(extra map[string]string) map[string]string {
	out := e2eAllowBaselineRules()
	for id, xml := range extra {
		out[id] = xml
	}
	return out
}

func hashDenyRuleXML(id, sid, hash string, length int) string {
	return fmt.Sprintf(`<FileHashRule Id="%s" Name="Deny probe" Description="" UserOrGroupSid="%s" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA256" Data="%s" SourceFileName="probe.exe" SourceFileLength="%d" /></FileHashCondition></Conditions></FileHashRule>`, id, sid, hash, length)
}

func pathDenyRuleXML(id, sid, path string) string {
	return fmt.Sprintf(`<FilePathRule Id="%s" Name="Deny path" Description="" UserOrGroupSid="%s" Action="Deny"><Conditions><FilePathCondition Path="%s" /></Conditions></FilePathRule>`, id, sid, path)
}

func srpExeDoc(mode int, rules map[string]string) map[string]any {
	machine := []any{
		map[string]any{
			"key": `Software\Policies\Microsoft\Windows\SrpV2\Exe`, "value": "EnforcementMode",
			"type": "REG_DWORD", "data": mode, "op": "set",
		},
	}
	for id, xml := range rules {
		machine = append(machine, map[string]any{
			"key":   `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + id,
			"value": "Value", "type": "REG_SZ", "data": xml, "op": "set",
		})
	}
	// Pair Exe with SrpV2\Appx so hosted/Pro fixtures match product emit (Event 8027).
	machine = append(machine,
		map[string]any{
			"key": `Software\Policies\Microsoft\Windows\SrpV2\Appx`, "value": "EnforcementMode",
			"type": "REG_DWORD", "data": mode, "op": "set",
		},
		map[string]any{
			"key":   `Software\Policies\Microsoft\Windows\SrpV2\Appx\` + alAppxPackagedGUID,
			"value": "Value", "type": "REG_SZ", "data": allowAppxPackagedRuleXML(alAppxPackagedGUID), "op": "set",
		},
	)
	doc := e2eEmptyDoc()
	doc["machine"] = machine
	return doc
}

func backupAppLocker(t *testing.T) {
	t.Helper()
	clearAppLockerE2E(t)
	t.Cleanup(func() { clearAppLockerE2E(t) })
}

func TestAppLocker_HashDenyBlocksUserAllowsAdmin(t *testing.T) {
	backupLocalGPO(t)
	backupAppLocker(t)
	user, pass := createStandardUser(t, "djal_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	// Hash-only deny proves New-AppLockerPolicy encoding; path deny is not required
	// for this case (still covered as an extra rule in AppIDSvc test fixtures).

	// Baseline: user can launch before deny.
	if code, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second); err != nil {
		t.Fatalf("pre-deny launch should succeed: exit=%d err=%v", code, err)
	}

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alDenyGUID: denyXML,
	}))
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	if appIDSvcState(t) != "Running" {
		t.Fatalf("AppIDSvc=%s want Running", appIDSvcState(t))
	}

	assertUserDeniedByAppLocker(t, user, pass, sid, probe, alDenyGUID)

	// Admin / SYSTEM launch of the same exe must still work.
	out, err := powershell(t, fmt.Sprintf(`& %s -n 1 127.0.0.1`, quotePS(probe)))
	if err != nil {
		t.Fatalf("admin launch blocked: %v\n%s", err, out)
	}
	ensureFileExists(t, installExe)
	if _, err := os.Stat(installExe); err != nil {
		t.Fatalf("agent binary missing: %v", err)
	}
	st, err := powershell(t, fmt.Sprintf(`(Get-Service -Name '%s').Status`, serviceName))
	if err != nil || !strings.EqualFold(strings.TrimSpace(st), "Running") {
		t.Fatalf("agent service status=%q err=%v", st, err)
	}

	// Rollback + flush → user can launch again.
	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 180*time.Second)
	deadline := time.Now().Add(90 * time.Second)
	var lastErr error
	for {
		_, lastErr = runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if lastErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after teardown+flush user still blocked: %v", lastErr)
		}
		time.Sleep(2 * time.Second)
	}
}

func TestAppLocker_AppIDSvcStoppedAgentStartsIt(t *testing.T) {
	backupLocalGPO(t)
	backupAppLocker(t)
	user, pass := createStandardUser(t, "djal2_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)

	// Baseline: user can launch before deny (rules out leftover kernel policy).
	if code, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second); err != nil {
		t.Fatalf("pre-deny launch should succeed: exit=%d err=%v", code, err)
	}

	mustPowershell(t, `
$ErrorActionPreference='SilentlyContinue'
Stop-Service -Name 'AppIDSvc' -Force
`)
	if appIDSvcState(t) == "Running" {
		t.Fatal("could not stop AppIDSvc before apply")
	}
	t.Cleanup(func() {
		_, _ = powershell(t, `Set-Service -Name AppIDSvc -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service AppIDSvc -ErrorAction SilentlyContinue`)
	})

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alDenyGUID: denyXML,
	}))
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	if appIDSvcState(t) != "Running" {
		t.Fatalf("agent must start AppIDSvc; state=%s", appIDSvcState(t))
	}
	assertUserDeniedByAppLocker(t, user, pass, sid, probe, alDenyGUID)
}

func TestAppLocker_RunningAppIDSvcNotRestartedOnApplyOrFlush(t *testing.T) {
	backupLocalGPO(t)
	backupAppLocker(t)
	user, pass := createStandardUser(t, "djal5_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)

	mustPowershell(t, `
$ErrorActionPreference='Stop'
& sc.exe config AppIDSvc start= auto | Out-Null
$s = Get-Service -Name 'AppIDSvc'
if ($s.Status -ne 'Running') { Start-Service -Name 'AppIDSvc' }
$deadline = (Get-Date).AddSeconds(30)
do {
  Start-Sleep -Milliseconds 200
  $s = Get-Service -Name 'AppIDSvc'
} while ($s.Status -ne 'Running' -and (Get-Date) -lt $deadline)
if ($s.Status -ne 'Running') { throw "AppIDSvc not Running before apply" }
`)
	beforePID := appIDSvcPID(t)
	if beforePID == 0 {
		t.Fatal("AppIDSvc PID=0 before apply")
	}

	if code, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second); err != nil {
		t.Fatalf("pre-deny launch should succeed: exit=%d err=%v", code, err)
	}

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alDenyGUID: denyXML,
	}))
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	afterApplyPID := appIDSvcPID(t)
	if afterApplyPID != beforePID {
		t.Fatalf("AppIDSvc restarted on apply: pid before=%d after=%d", beforePID, afterApplyPID)
	}
	assertUserDeniedByAppLocker(t, user, pass, sid, probe, alDenyGUID)

	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 180*time.Second)
	afterFlushPID := appIDSvcPID(t)
	if afterFlushPID != beforePID {
		t.Fatalf("AppIDSvc restarted on teardown/flush: pid before=%d after=%d", beforePID, afterFlushPID)
	}
	deadline := time.Now().Add(90 * time.Second)
	var lastErr error
	for {
		_, lastErr = runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
		if lastErr == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after teardown+flush user still blocked: %v", lastErr)
		}
		time.Sleep(2 * time.Second)
	}
}

func TestAppLocker_ForeignRuleSurvivesTeardown(t *testing.T) {
	backupLocalGPO(t)
	backupAppLocker(t)
	user, _ := createStandardUser(t, "djal3_")
	sid := userSID(t, user)
	_, denyXML := prepareProbeExe(t, alDenyGUID, sid)

	// Seed a foreign Exe allow that is not ours.
	mustPowershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$xml = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
    <FilePathRule Id="%s" Name="Foreign Allow WinDir" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%%WINDIR%%\*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
'@
$path = Join-Path $env:TEMP ('dadjoke_al_foreign_' + [guid]::NewGuid().ToString() + '.xml')
Set-Content -Path $path -Value $xml -Encoding UTF8
Set-AppLockerPolicy -XmlPolicy $path
Remove-Item $path -Force
`, alForeignGUID))

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alDenyGUID: denyXML,
	}))
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	mock.SetDocument(2, e2eEmptyDoc())
	mock.waitApplied(t, 2, 180*time.Second)

	out := mustPowershell(t, `
$ErrorActionPreference='Stop'
$p = Get-AppLockerPolicy -Local
$xml = $p.ToXml()
Write-Output $xml
`)
	if !strings.Contains(strings.ToLower(out), strings.ToLower(alForeignGUID)) {
		t.Fatalf("foreign AppLocker rule missing after our teardown; xml=%s", out)
	}
	if strings.Contains(strings.ToLower(out), strings.ToLower(alDenyGUID)) {
		t.Fatalf("our deny still present after teardown; xml=%s", out)
	}
}

func TestAppLocker_UserWritablePathOnlyRefused(t *testing.T) {
	backupLocalGPO(t)
	backupAppLocker(t)
	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, withE2EAllowBaseline(map[string]string{
		alPathGUID: pathDenyRuleXML(alPathGUID, "S-1-5-21-1-2-3-1001", `%LOCALAPPDATA%\Games\cheat.exe`),
	}))
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	deadline := time.Now().Add(90 * time.Second)
	for {
		if mock.hasFactError() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expected policy.result error for user-writable path-only rule")
		}
		time.Sleep(200 * time.Millisecond)
	}
	mock.mu.Lock()
	beats := append([]policyHit(nil), mock.beats...)
	mock.mu.Unlock()
	for _, b := range beats {
		if b.Applied != 0 {
			t.Fatalf("applied advanced to %d on refused AppLocker document", b.Applied)
		}
	}
}
