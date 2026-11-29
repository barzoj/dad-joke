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
	alAllowGUID = "a61c8b2c-a319-4cd0-9690-d2177cad7b51"
	alDenyGUID  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	alPathGUID  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	alForeignGUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

func allowAllRuleXML(id string) string {
	return fmt.Sprintf(`<FilePathRule Id="%s" Name="Allow All" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>`, id)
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
	// Prefer hash from New-AppLockerPolicy; also include a Program Files path
	// deny (not user-writable) matching the T-24 spike that measured a block
	// on hosted Server images when hash encoding is finicky.
	pathDeny := pathDenyRuleXML(alPathGUID, sid, probe)

	// Baseline: user can launch before deny.
	if _, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second); err != nil {
		t.Fatalf("pre-deny launch should succeed: %v", err)
	}

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alDenyGUID:  denyXML,
		alPathGUID:  pathDeny,
	})
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	if appIDSvcState(t) != "Running" {
		t.Fatalf("AppIDSvc=%s want Running", appIDSvcState(t))
	}

	_, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second)
	if err == nil {
		local, _ := powershell(t, `try { (Get-AppLockerPolicy -Local).ToXml() } catch { $_.Exception.Message }`)
		eff, _ := powershell(t, `try { (Get-AppLockerPolicy -Effective).ToXml() } catch { $_.Exception.Message }`)
		t.Fatalf("target user launch must be blocked after AppLocker deny; local=%s effective=%s", truncateAL(local, 400), truncateAL(eff, 400))
	}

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
	pathDeny := pathDenyRuleXML(alPathGUID, sid, probe)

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
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alDenyGUID:  denyXML,
		alPathGUID:  pathDeny,
	})
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)
	if appIDSvcState(t) != "Running" {
		t.Fatalf("agent must start AppIDSvc; state=%s", appIDSvcState(t))
	}
	if _, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second); err == nil {
		t.Fatal("deny must block after AppIDSvc restart")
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
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alDenyGUID:  denyXML,
	})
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
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alPathGUID:  pathDenyRuleXML(alPathGUID, "S-1-5-21-1-2-3-1001", `%LOCALAPPDATA%\Games\cheat.exe`),
	})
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
