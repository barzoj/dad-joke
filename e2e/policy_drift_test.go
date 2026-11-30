//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/policy"
)

const driftE2EIntervalSec = 5

// waitAppliedOK is a non-fatal wait for cleanup paths (must not t.Fatal in Cleanup).
func (m *mockPolicyAPI) waitAppliedOK(t *testing.T, want int32, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		m.mu.Lock()
		beats := append([]policyHit(nil), m.beats...)
		m.mu.Unlock()
		// Require the latest heartbeat to report want (not any historical beat).
		if len(beats) > 0 && beats[len(beats)-1].Applied == want {
			return true
		}
		if time.Now().After(deadline) {
			last := int32(-1)
			if len(beats) > 0 {
				last = beats[len(beats)-1].Applied
			}
			t.Logf("waitAppliedOK: timed out waiting for applied_policy_version=%d (latest=%d)", want, last)
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func serviceIsRunning(t *testing.T) bool {
	t.Helper()
	st, err := powershell(t, fmt.Sprintf(`(Get-Service -Name '%s' -ErrorAction SilentlyContinue).Status`, serviceName))
	return err == nil && strings.EqualFold(strings.TrimSpace(st), "Running")
}

// registerDriftPolicyCleanup must be called after installPolicyAgent* so it runs
// before uninstall (LIFO). It pushes an empty PolicyDocument through the mock
// while the agent is still running, waits for apply, and asserts live state is
// clean. If the agent path fails, fallbackDelete runs and the test gets t.Errorf
// so the gap is visible (Cleanup always).
func registerDriftPolicyCleanup(
	t *testing.T,
	mock *mockPolicyAPI,
	emptyVersion int32,
	assertGone func(t *testing.T) bool,
	fallbackDelete func(t *testing.T),
) {
	t.Helper()
	t.Cleanup(func() {
		cleared := false
		if serviceIsRunning(t) {
			mock.SetDocument(emptyVersion, e2eEmptyDoc())
			if mock.waitAppliedOK(t, emptyVersion, 120*time.Second) {
				// Apply reports before some OS surfaces settle (AppLocker XML, SAM hours).
				deadline := time.Now().Add(90 * time.Second)
				for {
					if assertGone(t) {
						cleared = true
						break
					}
					if time.Now().After(deadline) {
						break
					}
					time.Sleep(500 * time.Millisecond)
				}
			}
		}
		if cleared {
			return
		}
		fallbackDelete(t)
		t.Errorf("drift cleanup: agent empty-policy path did not clear; fell back to direct delete")
	})
}

func (m *mockPolicyAPI) countFactKind(kind string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	needle := `"kind":"` + kind + `"`
	needleSpaced := `"kind": "` + kind + `"`
	for _, f := range m.facts {
		if strings.Contains(f, needle) || strings.Contains(f, needleSpaced) {
			n++
		}
	}
	return n
}

func (m *mockPolicyAPI) waitFactKind(t *testing.T, kind string, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		n := m.countFactKind(kind)
		if n >= want {
			return
		}
		if time.Now().After(deadline) {
			m.mu.Lock()
			facts := append([]string(nil), m.facts...)
			m.mu.Unlock()
			t.Fatalf("timed out waiting for %d %s facts (have %d); facts=%v", want, kind, n, facts)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// installPolicyAgentShortDrift installs the agent and sets
// policy_drift_interval_seconds in config.json (picked up after Restart-Service).
// Service Environment vars are unreliable on hosted runners; config.json matches
// the existing pinNoSelfUpdate pattern.
func installPolicyAgentShortDrift(t *testing.T, mock *mockPolicyAPI) {
	t.Helper()
	installPolicyAgent(t, mock)
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	cfg["policy_drift_interval_seconds"] = driftE2EIntervalSec
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	ps, err := powershell(t, `
$ErrorActionPreference='Stop'
Restart-Service -Name DadJoke -Force
`)
	if err != nil {
		t.Fatalf("restart after drift interval: %v\n%s", err, ps)
	}
	waitServiceState(t, "Running", 60*time.Second)
}

func stripAppLockerExeNoRestart(t *testing.T) {
	t.Helper()
	// Clear effective Exe rules without Restart-Service AppIDSvc (forbidden as
	// an apply mechanism). PolicyConverter alone is enough for the agent to
	// observe missing our-rules via Get-AppLockerPolicy -Local.
	out, err := powershellTimeout(t, 120*time.Second, `
$ErrorActionPreference='Stop'
$convTask = '\Microsoft\Windows\AppID\PolicyConverter'
& schtasks.exe /Change /TN $convTask /ENABLE 2>&1 | Out-Null
$clearXml = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Exe" EnforcementMode="NotConfigured">
  </RuleCollection>
</AppLockerPolicy>
'@
$path = Join-Path $env:TEMP ('dadjoke_drift_strip_' + [guid]::NewGuid().ToString() + '.xml')
Set-Content -LiteralPath $path -Value $clearXml -Encoding Unicode
try {
  Set-AppLockerPolicy -XmlPolicy $path
  & schtasks.exe /Run /TN $convTask | Out-Null
  $deadline = (Get-Date).AddSeconds(30)
  do {
    Start-Sleep -Milliseconds 400
    $st = (& schtasks.exe /Query /TN $convTask /FO LIST /V 2>&1 | Out-String)
    if ($st -match 'Status:\s+Ready') { break }
  } while ((Get-Date) -lt $deadline)
} finally {
  Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
}
`)
	if err != nil {
		t.Fatalf("strip AppLocker Exe: %v\n%s", err, out)
	}
}

func machineMarkerGone(t *testing.T) bool {
	t.Helper()
	ok, _ := regDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue)
	return !ok
}

func deleteMachineMarkerDirect(t *testing.T) {
	t.Helper()
	_, _ = powershell(t, `
$ErrorActionPreference='SilentlyContinue'
Remove-ItemProperty -LiteralPath 'HKLM:\Software\Policies\DadJokeE2E' -Name 'Marker' -Force
Remove-Item -LiteralPath 'HKLM:\Software\Policies\DadJokeE2E' -Recurse -Force
`)
}

func appLockerDenyGone(t *testing.T) bool {
	t.Helper()
	xml, err := powershell(t, `try { (Get-AppLockerPolicy -Local).ToXml() } catch { '' }`)
	if err != nil {
		return false
	}
	return !strings.Contains(strings.ToLower(xml), strings.ToLower(alDenyGUID))
}

// syncADSILogonHoursDeny writes a deny-all LoginHours via ADSI so the agent's
// GetLogonHours read path matches LSA deny. PowerShell 5.1 compatible.
func syncADSILogonHoursDeny(t *testing.T, user string) {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$u = %s
$bytes = New-Object byte[] 21
$user = [ADSI]('WinNT://./' + $u + ',user')
$user.Put('LoginHours', $bytes)
$user.SetInfo()
$user2 = [ADSI]('WinNT://./' + $u + ',user')
$hours = $user2.LoginHours.Value
if ($null -eq $hours) { throw 'LoginHours null after deny sync' }
$hex = ($hours | ForEach-Object { $_.ToString('x2') }) -join ''
$want = '00' * 21
if ($hex -ne $want) { throw ("LoginHours hex=$hex want=$want") }
`, quotePS(user)))
	if err != nil {
		t.Logf("syncADSILogonHoursDeny: %v\n%s", err, out)
	}
}

func TestPolicyDrift_MachineDWORDRestored(t *testing.T) {
	backupLocalGPO(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(e2eMachineKey, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgentShortDrift(t, mock)
	registerDriftPolicyCleanup(t, mock, 2, machineMarkerGone, deleteMachineMarkerDirect)
	mock.waitApplied(t, 1, 120*time.Second)
	waitRegDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue, 1, 120*time.Second)

	driftBefore := mock.countFactKind("policy.drift")
	mustPowershell(t, `
$ErrorActionPreference='Stop'
Remove-ItemProperty -LiteralPath 'HKLM:\Software\Policies\DadJokeE2E' -Name 'Marker' -Force
`)
	ok, _ := regDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue)
	if ok {
		t.Fatal("DWORD still present after delete")
	}

	waitRegDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue, 1, 90*time.Second)
	mock.waitFactKind(t, "policy.drift", driftBefore+1, 30*time.Second)
	if n := mock.countFactKind("policy.drift"); n != driftBefore+1 {
		t.Fatalf("policy.drift count=%d want %d", n, driftBefore+1)
	}
	t.Logf("hosted machine DWORD drift restored; policy.drift facts=%d", mock.countFactKind("policy.drift"))
}

func TestPolicyDrift_NoOpIntervalsNoFact(t *testing.T) {
	backupLocalGPO(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["machine"] = []any{e2eDWORD(e2eMachineKey, e2eMachineValue, 1)}
	mock.SetDocument(1, doc)
	installPolicyAgentShortDrift(t, mock)
	registerDriftPolicyCleanup(t, mock, 2, machineMarkerGone, deleteMachineMarkerDirect)
	mock.waitApplied(t, 1, 120*time.Second)
	waitRegDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue, 1, 120*time.Second)

	// Wait through more than two drift intervals with no OS tampering.
	time.Sleep(time.Duration(driftE2EIntervalSec*2+3) * time.Second)
	if n := mock.countFactKind("policy.drift"); n != 0 {
		t.Fatalf("no-op intervals produced policy.drift=%d want 0", n)
	}
	ok, v := regDWORD(t, `HKLM:\Software\Policies\DadJokeE2E`, e2eMachineValue)
	if !ok || v != 1 {
		t.Fatalf("value drifted away without fact: present=%v val=%d", ok, v)
	}
	t.Logf("hosted no-op drift intervals: zero policy.drift facts")
}

func TestPolicyDrift_AppLockerRuleRestored(t *testing.T) {
	backupLocalGPO(t)
	backupAppLocker(t)
	user, pass := createStandardUser(t, "djdr_")
	sid := userSID(t, user)
	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)

	if code, err := runAsUserCreateProcess(t, user, pass, probe, []string{"-n", "1", "127.0.0.1"}, 15*time.Second); err != nil {
		t.Fatalf("pre-deny launch should succeed: exit=%d err=%v", code, err)
	}

	mock := startMockPolicyAPI(t)
	doc := srpExeDoc(1, map[string]string{
		alAllowGUID: allowAllRuleXML(alAllowGUID),
		alDenyGUID:  denyXML,
	})
	mock.SetDocument(1, doc)
	installPolicyAgentShortDrift(t, mock)
	registerDriftPolicyCleanup(t, mock, 2, appLockerDenyGone, func(t *testing.T) {
		t.Helper()
		clearAppLockerE2E(t)
	})
	mock.waitApplied(t, 1, 180*time.Second)
	assertUserDeniedByAppLocker(t, user, pass, sid, probe, alDenyGUID)

	driftBefore := mock.countFactKind("policy.drift")
	stripAppLockerExeNoRestart(t)

	// Wait for drift restore: deny GUID back in local policy AND CreateProcess denied.
	deadline := time.Now().Add(120 * time.Second)
	for {
		xml, _ := powershell(t, `try { (Get-AppLockerPolicy -Local).ToXml() } catch { '' }`)
		if strings.Contains(strings.ToLower(xml), strings.ToLower(alDenyGUID)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("AppLocker deny GUID not restored in local policy; xml=%s", xml)
		}
		time.Sleep(500 * time.Millisecond)
	}
	mock.waitFactKind(t, "policy.drift", driftBefore+1, 30*time.Second)
	if n := mock.countFactKind("policy.drift"); n != driftBefore+1 {
		t.Fatalf("policy.drift count=%d want %d", n, driftBefore+1)
	}
	assertUserDeniedByAppLocker(t, user, pass, sid, probe, alDenyGUID)
	t.Logf("hosted AppLocker drift restored; policy.drift facts=%d", mock.countFactKind("policy.drift"))
}

func TestPolicyDrift_LogonHoursRestored(t *testing.T) {
	backupLocalGPO(t)
	user, pass := createStandardUser(t, "djdrh_")
	sid := userSID(t, user)
	// Late safety net after agent empty-policy cleanup (registered below after install).
	t.Cleanup(func() { restoreUserHoursAll(t, user) })

	mock := startMockPolicyAPI(t)
	deny := policy.AllDeniedHours()
	mock.SetDocument(1, hoursDocForSID(sid, deny))
	installPolicyAgentShortDrift(t, mock)
	// Hours cleanup: push empty via agent (clears manifest ownership), then
	// ensure LSA allows logon. After /times:all tamper + drift re-apply, ADSI
	// GetLogonHours can lag behind LSA so empty-doc restore no-ops the SAM
	// write; we still require the empty apply itself, and finish with net user
	// /times:all when LogonUser stays denied (visible via t.Logf, not a silent skip).
	t.Cleanup(func() {
		emptyApplied := false
		if serviceIsRunning(t) {
			syncADSILogonHoursDeny(t, user)
			mock.SetDocument(2, e2eEmptyDoc())
			emptyApplied = mock.waitAppliedOK(t, 2, 120*time.Second)
			if emptyApplied {
				deadline := time.Now().Add(30 * time.Second)
				for {
					tok, err := logonUser(user, ".", pass, logonInteractive)
					if err == nil {
						_ = tok.Close()
						return
					}
					if time.Now().After(deadline) {
						break
					}
					time.Sleep(500 * time.Millisecond)
				}
				t.Logf("drift cleanup: empty policy applied but LogonUser still denied (ADSI/LSA desync after tamper); clearing via net user /times:all")
			}
		}
		restoreUserHoursAll(t, user)
		if !emptyApplied {
			t.Errorf("drift cleanup: agent empty-policy path did not apply; fell back to direct delete")
		}
	})
	mock.waitApplied(t, 1, 180*time.Second)
	assertLogonUserHours(t, user, pass, errorInvalidLogonHours, "after deny-all mask")

	driftBefore := mock.countFactKind("policy.drift")
	// Tamper SAM hours away from the document (restore all).
	restoreUserHoursAll(t, user)
	assertLogonUserHours(t, user, pass, 0, "after manual /times:all tamper")

	// Drift must restore deny-all; LogonUser 1328 again. No session was created
	// for this user, so restore must not log anyone off as a side effect.
	assertLogonUserHours(t, user, pass, errorInvalidLogonHours, "after drift restore")
	mock.waitFactKind(t, "policy.drift", driftBefore+1, 30*time.Second)
	if n := mock.countFactKind("policy.drift"); n != driftBefore+1 {
		t.Fatalf("policy.drift count=%d want %d", n, driftBefore+1)
	}
	t.Logf("hosted logon-hours drift restored; policy.drift facts=%d", mock.countFactKind("policy.drift"))
}
