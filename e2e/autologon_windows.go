//go:build e2e && windows

package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Temporary Winlogon AutoLogon helpers for Pro-gated E2E only.
// Never compiled into dad-joke.exe (e2e && windows build tag; package e2e_test).
// The product must never set AutoAdminLogon / DefaultPassword / ForceAutoLogon.

const winlogonKey = `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

// enableTempAutoLogon sets Winlogon AutoAdminLogon for a throwaway local user
// so the next console session end triggers an interactive logon. Registers
// t.Cleanup that always scrubs credentials and verifies they are gone (even
// when the HKU wait times out or the test panics).
//
// Control flow: go test must run in a non-console session (e.g. OpenSSH).
// logoffConsoleSession logs off only the console session; the SSH session
// that owns the test process keeps running.
func enableTempAutoLogon(t *testing.T, user, pass string) {
	t.Helper()
	mustPowershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$path = %s
Set-ItemProperty -LiteralPath $path -Name 'AutoAdminLogon' -Value '1' -Type String
Set-ItemProperty -LiteralPath $path -Name 'DefaultUserName' -Value %s -Type String
Set-ItemProperty -LiteralPath $path -Name 'DefaultDomainName' -Value $env:COMPUTERNAME -Type String
Set-ItemProperty -LiteralPath $path -Name 'DefaultPassword' -Value %s -Type String
# Re-logon after interactive logoff (not only at boot).
Set-ItemProperty -LiteralPath $path -Name 'ForceAutoLogon' -Value '1' -Type String
`, quotePS(winlogonKey), quotePS(user), quotePS(pass)))
	t.Cleanup(func() {
		scrubAutoLogon(t)
		assertAutoLogonScrubbed(t)
	})
}

func scrubAutoLogon(t *testing.T) {
	t.Helper()
	_, _ = powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$path = %s
Set-ItemProperty -LiteralPath $path -Name 'AutoAdminLogon' -Value '0' -Type String
Remove-ItemProperty -LiteralPath $path -Name 'DefaultPassword' -Force
Remove-ItemProperty -LiteralPath $path -Name 'ForceAutoLogon' -Force
# Leave DefaultUserName/DefaultDomainName empty so a leftover name cannot imply creds.
Set-ItemProperty -LiteralPath $path -Name 'DefaultUserName' -Value '' -Type String
Set-ItemProperty -LiteralPath $path -Name 'DefaultDomainName' -Value '' -Type String
`, quotePS(winlogonKey)))
}

func assertAutoLogonScrubbed(t *testing.T) {
	t.Helper()
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
$path = %s
$p = Get-ItemProperty -LiteralPath $path
$aa = [string]$p.AutoAdminLogon
$props = @(Get-Item -LiteralPath $path | Select-Object -ExpandProperty Property)
$hasPass = $props -contains 'DefaultPassword'
$force = ''
if ($props -contains 'ForceAutoLogon') { $force = [string]$p.ForceAutoLogon }
if ($aa -eq '1') { throw ("AutoAdminLogon still 1") }
if ($hasPass) { throw ("DefaultPassword still present") }
if ($force -eq '1') { throw ("ForceAutoLogon still 1") }
Write-Output ('ok|' + $aa + '|pass=' + $hasPass + '|force=' + $force)
`, quotePS(winlogonKey)))
	if err != nil {
		t.Fatalf("AutoLogon scrub verify failed: %v\n%s", err, out)
	}
}

// consoleSessionID returns the WTS session id for SESSIONNAME=console when it
// is Active or Connected. ok=false when the console is already at the login
// screen (no interactive console session).
func consoleSessionID(t *testing.T) (id uint32, username string, ok bool) {
	t.Helper()
	out, err := powershell(t, `
$ErrorActionPreference='SilentlyContinue'
# query session console: SESSIONNAME USERNAME ID STATE (columns vary with locale).
$query = @(query session console 2>&1)
foreach ($line in $query) {
  $line = ([string]$line).Trim()
  if ($line -eq '' -or $line -match 'SESSIONNAME') { continue }
  # query.exe prefixes the caller's own session with '>' (e.g. '>console').
  if ($line.StartsWith('>')) { $line = $line.Substring(1).Trim() }
  if ($line -match '(?i)^console\s+(\S+)\s+(\d+)\s+(\S+)') {
    $user = $Matches[1]
    $sid = [uint32]$Matches[2]
    $st = $Matches[3]
    if ($st -match '(?i)Active|Conn') {
      Write-Output ("FOUND|" + $sid + "|" + $user + "|" + $st)
      exit 0
    }
  }
  # No username column when disconnected at login screen: "console  ID  Disc"
  if ($line -match '(?i)^console\s+(\d+)\s+(\S+)') {
    Write-Output ("NONE|" + $Matches[1] + "|" + $Matches[2])
    exit 0
  }
}
Write-Output 'NONE'
`)
	if err != nil {
		t.Logf("query session console: %v\n%s", err, out)
		return 0, "", false
	}
	line := strings.TrimSpace(out)
	if strings.HasPrefix(line, "FOUND|") {
		parts := strings.Split(line, "|")
		if len(parts) >= 3 {
			var sess uint32
			if _, err := fmt.Sscanf(parts[1], "%d", &sess); err == nil {
				return sess, parts[2], true
			}
		}
	}
	return 0, "", false
}

func currentProcessSessionID(t *testing.T) uint32 {
	t.Helper()
	out := mustPowershell(t, `[System.Diagnostics.Process]::GetCurrentProcess().SessionId`)
	var id uint32
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &id); err != nil {
		t.Fatalf("process SessionId: %v (%q)", err, out)
	}
	return id
}

// logoffConsoleSession ends the interactive console session so Winlogon can
// AutoLogon the throwaway user. Refuses if go test is itself on the console
// (would kill the harness). SSH / non-console sessions survive.
func logoffConsoleSession(t *testing.T) {
	t.Helper()
	self := currentProcessSessionID(t)
	id, user, ok := consoleSessionID(t)
	if !ok {
		t.Fatal("no Active console session to log off; log a user on at the console first (test runs over SSH and only logs off SESSIONNAME=console)")
	}
	if id == self {
		t.Fatalf("go test is running in console session %d (user=%s); run this Pro test over SSH (non-console) so logoff does not kill the harness", id, user)
	}
	t.Logf("logging off console session %d user=%s (harness session=%d survives)", id, user, self)
	out, err := powershell(t, fmt.Sprintf(`
$ErrorActionPreference='Stop'
logoff %d
`, id))
	if err != nil {
		// logoff can return non-zero if the session is already gone; re-check.
		_, _, still := consoleSessionID(t)
		if still {
			t.Fatalf("logoff console session %d: %v\n%s", id, err, out)
		}
	}
}

func waitUserSessionActive(t *testing.T, user string, timeout time.Duration) uint32 {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		id, state, ok := findUserSession(t, user)
		if ok && strings.EqualFold(state, "Active") {
			return id
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s Active console logon (state ok=%v %q)", user, ok, state)
		}
		time.Sleep(2 * time.Second)
	}
}

func logoffUserSession(t *testing.T, user string) {
	t.Helper()
	id, state, ok := findUserSession(t, user)
	if !ok {
		return
	}
	t.Logf("logging off test user %s session=%d state=%s", user, id, state)
	_, _ = powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
logoff %d
`, id))
	deadline := time.Now().Add(60 * time.Second)
	for {
		if sessionGone(t, user) {
			return
		}
		if time.Now().After(deadline) {
			t.Logf("warning: session for %s still present after logoff", user)
			return
		}
		time.Sleep(1 * time.Second)
	}
}

// cleanupThrowawayLogonUser removes the interactive profile and per-user GPO
// after the account is logged off. Complements createStandardUser's net user
// /delete cleanup.
func cleanupThrowawayLogonUser(t *testing.T, user, sid string) {
	t.Helper()
	t.Cleanup(func() {
		logoffUserSession(t, user)
		_, _ = powershell(t, fmt.Sprintf(`
$ErrorActionPreference='SilentlyContinue'
$sid = %s
$user = %s
# Delete profile via Win32_UserProfile when present (net user /delete alone leaves NTUSER).
Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue |
  Where-Object { $_.SID -eq $sid } |
  ForEach-Object {
    try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch {}
  }
Remove-Item -LiteralPath ('C:\Users\' + $user) -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath ('C:\Windows\System32\GroupPolicyUsers\' + $sid) -Recurse -Force -ErrorAction SilentlyContinue
`, quotePS(sid), quotePS(user)))
	})
}
