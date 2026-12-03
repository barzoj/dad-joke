package policyapply

// AppIDPolicyConvertPowerShell returns Invoke-DadJokeAppIDPolicyConvert.
// Product Set/Flush and e2e AppLocker restore/clear prepend this so
// convert-until-fresh stays one implementation (issue #70 / #82).
//
// Callers stamp $convertStarted before Set-AppLockerPolicy / gpupdate, then
// Invoke-DadJokeAppIDPolicyConvert -Started $convertStarted. After each
// converter run, Exe.AppLocker mtime must be strictly newer than -Started;
// otherwise wait ~1s and re-run (bounded). Never Restart-Service AppIDSvc.
func AppIDPolicyConvertPowerShell() string {
	return appIDPolicyConvertFn
}

// appIDPolicyConvertFn is prepended to Set/Flush/e2e scripts. Converts XML
// AppLocker policy into the binary form appid.sys enforces. Prefer the SYSTEM
// scheduled task: direct AppIdPolicyConverter.exe returns ERROR_ACCESS_DENIED
// (5) for non-SYSTEM callers.
const appIDPolicyConvertFn = `
function Invoke-DadJokeAppIDPolicyConvert {
  param(
    [Parameter(Mandatory=$false)]
    [datetime]$Started
  )
  $ErrorActionPreference='Stop'
  $cache = Join-Path $env:WINDIR 'System32\AppLocker\Exe.AppLocker'
  if ($PSBoundParameters.ContainsKey('Started')) {
    $started = $Started
  } else {
    $started = Get-Date
  }
  $maxTries = 5
  $convTask = '\Microsoft\Windows\AppID\PolicyConverter'
  for ($try = 1; $try -le $maxTries; $try++) {
    $chg = & schtasks.exe /Change /TN $convTask /ENABLE 2>&1 | Out-String
    $run = & schtasks.exe /Run /TN $convTask 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
      $convExe = Join-Path $env:WINDIR 'System32\AppIdPolicyConverter.exe'
      if (-not (Test-Path -LiteralPath $convExe)) {
        throw "PolicyConverter schtasks failed exit=$LASTEXITCODE enable=$chg run=$run; converter exe missing"
      }
      $p = Start-Process -FilePath $convExe -Wait -PassThru -WindowStyle Hidden
      if ($null -ne $p.ExitCode -and $p.ExitCode -ne 0) {
        throw "PolicyConverter schtasks failed; AppIdPolicyConverter.exe exit=$($p.ExitCode) enable=$chg run=$run"
      }
    } else {
      $deadline = (Get-Date).AddSeconds(30)
      do {
        Start-Sleep -Milliseconds 400
        $st = (& schtasks.exe /Query /TN $convTask /FO LIST /V 2>&1 | Out-String)
        if ($st -match 'Status:\s+Ready' -or $st -match 'Status:\s+Disabled') { break }
      } while ((Get-Date) -lt $deadline)
    }
    if (Test-Path -LiteralPath $cache) {
      $mtime = (Get-Item -LiteralPath $cache).LastWriteTime
      if ($mtime -gt $started) { return }
    }
    if ($try -eq $maxTries) {
      throw ("AppLocker Exe.AppLocker cache still stale after {0} PolicyConverter runs (started={1})" -f $maxTries, $started.ToString('o'))
    }
    Start-Sleep -Seconds 1
  }
}
`
