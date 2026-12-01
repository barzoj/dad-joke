# Verify dad-joke.exe embeds a Windows VERSIONINFO resource with expected fields.
# Used by Windows CI (E2E) and the release workflow before publishing assets.
#
# Usage:
#   .\scripts\verify-versioninfo.ps1 -Exe path\to\dad-joke.exe -Version 0.0.4

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Exe,
    [Parameter(Mandatory = $true)]
    [string]$Version
)

$ErrorActionPreference = "Stop"

if ($Version -match '^v(.+)$') {
    $Version = $Matches[1]
}

if (-not (Test-Path -LiteralPath $Exe)) {
    throw "exe not found: $Exe"
}

$vi = (Get-Item -LiteralPath $Exe).VersionInfo

# FileVersionInfo uses OriginalFilename; accept OriginalFileName if present.
$original = [string]$vi.OriginalFilename
if ([string]::IsNullOrWhiteSpace($original)) {
    $original = [string]$vi.OriginalFileName
}

$got = [ordered]@{
    FileDescription  = [string]$vi.FileDescription
    ProductName      = [string]$vi.ProductName
    CompanyName      = [string]$vi.CompanyName
    LegalCopyright   = [string]$vi.LegalCopyright
    OriginalFilename = $original
    FileVersion      = [string]$vi.FileVersion
    ProductVersion   = [string]$vi.ProductVersion
}

$expected = [ordered]@{
    FileDescription  = "Dad Joke Parental Control Agent"
    ProductName      = "Dad Joke"
    CompanyName      = "Barzoj B.V."
    LegalCopyright   = "Copyright (C) Barzoj B.V."
    OriginalFilename = "dad-joke.exe"
    FileVersion      = $Version
    ProductVersion   = $Version
}

$failures = @()
foreach ($name in $expected.Keys) {
    $g = $got[$name]
    $want = [string]$expected[$name]
    if ([string]::IsNullOrWhiteSpace($g)) {
        $failures += "${name}: empty (want $want)"
        continue
    }
    if ($g -ne $want) {
        $failures += "${name}: got '$g', want '$want'"
    }
}

$numeric = "{0}.{1}.{2}.{3}" -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
Write-Host ("VersionInfo check for {0} (Version={1}, numeric FileVersion={2})" -f $Exe, $Version, $numeric)
foreach ($name in $got.Keys) {
    Write-Host ("  {0}={1}" -f $name, $got[$name])
}

if ($failures.Count -gt 0) {
    Write-Host "VersionInfo mismatches:"
    $failures | ForEach-Object { Write-Host "  $_" }
    throw "VERSIONINFO verification failed"
}

Write-Host "VERSIONINFO OK"
