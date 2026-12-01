# Shared Windows build helper for CI and Release.
# Documents the canonical -ldflags injection for compile-time metadata:
#   Version, Commit, ReleaseAPIURL in package internal/buildinfo.
# Also generates a Windows VERSIONINFO resource (via go-winres) from -Version
# before linking so Explorer / Task Manager show FileDescription, ProductName,
# CompanyName, FileVersion, etc. Generated *.syso files are not committed.
#
# Usage:
#   .\scripts\build.ps1 [-Version <ver>] [-Commit <sha>] [-Output <path>] [-ReleaseAPIURL <url>]
#
# Defaults: Version=0.0.1-dev, Commit=unknown (or current HEAD short SHA when available).

[CmdletBinding()]
param(
    [string]$Version = "0.0.1-dev",
    [string]$Commit = "",
    [string]$Output = "dad-joke.exe",
    [string]$ReleaseAPIURL = "https://api.github.com/repos/barzoj/dad-joke/releases/latest",
    # Optional build tags (e.g. e2ediag for Windows E2E IPC diagnostics).
    [string]$Tags = ""
)

$ErrorActionPreference = "Stop"

$pkg = "github.com/barzoj/dad-joke/internal/buildinfo"
$repoRoot = Split-Path -Parent $PSScriptRoot
$cmdDir = Join-Path $repoRoot "cmd\dad-joke"

if ([string]::IsNullOrWhiteSpace($Commit)) {
    try {
        $Commit = (git rev-parse --short HEAD 2>$null).Trim()
    } catch {
        $Commit = "unknown"
    }
    if ([string]::IsNullOrWhiteSpace($Commit)) {
        $Commit = "unknown"
    }
}

# Strip a leading v from tags when callers pass v0.0.1.
if ($Version -match '^v(.+)$') {
    $Version = $Matches[1]
}

$ldflags = @(
    "-X", "$pkg.Version=$Version",
    "-X", "$pkg.Commit=$Commit",
    "-X", "$pkg.ReleaseAPIURL=$ReleaseAPIURL"
) -join " "

$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"

# Generate rsrc_windows_amd64.syso next to main.go (gitignored). go build links it
# only for windows/amd64; omitting this step still allows plain go build/tests.
Write-Host "Generating VERSIONINFO (Version=$Version)"
Push-Location $cmdDir
try {
    & go tool go-winres make `
        --in "winres\winres.json" `
        --out "rsrc" `
        --arch "amd64" `
        --file-version $Version `
        --product-version $Version
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}

$tagArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Tags)) {
    $tagArgs = @("-tags", $Tags)
    Write-Host "Building $Output (Version=$Version Commit=$Commit Tags=$Tags)"
} else {
    Write-Host "Building $Output (Version=$Version Commit=$Commit)"
}
& go build -trimpath -ldflags $ldflags @tagArgs -o $Output ./cmd/dad-joke
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Built $Output"
