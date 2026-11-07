[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedManifestSha256,
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$LegacyUninstallerSha256
)

$ErrorActionPreference = "Stop"
$installRoot = Join-Path $env:ProgramFiles "IronShield"
$backupRoot = "$installRoot.rollback"
$failedRoot = "$installRoot.failed"
$policy = Join-Path $env:ProgramData "IronShield\policy.json"
. (Join-Path $PSScriptRoot 'Test-IronShieldBundle.ps1')

if (-not (Test-Path -LiteralPath (Join-Path $backupRoot "IronShield.exe")) -or -not (Test-Path -LiteralPath (Join-Path $backupRoot "IronShieldCLI.exe"))) { throw "No rollback bundle is available." }
Assert-IronShieldSignedBundle -Bundle $backupRoot -ExpectedManifestSha256 $ExpectedManifestSha256 -LegacyUninstallerSha256 $LegacyUninstallerSha256
foreach ($path in @($installRoot, $backupRoot, $failedRoot)) {
    $resolved = [System.IO.Path]::GetFullPath($path)
    $programFiles = [System.IO.Path]::GetFullPath($env:ProgramFiles)
    if (-not $resolved.StartsWith($programFiles, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing rollback operation outside Program Files: $resolved"
    }
}
if (Test-Path -LiteralPath $failedRoot) { Remove-Item -LiteralPath $failedRoot -Recurse -Force }
Move-Item -LiteralPath $installRoot -Destination $failedRoot
try {
    Move-Item -LiteralPath $backupRoot -Destination $installRoot
    & (Join-Path $installRoot "IronShieldCLI.exe") --policy $policy health --json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Rolled-back version failed its managed health check." }
    Remove-Item -LiteralPath $failedRoot -Recurse -Force
}
catch {
    if (Test-Path -LiteralPath $installRoot) { Move-Item -LiteralPath $installRoot -Destination $backupRoot }
    if (Test-Path -LiteralPath $failedRoot) { Move-Item -LiteralPath $failedRoot -Destination $installRoot }
    throw
}
