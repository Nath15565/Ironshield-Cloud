[CmdletBinding()]
param([switch]$RemovePolicy)

$ErrorActionPreference = "Stop"
$installRoot = Join-Path $env:ProgramFiles "IronShield"
$uninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\IronShield"

if (Test-Path -LiteralPath $installRoot) {
    $resolved = [System.IO.Path]::GetFullPath($installRoot)
    $programFiles = [System.IO.Path]::GetFullPath($env:ProgramFiles)
    if (-not $resolved.StartsWith($programFiles, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove a path outside Program Files: $resolved"
    }
    Remove-Item -LiteralPath $installRoot -Recurse -Force
}
if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey -Recurse -Force }
if ($RemovePolicy) {
    $policy = Join-Path $env:ProgramData "IronShield\policy.json"
    if (Test-Path -LiteralPath $policy) { Remove-Item -LiteralPath $policy -Force }
}
