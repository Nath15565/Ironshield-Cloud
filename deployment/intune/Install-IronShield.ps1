[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourceBundle,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedManifestSha256,
    [string]$PolicyPath = (Join-Path $PSScriptRoot "workplace-pilot-policy.json")
)

$ErrorActionPreference = "Stop"
$installRoot = Join-Path $env:ProgramFiles "IronShield"
$dataRoot = Join-Path $env:ProgramData "IronShield"
$staging = Join-Path $env:ProgramData ("IronShield-install-" + [guid]::NewGuid().ToString("N"))
. (Join-Path $PSScriptRoot 'Test-IronShieldBundle.ps1')

if (-not (Test-Path -LiteralPath (Join-Path $SourceBundle "IronShield.exe")) -or -not (Test-Path -LiteralPath (Join-Path $SourceBundle "IronShieldCLI.exe"))) { throw "Source bundle is incomplete." }
if (-not (Test-Path -LiteralPath $PolicyPath)) { throw "Managed pilot policy was not found." }
Assert-IronShieldSignedBundle -Bundle $SourceBundle -ExpectedManifestSha256 $ExpectedManifestSha256

try {
    New-Item -ItemType Directory -Path $staging -Force | Out-Null
    & icacls.exe $staging /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the staging directory." }
    Copy-Item -LiteralPath $SourceBundle -Destination (Join-Path $staging "IronShield") -Recurse -Force
    Assert-IronShieldSignedBundle -Bundle (Join-Path $staging "IronShield") -ExpectedManifestSha256 $ExpectedManifestSha256
    & (Join-Path $staging "IronShield\IronShieldCLI.exe") --policy $PolicyPath health --json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Staged IronShield health check failed." }

    if (Test-Path -LiteralPath $installRoot) {
        $backup = "$installRoot.rollback"
        if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Recurse -Force }
        Move-Item -LiteralPath $installRoot -Destination $backup
    }
    Move-Item -LiteralPath (Join-Path $staging "IronShield") -Destination $installRoot
    New-Item -ItemType Directory -Path $dataRoot -Force | Out-Null
    Copy-Item -LiteralPath $PolicyPath -Destination (Join-Path $dataRoot "policy.json") -Force

    & icacls.exe $dataRoot /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the managed policy directory." }

    $uninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\IronShield"
    New-Item -Path $uninstallKey -Force | Out-Null
    $build = Get-Content -LiteralPath (Join-Path $installRoot "build-info.json") -Raw | ConvertFrom-Json
    Set-ItemProperty -Path $uninstallKey -Name DisplayName -Value "IronShield"
    Set-ItemProperty -Path $uninstallKey -Name DisplayVersion -Value $build.version
    Set-ItemProperty -Path $uninstallKey -Name Publisher -Value "IronShield"
    Set-ItemProperty -Path $uninstallKey -Name InstallLocation -Value $installRoot
    Set-ItemProperty -Path $uninstallKey -Name UninstallString -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$installRoot\Uninstall-IronShield.ps1`""
}
finally {
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
}
