[CmdletBinding()]
param(
    [string]$Python = ".\.venv-build\Scripts\python.exe",
    [ValidatePattern('^[a-z0-9-]+$')][string]$PreviewName = "scanner-accuracy"
)
$ErrorActionPreference = "Stop"
$accuracyRepo = Split-Path -Parent $PSScriptRoot
Push-Location $accuracyRepo
try {
    $accuracyBuild = Join-Path (Join-Path $accuracyRepo "build") $PreviewName
    $accuracyDist = Join-Path (Join-Path $accuracyRepo "dist") $PreviewName
    New-Item -ItemType Directory -Path $accuracyBuild -Force | Out-Null
    & $Python scripts/generate_windows_version_info.py (Join-Path $accuracyBuild "version-info.txt")
    if ($LASTEXITCODE -ne 0) { throw "Version metadata generation failed." }
    & $Python -m PyInstaller --noconfirm --windowed --onedir --name IronShield --paths $accuracyRepo --distpath $accuracyDist --workpath (Join-Path $accuracyBuild "gui") --specpath $accuracyBuild --version-file (Join-Path $accuracyBuild "version-info.txt") IronShield.pyw
    if ($LASTEXITCODE -ne 0) { throw "Preview GUI build failed." }
    $accuracyBundle = Join-Path $accuracyDist "IronShield"
    & $Python -m PyInstaller --noconfirm --console --onefile --name IronShieldCLI --paths $accuracyRepo --distpath $accuracyBundle --workpath (Join-Path $accuracyBuild "cli") --specpath $accuracyBuild --version-file (Join-Path $accuracyBuild "version-info.txt") run_ironshield_cli.py
    if ($LASTEXITCODE -ne 0) { throw "Preview CLI build failed." }
    Copy-Item -LiteralPath README.md -Destination $accuracyBundle
    Copy-Item -LiteralPath deployment\intune\Uninstall-IronShield.ps1 -Destination $accuracyBundle
    New-Item -ItemType Directory -Path (Join-Path $accuracyBundle "docs") -Force | Out-Null
    Get-ChildItem -LiteralPath docs -Filter *.md | Copy-Item -Destination (Join-Path $accuracyBundle "docs")
    & $Python scripts/generate_release_artifacts.py $accuracyBundle
    if ($LASTEXITCODE -ne 0) { throw "Preview integrity artifact generation failed." }
    & $Python scripts/validate_release_artifacts.py $accuracyBundle
    if ($LASTEXITCODE -ne 0) { throw "Preview integrity validation failed." }
    Write-Host "Unsigned scanner preview: $accuracyBundle"
}
finally { Pop-Location }
