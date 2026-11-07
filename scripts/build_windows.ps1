[CmdletBinding()]
param(
    [string]$Python = "python",
    [switch]$SkipPyInstallerInstall,
    [string]$SigningThumbprint,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$RequireSigning
)

$ErrorActionPreference = "Stop"

function Assert-UnderRoot {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$Path
    )
    $resolvedRoot = [System.IO.Path]::GetFullPath($Root)
    $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    if (-not $resolvedPath.StartsWith($resolvedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to operate outside repository root: $resolvedPath"
    }
}

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
$distRoot = Join-Path $repoRoot "dist"
$buildRoot = Join-Path $repoRoot "build"
$specPath = Join-Path $repoRoot "IronShield.spec"
$entryPoint = Join-Path $repoRoot "IronShield.pyw"
$readmePath = Join-Path $repoRoot "README.md"
$userGuidePath = Join-Path $repoRoot "docs\IronShield_0.4.0_Personal_Security_Control_Center.md"
$versionInfoPath = Join-Path $buildRoot "IronShield.version-info.txt"

Push-Location $repoRoot
try {
    Write-Host "Using Python:"
    & $Python --version

    & $Python -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('PyInstaller') else 1)"
    if ($LASTEXITCODE -ne 0) {
        if ($SkipPyInstallerInstall) {
            throw "PyInstaller is not installed. Re-run without -SkipPyInstallerInstall or install it manually."
        }
        Write-Host "Installing PyInstaller into the selected Python environment..."
        & $Python -m pip install --upgrade pyinstaller
    }

    foreach ($path in @($distRoot, $buildRoot, $specPath)) {
        if (Test-Path -LiteralPath $path) {
            Assert-UnderRoot -Root $repoRoot -Path $path
            Remove-Item -LiteralPath $path -Recurse -Force
        }
    }

    New-Item -ItemType Directory -Path $buildRoot -Force | Out-Null
    & $Python .\scripts\generate_windows_version_info.py $versionInfoPath
    if ($LASTEXITCODE -ne 0) { throw "Could not generate Windows version metadata." }

    & $Python -m PyInstaller `
        --noconfirm `
        --clean `
        --windowed `
        --onedir `
        --name IronShield `
        --paths $repoRoot `
        --version-file $versionInfoPath `
        $entryPoint

    & $Python -m PyInstaller `
        --noconfirm `
        --clean `
        --console `
        --onefile `
        --name IronShieldCLI `
        --paths $repoRoot `
        --distpath (Join-Path $distRoot "IronShield") `
        --workpath (Join-Path $buildRoot "IronShieldCLI") `
        --specpath $buildRoot `
        --version-file $versionInfoPath `
        (Join-Path $repoRoot "run_ironshield_cli.py")
    if ($LASTEXITCODE -ne 0) { throw "IronShieldCLI build failed." }

    $bundleRoot = Join-Path $distRoot "IronShield"
    $exePath = Join-Path $bundleRoot "IronShield.exe"
    $cliPath = Join-Path $bundleRoot "IronShieldCLI.exe"
    if (-not (Test-Path -LiteralPath $exePath)) {
        throw "Build finished but IronShield.exe was not found at $exePath"
    }
    if (-not (Test-Path -LiteralPath $cliPath)) {
        throw "Build finished but IronShieldCLI.exe was not found at $cliPath"
    }

    Copy-Item -LiteralPath $readmePath -Destination (Join-Path $bundleRoot "README.md") -Force
    $bundleDocs = Join-Path $bundleRoot "docs"
    New-Item -ItemType Directory -Path $bundleDocs -Force | Out-Null
    Copy-Item -LiteralPath $userGuidePath -Destination $bundleDocs -Force
    Copy-Item -LiteralPath (Join-Path $repoRoot 'deployment\intune\Uninstall-IronShield.ps1') -Destination $bundleRoot -Force

    if ($SigningThumbprint) {
        $signTool = Get-Command signtool.exe -ErrorAction SilentlyContinue
        if (-not $signTool) { throw "signtool.exe was not found. Install the Windows SDK before signing." }
        foreach ($signTarget in @($exePath, $cliPath)) {
            & $signTool.Source sign /sha1 $SigningThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $signTarget
            if ($LASTEXITCODE -ne 0) { throw "Authenticode signing failed for $signTarget." }
        }
    }
    elseif ($RequireSigning) {
        throw "-RequireSigning was specified but -SigningThumbprint was not supplied."
    }
    else {
        Write-Warning "Bundle is unsigned. Do not deploy this build as a workplace release."
    }

    & $Python .\scripts\generate_release_artifacts.py $bundleRoot
    if ($LASTEXITCODE -ne 0) { throw "Could not generate release integrity artifacts." }
    $validationArgs = @(".\scripts\validate_release_artifacts.py", $bundleRoot)
    if ($RequireSigning) { $validationArgs += "--require-signature" }
    & $Python @validationArgs
    if ($LASTEXITCODE -ne 0) { throw "Release artifact validation failed." }
    Write-Host ""
    Write-Host "IronShield Windows bundle created:"
    Write-Host $bundleRoot
    Write-Host ""
    Write-Host "Launch:"
    Write-Host $exePath
}
finally {
    Pop-Location
}
