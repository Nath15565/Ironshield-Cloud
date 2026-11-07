function Get-IronShieldSha256 {
    param([Parameter(Mandatory = $true)][string]$Path)
    $stream = [System.IO.File]::OpenRead($Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [System.BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
    finally { $sha.Dispose(); $stream.Dispose() }
}

function Assert-IronShieldBundleFiles {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Bundle,
        [Parameter(Mandatory = $true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedManifestSha256,
        [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$LegacyUninstallerSha256
    )

    $root = (Resolve-Path -LiteralPath $Bundle -ErrorAction Stop).Path
    $manifestPath = Join-Path $root 'release-manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Release manifest is missing.' }
    $actualManifestHash = Get-IronShieldSha256 -Path $manifestPath
    if ($actualManifestHash -ine $ExpectedManifestSha256) { throw 'Release manifest does not match the approved release hash.' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($manifest.schema -ne 'ironshield.release-manifest.v1' -or -not $manifest.files) { throw 'Release manifest schema or file list is invalid.' }

    $listed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $manifest.files) {
        $relative = [string]$entry.path
        if (-not $relative -or $relative -match '[\\:]' -or $relative -match '(^/|//|(^|/)\.{1,2}(/|$))' -or
            [System.IO.Path]::IsPathRooted($relative) -or -not $listed.Add($relative)) {
            throw "Unsafe or duplicate release path: $relative"
        }
        $file = Join-Path $root ($relative.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Release file is missing: $relative" }
        $item = Get-Item -LiteralPath $file -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Release file is a reparse point: $relative" }
        if ($item.Length -ne [long]$entry.size -or (Get-IronShieldSha256 -Path $file) -ine [string]$entry.sha256) {
            throw "Release file size or hash mismatch: $relative"
        }
    }

    foreach ($item in Get-ChildItem -LiteralPath $root -Recurse -Force) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Release bundle contains a reparse point: $($item.FullName)" }
        if ($item.PSIsContainer) { continue }
        $relative = $item.FullName.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
        if ($relative -eq 'Uninstall-IronShield.ps1' -and -not $listed.Contains($relative) -and $LegacyUninstallerSha256) {
            if ((Get-IronShieldSha256 -Path $item.FullName) -ine $LegacyUninstallerSha256) {
                throw 'Legacy uninstaller does not match its approved hash.'
            }
            continue
        }
        if ($relative -ne 'release-manifest.json' -and -not $listed.Contains($relative)) {
            throw "Unlisted release file: $relative"
        }
    }
    foreach ($required in @('IronShield.exe', 'IronShieldCLI.exe', 'build-info.json')) {
        if (-not $listed.Contains($required)) { throw "Required release file is not listed: $required" }
    }
    if (-not $listed.Contains('Uninstall-IronShield.ps1') -and -not $LegacyUninstallerSha256) {
        throw 'Approved uninstaller is not listed in the release manifest.'
    }
}

function Assert-IronShieldSignedBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Bundle,
        [Parameter(Mandatory = $true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedManifestSha256,
        [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$LegacyUninstallerSha256
    )
    Assert-IronShieldBundleFiles -Bundle $Bundle -ExpectedManifestSha256 $ExpectedManifestSha256 -LegacyUninstallerSha256 $LegacyUninstallerSha256
    foreach ($executable in @('IronShield.exe', 'IronShieldCLI.exe')) {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $Bundle $executable)
        if ($signature.Status -ne 'Valid') { throw "Bundle signature is not valid for $executable`: $($signature.Status)" }
    }
}
