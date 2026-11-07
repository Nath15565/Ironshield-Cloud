[CmdletBinding()]
param([string]$RequiredVersion = "0.4.0")

$exe = Join-Path $env:ProgramFiles "IronShield\IronShield.exe"
$cli = Join-Path $env:ProgramFiles "IronShield\IronShieldCLI.exe"
$buildInfo = Join-Path $env:ProgramFiles "IronShield\build-info.json"
$policy = Join-Path $env:ProgramData "IronShield\policy.json"
if (-not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath $cli) -or -not (Test-Path -LiteralPath $buildInfo) -or -not (Test-Path -LiteralPath $policy)) { exit 1 }
$build = Get-Content -LiteralPath $buildInfo -Raw | ConvertFrom-Json
$signature = Get-AuthenticodeSignature -LiteralPath $exe
$cliSignature = Get-AuthenticodeSignature -LiteralPath $cli
if ($build.version -ne $RequiredVersion -or $signature.Status -ne "Valid" -or $cliSignature.Status -ne "Valid") { exit 1 }
Write-Output "IronShield $($build.version) is installed with a valid signature and managed policy."
exit 0
