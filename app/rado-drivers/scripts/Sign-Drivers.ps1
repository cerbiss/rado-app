<#
.SYNOPSIS
  Packages the built drivers into out\package and test-signs each .sys and catalog.

.PARAMETER Thumbprint
  Certificate in your store (see New-TestCertificate.ps1).

.PARAMETER SkipSigning
  Only package and build the catalogs, unsigned. Windows will not load these.
#>
[CmdletBinding()]
param(
    [string] $Thumbprint = '',
    [ValidateSet('Release', 'Debug')] [string] $Configuration = 'Release',
    [switch] $SkipSigning
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
$root = Split-Path -Parent $PSScriptRoot
if (-not $SkipSigning -and -not $Thumbprint) { throw 'Give -Thumbprint, or -SkipSigning.' }

$inf2cat = Get-KitTool 'Inf2Cat.exe' 'x86'
$signtool = Get-KitTool 'signtool.exe' 'x64'

function Invoke-Sign([string] $File) {
    if ($SkipSigning) { return }
    & $signtool sign /fd SHA256 /sha1 $Thumbprint /s My $File | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Signing $File failed." }
}

foreach ($name in $DriverNames) {
    $built = Join-Path $root "out\x64\$Configuration\$name"
    if (-not (Test-Path (Join-Path $built "$name.sys"))) { throw "$name is not built. Run Build-Drivers.ps1." }
    $package = Join-Path $root "out\package\$name"
    if (Test-Path $package) { Remove-Item -LiteralPath $package -Recurse -Force }
    New-Item -ItemType Directory -Force $package | Out-Null
    Copy-Item (Join-Path $built "$name.sys"), (Join-Path $built "$name.inf") $package

    # The binary is signed first: the catalog records its signed bytes.
    Invoke-Sign (Join-Path $package "$name.sys")
    & $inf2cat "/driver:$package" /os:10_X64 /uselocaltime | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Inf2Cat failed for $name." }
    Invoke-Sign (Join-Path $package "$name.cat")
    "$name packaged$(if ($SkipSigning) { ' (unsigned)' } else { ' and signed' }): $package"
}
if (-not $SkipSigning) { Copy-Item (Join-Path $root 'out\RadoTest.cer') (Join-Path $root 'out\package') }
