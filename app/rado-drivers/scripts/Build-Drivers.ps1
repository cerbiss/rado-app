<#
.SYNOPSIS
  Builds the RADO drivers. Compiles only: nothing is signed, installed or loaded, so it
  is safe on any machine with Visual Studio and the Windows Driver Kit.

.PARAMETER Analyze
  Also runs the compiler's static analysis (/analyze) with the driver rules.

.PARAMETER ElamCertHash
  SHA-256 of the to-be-signed part of your anti-malware signing certificate. Compiles
  the ELAM certificate resource into rado_elam.sys. Without it the resource is left out.
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')] [string] $Configuration = 'Release',
    [string[]] $Driver = @('rado_fs', 'rado_wfp', 'rado_elam'),
    [switch] $Analyze,
    [ValidatePattern('^$|^[0-9A-Fa-f]{64}$')] [string] $ElamCertHash = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw 'Visual Studio is not installed.' }

$msbuild = $null
foreach ($path in & $vswhere -all -products * -property installationPath) {
    $toolset = Join-Path $path 'MSBuild\Microsoft\VC\*\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0'
    $candidate = Join-Path $path 'MSBuild\Current\Bin\amd64\MSBuild.exe'
    if ((Test-Path $toolset) -and (Test-Path $candidate)) { $msbuild = $candidate; break }
}
if (-not $msbuild) { throw 'No Visual Studio with the Windows Driver Kit build tools was found.' }

if ($ElamCertHash) {
    $header = "#define RADO_ELAM_CERT_HASH L`"$($ElamCertHash.ToUpperInvariant())\0`""
    Set-Content -LiteralPath (Join-Path $root 'rado_elam\elam_cert.h') -Value $header -Encoding ascii
}

foreach ($name in $Driver) {
    $project = Join-Path $root "$name\$name.vcxproj"
    $arguments = @($project, '/nologo', '/m', '/v:minimal', '/t:Rebuild',
        "/p:Configuration=$Configuration", '/p:Platform=x64')
    if ($Analyze) { $arguments += '/p:RunCodeAnalysis=true' }
    # Passed even when empty, so an earlier value in the environment cannot leak in.
    $arguments += "/p:ElamCertHash=$ElamCertHash"
    Write-Host "== $name"
    & $msbuild @arguments
    if ($LASTEXITCODE -ne 0) { throw "$name failed to build." }
}

Get-ChildItem (Join-Path $root "out\x64\$Configuration") -Recurse -Include *.sys, *.inf |
    ForEach-Object { '{0,10:N0}  {1}' -f $_.Length, $_.FullName }
