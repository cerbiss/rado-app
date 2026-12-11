<#
.SYNOPSIS
  Installs and loads the test-signed drivers. TEST VIRTUAL MACHINES ONLY.

.DESCRIPTION
  Run from the copied out\package folder's parent, in an administrator PowerShell, after
  `bcdedit /set testsigning on` and a restart. Take a VM snapshot first: a fault in a
  kernel driver is a blue screen.

.PARAMETER IncludeElam
  Also install the early-launch driver. It starts at boot, so a fault there can stop the
  machine from booting.
#>
[CmdletBinding()]
param(
    # Defaults to out\package beside this folder.
    [string] $Package = '',
    [switch] $IncludeElam,
    [switch] $AllowPhysicalMachine
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-TestMachine -AllowPhysicalMachine:$AllowPhysicalMachine
# Not a parameter default: Windows PowerShell leaves $PSScriptRoot empty there under -File.
if (-not $Package) { $Package = Join-Path (Split-Path -Parent $PSScriptRoot) 'out\package' }
if (-not (Test-TestSigning)) { throw 'Test signing is off: bcdedit /set testsigning on, then restart.' }

$certificate = Join-Path $Package 'RadoTest.cer'
foreach ($store in 'Root', 'TrustedPublisher') {
    Import-Certificate -FilePath $certificate -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
}

$names = $DriverNames | Where-Object { $_ -ne 'rado_elam' -or $IncludeElam }
foreach ($name in $names) {
    & pnputil.exe /add-driver (Join-Path $Package "$name\$name.inf") /install
    # 3010: done, but a restart is wanted. The service check below is what counts.
    if ($LASTEXITCODE -notin 0, 259, 3010 -or -not (Get-Service -Name $name -ErrorAction SilentlyContinue) -and
        -not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
        throw "Installing $name failed (pnputil said $LASTEXITCODE)."
    }
}

& fltmc.exe load rado_fs
if ($LASTEXITCODE -ne 0) { Write-Warning 'rado_fs did not load. See the System event log.' }
& sc.exe start rado_wfp
if ($LASTEXITCODE -ne 0) { Write-Warning 'rado_wfp did not start. See the System event log.' }
if ($IncludeElam) { 'rado_elam starts at the next boot.' }
'Drivers installed. RadoService connects to them within a few seconds.'
