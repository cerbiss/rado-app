<#
.SYNOPSIS
  Tries the untested RADO drivers on THIS computer. A virtual machine is the better place:
  a fault in a driver is a blue screen, and unsaved work is lost.

.DESCRIPTION
  Run from an administrator PowerShell, and run it again after each restart it asks for.
  It switches on test signing, creates and trusts a test certificate, signs the drivers,
  installs RadoService and loads rado_fs and rado_wfp. The early-launch driver is left out:
  a fault there could stop Windows from starting.

  Secure Boot has to be off, which only you can do in the firmware settings. Games with
  kernel anti-cheat may refuse to run until it is back on and test signing is off.

.PARAMETER Undo
  Removes the drivers, the service and the certificate, and switches test signing off.

.PARAMETER Retry
  Load the drivers again although the PC stopped unexpectedly the last time.
#>
[CmdletBinding()]
param([switch] $Undo, [switch] $Retry)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
if (-not (Test-Administrator)) { throw 'Run this from an administrator PowerShell.' }

$drivers = Split-Path -Parent $PSScriptRoot
$built = Join-Path (Split-Path -Parent $drivers) 'target\release\rado-svc.exe'
$installed = Join-Path $env:ProgramFiles 'RADO Security Plus\rado-svc.exe'
$marker = Join-Path $env:ProgramData 'RADO\driver-trial.lock'

if ($Undo) {
    & (Join-Path $PSScriptRoot 'Uninstall-Drivers.ps1')
    if (Get-Service RadoService -ErrorAction SilentlyContinue) { & $installed uninstall }
    & bcdedit.exe /set testsigning off | Out-Null
    ''
    'Removed. Restart, then turn Secure Boot back on in the firmware settings.'
    return
}

$secureBoot = $false
try { $secureBoot = Confirm-SecureBootUEFI } catch { }
if ($secureBoot) {
    Write-Warning 'Secure Boot is on, so Windows will not load test-signed drivers.'
    'Turn it off in the firmware settings, then run this again. This command restarts straight into them:'
    '    shutdown /r /fw /t 0'
    return
}

if (-not (Test-TestSigning)) {
    & bcdedit.exe /set testsigning on | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Test signing could not be switched on.' }
    'Test signing is on from the next start. Restart, then run this again.'
    return
}

if ((Test-Path $marker) -and -not $Retry) {
    throw "This PC stopped unexpectedly while the drivers were on trial. Keep C:\Windows\MEMORY.DMP and C:\Windows\Minidump for diagnosis, or run again with -Retry."
}
foreach ($file in $built, (Join-Path $drivers 'out\x64\Release\rado_fs\rado_fs.sys'),
    (Join-Path $drivers 'out\x64\Release\rado_wfp\rado_wfp.sys'),
    (Join-Path $drivers 'out\x64\Release\rado_elam\rado_elam.sys')) {
    if (-not (Test-Path $file)) { throw "Not built: $file" }
}

try {
    Checkpoint-Computer -Description 'Before RADO drivers' -RestorePointType MODIFY_SETTINGS -WarningAction SilentlyContinue
} catch {
    Write-Warning "No restore point was made: $($_.Exception.Message)"
}
Remove-Item -LiteralPath $marker -ErrorAction SilentlyContinue

& (Join-Path $PSScriptRoot 'New-TestCertificate.ps1')
$certificate = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq 'CN=RADO Test Signing' -and $_.NotAfter -gt (Get-Date) } | Select-Object -First 1
& (Join-Path $PSScriptRoot 'Sign-Drivers.ps1') -Thumbprint $certificate.Thumbprint

& $built install
if ($LASTEXITCODE -ne 0) { throw 'RadoService could not be installed.' }
& (Join-Path $PSScriptRoot 'Install-Drivers.ps1') -AllowPhysicalMachine

Start-Sleep -Seconds 12
& $installed status

@'

Now close the RADO app, open it again and switch real-time protection on: until then the
drivers judge nothing. Then try:  .\Test-InVm.ps1 -AllowPhysicalMachine

If the PC blue-screens: it will not load the drivers again by itself. If Windows will not
start properly, use Safe Mode (the drivers do not load there) and run this with -Undo.
If RADO blocks your own build output, add the app\target folder under Exclusions.
'@
