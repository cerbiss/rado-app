<#
.SYNOPSIS
  Says whether this machine could load the RADO test drivers. Changes nothing.
  Some answers need an administrator PowerShell.
#>
. (Join-Path $PSScriptRoot 'Common.ps1')

function Show([string] $What, [string] $State, [string] $Need) {
    '{0,-26} {1,-14} {2}' -f $What, $State, $Need
}

$admin = Test-Administrator
Show 'Administrator' $admin 'needed to install'
Show 'Virtual machine' (Test-VirtualMachine) 'strongly advised'

$secureBoot = 'unknown'
if ($admin) {
    try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = 'not UEFI' }
}
Show 'Secure Boot' $secureBoot 'must be False to enable test signing'
Show 'Test signing' (Test-TestSigning) 'must be True (bcdedit /set testsigning on)'

$guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
$hvci = if ($guard) { $guard.SecurityServicesRunning -contains 2 } else { 'unknown' }
Show 'Memory integrity (HVCI)' $hvci 'False is simplest for test drivers'

foreach ($name in $DriverNames) {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    Show $name $(if ($service) { $service.Status } else { 'not installed' }) ''
}
$svc = Get-Service -Name RadoService -ErrorAction SilentlyContinue
Show 'RadoService' $(if ($svc) { $svc.Status } else { 'not installed' }) 'answers the drivers'
