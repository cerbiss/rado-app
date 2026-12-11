<#
.SYNOPSIS
  Unloads and removes the RADO drivers. Safe to run if only some are installed.
#>
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'Common.ps1')
if (-not (Test-Administrator)) { throw 'Run this from an administrator PowerShell.' }

# With self-protection on, rado_fs refuses to unload while the service is connected.
$service = Get-Service RadoService -ErrorAction SilentlyContinue
$restart = $service -and $service.Status -eq 'Running'
if ($restart) { Stop-Service RadoService }

& fltmc.exe unload rado_fs
& sc.exe stop rado_wfp
foreach ($name in $DriverNames) {
    $package = Get-WindowsDriver -Online | Where-Object { $_.OriginalFileName -like "*\$name.inf" }
    foreach ($entry in $package) { & pnputil.exe /delete-driver $entry.Driver /uninstall }
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { & sc.exe delete $name }
}
# Stop trusting the test certificate.
foreach ($store in 'Root', 'TrustedPublisher') {
    Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_.Subject -eq 'CN=RADO Test Signing' } |
        Remove-Item
}
if ($restart) { Start-Service RadoService }
'Done. Restart to finish removing rado_elam if it was installed.'
