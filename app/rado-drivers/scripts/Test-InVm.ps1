<#
.SYNOPSIS
  Checks the drivers and service together on a test VM, using only harmless test content.

.DESCRIPTION
  Needs RadoService installed, the drivers loaded and real-time protection on. It writes
  the industry's EICAR test file and a small document under your profile and removes them
  afterwards. The last check tries to stop the service and expects to be refused.
#>
[CmdletBinding()]
param([switch] $AllowPhysicalMachine)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-TestMachine -AllowPhysicalMachine:$AllowPhysicalMachine

$script:failed = 0
function Check([string] $What, [bool] $Passed, [string] $Detail = '') {
    if (-not $Passed) { $script:failed++ }
    '{0}  {1}  {2}' -f $(if ($Passed) { 'PASS' } else { 'FAIL' }), $What, $Detail
}

$svc = Join-Path $env:ProgramFiles 'RADO Security Plus\rado-svc.exe'
function Get-DriverStatus {
    $text = (& $svc status) -join "`n"
    ($text -split 'drivers: ', 2)[1] | ConvertFrom-Json
}

$status = Get-DriverStatus
Check 'file driver connected' ([bool]$status.fileDriver) $status.note
Check 'network driver connected' ([bool]$status.networkDriver)

$folder = Join-Path $env:USERPROFILE 'rado-vm-test'
New-Item -ItemType Directory -Force $folder | Out-Null
try {
    # Joined here so that this script is not itself the test file.
    $eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' + '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    $file = Join-Path $folder 'eicar.com'
    # Open it as the loader would. Starting it proves nothing: 64-bit Windows cannot run
    # a .com like this anyway. The writing handle stays open meanwhile, because the driver
    # reports a written file when it is closed and the service may then move it away.
    $code = 0
    $writer = [IO.File]::Open($file, 'CreateNew', 'Write', 'Read')
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($eicar)
        $writer.Write($bytes, 0, $bytes.Length)
        $writer.Flush($true)
        try {
            $rights = [Security.AccessControl.FileSystemRights]'ExecuteFile, Synchronize'
            [IO.FileStream]::new($file, 'Open', $rights, 'ReadWrite', 4096, 'None').Dispose()
        } catch {
            $code = $_.Exception.GetBaseException().HResult -band 0xFFFF
        }
    } finally {
        $writer.Dispose()
    }
    Check 'EICAR is refused for execution' ($code -eq 225) "Windows error $code (225: contains a virus)"

    $before = (Get-DriverStatus).documentsSaved
    $document = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'rado-vm-test.txt'
    [IO.File]::WriteAllText($document, 'first')
    [IO.File]::WriteAllText($document, 'second')
    Start-Sleep -Seconds 2
    Check 'a document is copied before it changes' ((Get-DriverStatus).documentsSaved -gt $before)
    Remove-Item -LiteralPath $document -Force

    $id = (Get-CimInstance Win32_Service -Filter "Name='RadoService'").ProcessId
    $stopped = $true
    try { Stop-Process -Id $id -Force -ErrorAction Stop } catch { $stopped = $false }
    Check 'an administrator cannot kill the service' (-not $stopped)
} finally {
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
}

''
"$script:failed check(s) failed. Network isolation and name blocking: see docs\KERNEL_DEV_GUIDE.md."
exit $script:failed
