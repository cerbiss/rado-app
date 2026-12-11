<#
.SYNOPSIS
  Writes the list of boot drivers rado_elam refuses (see include\rado_elam_policy.h).

.PARAMETER ImageHash
  Hex hashes of driver images, as Code Integrity computes them (the Authenticode hash).

.PARAMETER Thumbprint
  Hex certificate thumbprints of signers.

.PARAMETER Block
  Refuse listed drivers. Without it they are only logged (audit).

.PARAMETER OutFile
  Write the policy to a file and change nothing else.

.EXAMPLE
  .\Set-ElamPolicy.ps1 -ImageHash (Get-AppLockerFileInformation .\bad.sys).Hash.HashDataString
#>
[CmdletBinding()]
param(
    [string[]] $ImageHash = @(),
    [string[]] $Thumbprint = @(),
    [switch] $Block,
    [string] $OutFile = '',
    [switch] $AllowPhysicalMachine
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

function ConvertTo-Entry([string] $Hex, [uint32] $Type) {
    $clean = $Hex -replace '^0x', '' -replace '[\s:]', ''
    if ($clean -notmatch '^([0-9A-Fa-f]{2}){16,64}$') { throw "Not a hash: $Hex" }
    $bytes = [byte[]]::new($clean.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($clean.Substring(2 * $i, 2), 16) }
    $entry = [byte[]]::new(72)
    [BitConverter]::GetBytes($Type).CopyTo($entry, 0)
    [BitConverter]::GetBytes([uint32]$bytes.Length).CopyTo($entry, 4)
    $bytes.CopyTo($entry, 8)
    , $entry
}

$entries = @()
foreach ($hash in $ImageHash) { $entries += , (ConvertTo-Entry $hash 1) }
foreach ($hash in $Thumbprint) { $entries += , (ConvertTo-Entry $hash 2) }
if ($entries.Count -gt 800) { throw 'At most 800 entries fit.' }

$policy = [IO.MemoryStream]::new()
foreach ($word in 0x45444152, 1, [int][bool]$Block, $entries.Count) {
    $policy.Write([BitConverter]::GetBytes([uint32]$word), 0, 4)
}
foreach ($entry in $entries) { $policy.Write($entry, 0, $entry.Length) }
$bytes = $policy.ToArray()

if ($OutFile) {
    [IO.File]::WriteAllBytes($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile), $bytes)
    "$($entries.Count) entries written to $OutFile"
    return
}

Assert-TestMachine -AllowPhysicalMachine:$AllowPhysicalMachine
$loaded = Test-Path HKLM:\ELAM
if (-not $loaded) {
    & reg.exe load HKLM\ELAM "$env:SystemRoot\System32\config\ELAM" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'The ELAM hive could not be loaded.' }
}
try {
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('ELAM\RADO')
    try { $key.SetValue('Policy', $bytes, [Microsoft.Win32.RegistryValueKind]::Binary) } finally { $key.Close() }
    "$($entries.Count) entries, $(if ($Block) { 'blocking' } else { 'audit only' }). Read at the next boot."
} finally {
    if (-not $loaded) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        & reg.exe unload HKLM\ELAM | Out-Null
    }
}
