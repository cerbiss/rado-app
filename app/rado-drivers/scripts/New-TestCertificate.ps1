<#
.SYNOPSIS
  Creates a self-signed certificate for test-signing the drivers, in your own certificate
  store, and writes its public half to out\RadoTest.cer.

.DESCRIPTION
  A test signature is only accepted by a machine with test signing switched on that also
  trusts this certificate (Install-Drivers.ps1 does that on the test VM). The private key
  stays in your store and is never written to a file.
#>
[CmdletBinding()]
param([string] $Subject = 'CN=RADO Test Signing')
$ErrorActionPreference = 'Stop'
$out = Join-Path (Split-Path -Parent $PSScriptRoot) 'out'
New-Item -ItemType Directory -Force $out | Out-Null

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date) } | Select-Object -First 1
if (-not $cert) {
    # Code signing, plus the early-launch purpose rado_elam needs.
    $cert = New-SelfSignedCertificate -Type Custom -Subject $Subject -KeyUsage DigitalSignature `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(2) `
        -CertStoreLocation Cert:\CurrentUser\My `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.61.4.1', '2.5.29.19={text}')
}
Export-Certificate -Cert $cert -FilePath (Join-Path $out 'RadoTest.cer') | Out-Null

# The hash of the to-be-signed part, which the ELAM resource names.
$der = $cert.RawData
function Read-Length([int] $At) {
    $first = $der[$At]
    if ($first -lt 0x80) { return @(1, [int]$first) }
    $count = $first -band 0x7F
    $length = 0
    for ($i = 1; $i -le $count; $i++) { $length = $length * 256 + $der[$At + $i] }
    return @((1 + $count), $length)
}
$outer = Read-Length 1
$start = 1 + $outer[0]
$inner = Read-Length ($start + 1)
$size = 1 + $inner[0] + $inner[1]
$sha = [Security.Cryptography.SHA256]::Create()
$tbs = -join ($sha.ComputeHash($der, $start, $size) | ForEach-Object { $_.ToString('X2') })

"Thumbprint : $($cert.Thumbprint)"
"TBS SHA-256: $tbs   (Build-Drivers.ps1 -ElamCertHash)"
"Public part: $(Join-Path $out 'RadoTest.cer')"
