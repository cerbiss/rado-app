<#
.SYNOPSIS
  Installs or updates RADO on this computer from the release build: the service, and the
  app into Program Files with a Start menu shortcut. Run from an administrator PowerShell.

.DESCRIPTION
  Build first, from the app folder:
      npm run tauri build -- --no-bundle
      cargo build --release -p rado-svc
  The app asks for administrator rights once, when it starts. Changing settings then needs
  no further prompt.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell.'
}

$release = Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release'
$app = Join-Path $release 'rado.exe'
$service = Join-Path $release 'rado-svc.exe'
foreach ($file in $app, $service) {
    if (-not (Test-Path $file)) { throw "Not built: $file" }
}
$folder = Join-Path $env:ProgramFiles 'RADO Security Plus'

# Close RADO's own windows so the files can be replaced.
Get-Process rado -ErrorAction SilentlyContinue | Stop-Process -Force

& $service install
if ($LASTEXITCODE -ne 0) { throw 'RadoService could not be installed.' }
$installed = Join-Path $folder 'rado.exe'
Copy-Item -LiteralPath $app -Destination $installed -Force

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\RADO Security Plus.lnk'))
$shortcut.TargetPath = $installed
$shortcut.WorkingDirectory = $folder
$shortcut.Save()

Start-Sleep -Seconds 8
& (Join-Path $folder 'rado-svc.exe') status
''
"Installed. Start 'RADO Security Plus' from the Start menu and accept the administrator prompt."
Start-Process -FilePath $installed
