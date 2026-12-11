<#
.SYNOPSIS
  Builds and runs the user-mode tests of the driver code, with AddressSanitizer.
  Safe on any machine: nothing is installed and no driver is built or loaded.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual Studio with the C++ x64 tools was not found.' }

$out = Join-Path $root 'out\tests'
New-Item -ItemType Directory -Force $out | Out-Null

$build = @"
@echo off
call "$vs\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /W4 /WX /Zi /fsanitize=address /wd4996 /I"$root\include" "$root\tests\test_pure.c" /Fo"$out\\" /Fd"$out\\" /Fe"$out\test_pure.exe" || exit /b 1
"$out\test_pure.exe"
"@
$script = Join-Path $out 'run.cmd'
Set-Content -LiteralPath $script -Value $build -Encoding oem
& cmd.exe /d /c $script
exit $LASTEXITCODE
