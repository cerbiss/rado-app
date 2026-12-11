# Starts RADO, screenshots only its window, saves app\screenshot.png, closes it.
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class RadoShot {
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    public struct RECT { public int Left, Top, Right, Bottom; }
}
"@
[RadoShot]::SetProcessDPIAware() | Out-Null

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "target\release\rado.exe"
if (-not (Test-Path $exe)) { Write-Error "not built: $exe"; exit 1 }

$p = Start-Process -FilePath $exe -PassThru
$handle = [IntPtr]::Zero
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 500
    $p.Refresh()
    if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $handle = $p.MainWindowHandle; break }
}
if ($handle -eq [IntPtr]::Zero) { Write-Error "the window never appeared"; $p.Kill(); exit 1 }

[RadoShot]::ShowWindow($handle, 9) | Out-Null
[RadoShot]::SetForegroundWindow($handle) | Out-Null
Start-Sleep -Milliseconds 1500

$r = New-Object RadoShot+RECT
[RadoShot]::GetWindowRect($handle, [ref]$r) | Out-Null
$w = $r.Right - $r.Left
$h = $r.Bottom - $r.Top
$bmp = New-Object System.Drawing.Bitmap $w, $h
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($r.Left, $r.Top, 0, 0, $bmp.Size)
$g.Dispose()

$out = Join-Path $root "screenshot.png"
$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()

$p.CloseMainWindow() | Out-Null
Start-Sleep -Milliseconds 800
if (-not $p.HasExited) { $p.Kill() }
Write-Output "saved $out ($w x $h)"
