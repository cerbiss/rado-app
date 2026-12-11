# Shared checks for the scripts that change a machine. Dot-source this file.

$script:DriverNames = @('rado_fs', 'rado_wfp', 'rado_elam')

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-VirtualMachine {
    $system = Get-CimInstance Win32_ComputerSystem
    "$($system.Manufacturer) $($system.Model)" -match 'Virtual Machine|VMware|VirtualBox|innotek|QEMU|KVM|Parallels|Xen'
}

function Test-TestSigning {
    # How this boot started. bcdedit's answer is translated into the display language.
    (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions -match 'TESTSIGNING'
}

# An untested kernel driver can stop Windows from starting. These scripts refuse to run
# on a real computer unless told in words that it is meant.
function Assert-TestMachine([switch] $AllowPhysicalMachine) {
    if (-not (Test-Administrator)) { throw 'Run this from an administrator PowerShell.' }
    if (-not (Test-VirtualMachine) -and -not $AllowPhysicalMachine) {
        throw 'This does not look like a virtual machine. Use a VM with a snapshot. (-AllowPhysicalMachine overrides, at your own risk.)'
    }
}

function Get-KitTool([string] $Name, [string] $Arch) {
    $tool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\$Arch\$Name" -ErrorAction SilentlyContinue |
        Sort-Object FullName | Select-Object -Last 1
    if (-not $tool) { throw "$Name was not found in the Windows kits." }
    $tool.FullName
}
