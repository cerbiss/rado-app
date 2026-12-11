# RADO kernel drivers: developer guide

**State:** the three drivers compile with warnings as errors and pass the compiler's static
analysis. **None of them has ever been loaded.** Treat the first run as the first test: a
virtual machine with a snapshot, never a PC you care about.

| Driver | Kind | What it does |
|---|---|---|
| `rado_fs.sys` | minifilter, altitude 328765 | file, process, thread, image, registry and handle callbacks |
| `rado_wfp.sys` | WFP callouts | connection rules, host isolation, blocked server names |
| `rado_elam.sys` | early-launch | refuses listed boot drivers |

## 1. What you need

**To build** (any machine): Visual Studio with C++ x64 tools and the Spectre-mitigated
libraries, a Windows SDK, and the matching Windows Driver Kit with its Visual Studio
build tools.

**To load** (test VM): Windows 10 2004 or later, x64, Secure Boot **off** in the VM
settings, test signing on, a snapshot taken.

## 2. Build, test, sign

From `app/rado-drivers`:

```powershell
.\scripts\Test-Pure.ps1                    # parsers and matching, user mode, AddressSanitizer
.\scripts\Build-Drivers.ps1 -Analyze       # compile only; nothing is signed or loaded
.\scripts\New-TestCertificate.ps1          # a key in your own certificate store
.\scripts\Sign-Drivers.ps1 -Thumbprint <thumbprint>
```

Output: `out\package\` (signed drivers, catalogs, `RadoTest.cer`). The WDK's own automatic
signing is switched off in `Directory.Build.props`. `Sign-Drivers.ps1 -SkipSigning`
packages without a certificate (Windows will not load the result).

## 3. Prepare the VM

In an administrator PowerShell **inside the VM**, then restart:

```powershell
bcdedit /set testsigning on
```

For crash analysis, also enable kernel debugging or at least full memory dumps, and turn on
Driver Verifier for the RADO drivers once they load at all:

```powershell
verifier /standard /driver rado_fs.sys rado_wfp.sys
```

## 4. Install

Copy `app\rado-drivers` (with `out\package`) and a release `rado-svc.exe` to the VM.

```powershell
.\rado-svc.exe install
.\scripts\Install-Drivers.ps1              # add -IncludeElam only after the other two work
.\scripts\Test-DriverPrereqs.ps1
.\scripts\Test-InVm.ps1                    # real-time protection must be on
```

Remove with `.\scripts\Uninstall-Drivers.ps1`. If the VM cannot start, restore the
snapshot (or boot Safe Mode and delete the driver service).

The install, uninstall, ELAM and VM-test scripts refuse to run without administrator
rights, and all but uninstall refuse a machine that does not look virtual.

### On a real PC instead (not advised)

`.\scripts\Try-OnThisPc.ps1`, from an administrator PowerShell, does the signing and
install steps in one go and leaves the early-launch driver out. Build first
(`Build-Drivers.ps1` and `cargo build --release -p rado-svc`), turn Secure Boot off, and run
it again after each restart it asks for. `-Undo` reverses it. Games with kernel
anti-cheat may refuse to run meanwhile.

**Crash-loop guard.** The service writes `%ProgramData%\RADO\driver-trial.lock` before it
touches a driver, and removes it after ten stable minutes or a normal stop. If Windows goes
down in between, the next start loads nothing; delete the file, or run the script with
`-Retry`, to try again. A crash later than ten minutes is not caught: use Safe Mode.

## 5. Checks the test script does not make

| Check | How | Expected |
|---|---|---|
| Isolation | set `kernel.network_isolation = true` in `%ProgramData%\RADO\config.toml` | web requests fail, DNS still resolves; back after `false` |
| Name blocking | add a domain to `%ProgramData%\RADO\blocked-domains.txt` | HTTPS and HTTP to it are cut; history shows `blocked` |
| Registry guard | `kernel.registry_guard = "block"`, write a Run key with an unsigned tool | access denied |
| Driver blocklist | put a test driver's SHA-256 in `driver-blocklist.txt`, set `driver_blocklist = "block"` | loading it fails. **Verify this**: it relies on the loader opening the file with execute access |
| Slow service | suspend `rado-svc` in a debugger | programs start after 3 s (fail-open) |
| Unload | `fltmc unload rado_fs` while the service runs | refused when `self_protection` is on |

## 6. Settings and feature flags

Everything the drivers do is switched from `[kernel]` in `config.toml` (see
[ARCHITECTURE.md](ARCHITECTURE.md)); changing it needs an administrator. With real-time
protection off or paused, every check stops except self-protection and network isolation.

Two plain text files, read by the service from its data folder, one entry per line:

- `driver-blocklist.txt`: SHA-256 of exploitable drivers, optionally `;name`. Empty by
  default: RADO ships no list. The public LOLDrivers project is one source.
- `blocked-domains.txt`: names to cut off, subdomains included. At most 4096.

Build-time: `Build-Drivers.ps1 -ElamCertHash <hash>` compiles the
`MicrosoftElamCertificateInfo` resource into `rado_elam.sys`.

Early-launch list: `scripts\Set-ElamPolicy.ps1` writes it into the ELAM registry hive
(audit by default, `-Block` to refuse).

## 7. Design notes and known limits

**Failing open.** With no service connected, or no answer within `verdict_timeout_ms`,
everything is allowed. `block_on_timeout` refuses programs and scripts instead, never ones
under `\Windows\`.

**Execution is blocked at open.** `rado_fs` cancels an open that asks for execute access.
Image-load notifications cannot refuse anything and are only reported.

**Clean cache.** A verdict is remembered on the file's stream context and dropped by any
write, mapped write, rename or truncation. Its size is bounded by what Windows keeps open,
so there is no entry limit to configure.

**Document copies** are taken before the file is opened for change (earlier than a write,
and before a truncating open can destroy it). Files over 50 MB are not copied. Restoring
them is phase 3.

**Self-protection** strips handle rights from callers that are not SYSTEM. The service is
protected; the app window is not yet, because it has no protected install folder before
the phase 6 installer.

**Network.** The server name is read from the first outgoing segment only, so a ClientHello
split across segments, encrypted ClientHello and QUIC are not seen. Isolation re-judges
open connections on their next packet. Per-program rules exist in the driver, but nothing
sets them until the phase 4 firewall.

**Early launch** needs a certificate from Microsoft (Microsoft Virus Initiative) on a real
machine. Test signing accepts your own certificate with the early-launch purpose.

**Not done for a product:** an assigned altitude, WHQL or attestation signing, HLK tests,
Driver Verifier runs and measurements on more than one PC. `rado_fs` and `rado_wfp` have run on
one test PC; `rado_elam` has never been loaded.

**Anti-cheat.** Test signing makes games with kernel anti-cheat refuse to start; Roblox is
one. To get them back, run `scripts\Uninstall-Drivers.ps1`, then
`bcdedit /set testsigning off`, and restart. The service keeps working without the drivers.
