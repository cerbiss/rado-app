//! Read-only kernel and driver integrity audit.
//!
//! Three views of the same machine are compared: what the Service Control Manager
//! declares, what the registry stores and what is actually loaded in the kernel.
//! Nothing here changes a service, a driver or a registry key: handles are opened
//! with query rights only, and closed again.

use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::script::Reason;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_MORE_DATA};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_ACTIVE, SERVICE_FILE_SYSTEM_DRIVER, SERVICE_INACTIVE, SERVICE_KERNEL_DRIVER, SERVICE_QUERY_CONFIG,
    SERVICE_RECOGNIZER_DRIVER, SERVICE_RUNNING,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Kernel, file-system and recognizer drivers: everything that loads into the kernel.
const DRIVER_TYPES: u32 = SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER | SERVICE_RECOGNIZER_DRIVER;

/// The registry walk stops after this many service keys, so a huge machine stays bounded.
const MAX_SERVICES: usize = 4000;

/// A driver bigger than this is not read for its imports.
const MAX_DRIVER_BYTES: u64 = 64 * 1024 * 1024;

/// At most this many driver files are parsed for imports during one audit.
const MAX_SCANNED_FILES: usize = 600;

/// The longest wide string copied from the OS; NT paths are shorter than this.
const MAX_WIDE: usize = 32768;

/// Kernel components the loader maps without a service entry of their own.
const KERNEL_IMAGES: [&str; 3] = ["win32k.sys", "win32kbase.sys", "win32kfull.sys"];

/// System drivers whose name alone is worth checking against their location.
const CORE_DRIVERS: [&str; 6] = ["ntfs.sys", "tcpip.sys", "afd.sys", "disk.sys", "fltmgr.sys", "ksecdd.sys"];

/// The names Windows signs its own components with. Not "Microsoft Windows Hardware
/// Compatibility Publisher", which signs other companies' drivers.
const WINDOWS_SIGNERS: [&str; 3] = ["Microsoft Windows", "Microsoft Windows Publisher", "Microsoft Corporation"];

/// Kernel imports that give a driver raw hardware or process power.
const DANGEROUS_IMPORTS: [&str; 6] =
    ["MmMapIoSpace", "ZwMapViewOfSection", "ZwOpenProcess", "ZwTerminateProcess", "__writemsr", "ObRegisterCallbacks"];

/// One driver service as the Service Control Manager sees it.
#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub name: String,
    pub display_name: String,
    /// `SERVICE_STATUS_PROCESS.dwCurrentState`; 4 is running.
    pub state: u32,
    /// `SERVICE_START_TYPE`: 0 boot, 1 system, 2 automatic, 3 demand, 4 disabled.
    pub start: u32,
    pub image_path: String,
    /// `SERVICE_KERNEL_DRIVER`, `SERVICE_FILE_SYSTEM_DRIVER` or `SERVICE_RECOGNIZER_DRIVER` bits.
    pub kind: u32,
}

/// One driver, from any of the three sources, with what was found about it.
#[derive(Debug, Clone, Serialize)]
pub struct DriverFinding {
    pub name: String,
    /// `SERVICE_STATUS_PROCESS.dwCurrentState`, when the SCM knows the service.
    pub state: Option<u32>,
    /// `SERVICE_START_TYPE`, from the SCM or the registry.
    pub start: Option<u32>,
    /// Normalized image path, when one could be resolved.
    pub path: Option<PathBuf>,
    /// Whether Windows vouches for the file, by its own signature or a system catalogue;
    /// `None` when it was not needed or not possible.
    pub signed: Option<bool>,
    /// The file name is on the curated vulnerable-driver list.
    pub byovd: bool,
    /// Loaded in the kernel with no service and no registry entry.
    pub unregistered: bool,
    /// A core driver name loaded from outside `System32\drivers`.
    pub masquerade: bool,
    /// Dangerous kernel functions this driver imports.
    pub dangerous_imports: Vec<String>,
    pub risk: u32,
    /// French and English explanations, matching `risk`.
    pub reasons: Vec<Reason>,
}

/// Machine-wide settings that decide whether unsigned drivers can load.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Integrity {
    /// UEFI Secure Boot state, from `SecureBoot\State` `UEFIValue` (1 = on).
    pub secure_boot: Option<bool>,
    /// `TESTSIGNING` in `SystemStartOptions`: Windows accepts test-signed drivers.
    pub test_signing: Option<bool>,
    /// Microsoft's vulnerable driver blocklist (`CI\Config`).
    pub vulnerable_driver_blocklist: Option<bool>,
    /// Device Guard virtualization-based security enabled.
    pub device_guard: Option<bool>,
    /// Hypervisor-enforced code integrity (memory integrity) enabled.
    pub hvci: Option<bool>,
}

/// Everything one kernel audit found.
#[derive(Debug, Clone, Serialize)]
pub struct Audit {
    pub elevated: bool,
    pub drivers: Vec<DriverFinding>,
    pub integrity: Integrity,
    /// Things that could not be read; access denied lands here.
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Path normalization
// ---------------------------------------------------------------------------------------------

/// The Windows folder, from the environment or the usual default.
fn windows_dir() -> String {
    std::env::var("SystemRoot")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_owned())
}

/// Resolves an `ImagePath`-style string to an absolute DOS path.
///
/// Understands `\SystemRoot\...`, `\??\C:\...`, `\DosDevices\...`, `\\?\...`,
/// `system32\...`, `%SystemRoot%\...`, root-relative (`\Windows\...`), relative and
/// quoted paths. Returns `None` when nothing can be made of it: an empty string, a
/// UNC path or an NT device path that would need volume mapping.
pub fn normalize_image_path(raw: &str) -> Option<String> {
    normalize_with(raw, &windows_dir())
}

/// The pure core of [`normalize_image_path`]: `windows` is the Windows folder,
/// such as `C:\Windows`, so tests need no environment.
fn normalize_with(raw: &str, windows: &str) -> Option<String> {
    let windows = windows.trim_end_matches('\\');
    if windows.len() < 2 || !windows.is_char_boundary(2) || windows.as_bytes()[1] != b':' {
        return None;
    }
    let drive = &windows[..2];

    let mut text = quoted(raw);
    if text.is_empty() {
        return None;
    }
    text = expand_known(&text, windows);
    text = text.replace('/', "\\");
    text = text.trim().trim_matches('\0').trim().to_owned();

    // NT prefixes written by the loader and by drivers.
    loop {
        let lower = text.to_ascii_lowercase();
        if lower.starts_with(r"\??\") {
            text = text[4..].to_owned();
        } else if lower.starts_with(r"\dosdevices\") {
            text = text[r"\DosDevices\".len()..].to_owned();
        } else if lower.starts_with(r"\\?\") {
            text = text[4..].to_owned();
        } else {
            break;
        }
    }
    // A quote may hide behind the prefix.
    text = quoted(&text);
    // Device, UNC and volume paths cannot be mapped to a drive without asking the kernel.
    let lower = text.to_ascii_lowercase();
    if text.starts_with(r"\\") || lower.starts_with(r"\device\") || lower.starts_with(r"unc\") {
        return None;
    }

    if let Some(rest) = take_prefix(&text, r"\systemroot") {
        text = join(windows, rest);
    } else if let Some(rest) = take_prefix(&text, "systemroot") {
        text = join(windows, rest);
    } else if let Some(rest) = take_prefix(&text, r"\system32") {
        text = join(&format!("{windows}\\System32"), rest);
    } else if let Some(rest) = take_prefix(&text, "system32") {
        text = join(&format!("{windows}\\System32"), rest);
    } else if text.starts_with('\\') {
        // Root-relative: `\Windows\...` lives on the system drive.
        text = format!("{drive}{text}");
    }

    // `C:foo.sys` means `C:\foo.sys`.
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() && (bytes.len() == 2 || bytes[2] != b'\\') {
        text.insert(2, '\\');
    }

    let has_drive = text.len() >= 2 && text.as_bytes()[1] == b':' && text.as_bytes()[0].is_ascii_alphabetic();
    if !has_drive {
        // Relative driver paths are resolved by the loader from `System32`.
        text = join(&format!("{windows}\\System32"), &text);
    }

    while text.contains("\\\\") {
        text = text.replace("\\\\", "\\");
    }
    let text = if text.len() > 3 { text.trim_end_matches('\\').to_owned() } else { text };
    (!text.is_empty()).then_some(text)
}

/// The path inside the first pair of quotes, or the whole text.
fn quoted(raw: &str) -> String {
    let text = raw.trim().trim_matches('\0').trim();
    let Some(rest) = text.strip_prefix('"') else { return text.to_owned() };
    match rest.find('"') {
        Some(end) => rest[..end].trim().to_owned(),
        None => rest.trim().to_owned(),
    }
}

/// Expands the variables service paths actually use. Unknown ones are kept.
fn expand_known(text: &str, windows: &str) -> String {
    let drive = &windows[..2];
    let text = replace_ci(text, "%SystemRoot%", windows);
    let text = replace_ci(&text, "%windir%", windows);
    replace_ci(&text, "%SystemDrive%", drive)
}

fn replace_ci(text: &str, needle: &str, with: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = find_ci(rest, needle) {
        out.push_str(&rest[..at]);
        out.push_str(with);
        rest = &rest[at + needle.len()..];
    }
    out.push_str(rest);
    out
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return Some(0);
    }
    (0..=hay.len().checked_sub(needle.len())?).find(|&at| hay[at..at + needle.len()].eq_ignore_ascii_case(needle))
}

/// Strips `prefix` (ASCII case-insensitive) when it starts the text and ends on a
/// path boundary. Returns the remainder.
fn take_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = &text[prefix.len()..];
    (rest.is_empty() || rest.starts_with('\\')).then_some(rest)
}

/// Appends `tail` under `base` with exactly one backslash between them.
fn join(base: &str, tail: &str) -> String {
    let base = base.trim_end_matches('\\');
    let tail = tail.trim_start_matches('\\');
    if tail.is_empty() {
        base.to_owned()
    } else {
        format!("{base}\\{tail}")
    }
}

/// Whether a normalized path is an absolute DOS path that may be probed safely.
fn is_resolved(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let bytes = text.as_bytes();
    bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' && !text.contains('%')
}

/// Case-folded key used to compare paths.
fn path_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

// ---------------------------------------------------------------------------------------------
// Service Control Manager
// ---------------------------------------------------------------------------------------------

/// Owns an SCM handle; it is closed however the function exits.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Copies a null-terminated wide string owned by the OS, with a hard length bound.
fn wide_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < MAX_WIDE && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Driver services declared by the Service Control Manager. Read-only.
fn services(errors: &mut Vec<String>) -> Vec<Service> {
    let mut found = Vec::new();
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if manager.is_null() {
            errors.push(format!("SCM : OpenSCManagerW a échoué / failed (code {})", GetLastError()));
            return found;
        }
        let manager = ScHandle(manager);

        let mut needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        // A first call without a buffer only asks for the size.
        EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            DRIVER_TYPES,
            SERVICE_ACTIVE | SERVICE_INACTIVE,
            std::ptr::null_mut(),
            0,
            &mut needed,
            &mut returned,
            &mut resume,
            std::ptr::null(),
        );
        // The SCM data of a normal machine is a few hundred kilobytes; the cap
        // only protects against a nonsensical size being reported.
        let mut size = (needed as usize).clamp(64 * 1024, 64 * 1024 * 1024);

        for _ in 0..64 {
            // u64 words keep ENUM_SERVICE_STATUS_PROCESSW properly aligned.
            let mut buffer = vec![0u64; size / 8 + 16];
            let bytes = (buffer.len() * 8) as u32;
            let mut more = 0u32;
            let mut count = 0u32;
            let ok = EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                DRIVER_TYPES,
                SERVICE_ACTIVE | SERVICE_INACTIVE,
                buffer.as_mut_ptr().cast(),
                bytes,
                &mut more,
                &mut count,
                &mut resume,
                std::ptr::null(),
            );
            let entries =
                std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize);
            for entry in entries {
                let name = wide_string(entry.lpServiceName);
                let handle = OpenServiceW(manager.0, entry.lpServiceName, SERVICE_QUERY_CONFIG);
                if handle.is_null() {
                    errors.push(format!("SCM : OpenServiceW({name}) a échoué / failed (code {})", GetLastError()));
                    continue;
                }
                let handle = ScHandle(handle);
                let mut config_needed = 0u32;
                QueryServiceConfigW(handle.0, std::ptr::null_mut(), 0, &mut config_needed);
                let mut config_buffer = vec![0u64; config_needed as usize / 8 + 16];
                let config_ptr = config_buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
                if QueryServiceConfigW(handle.0, config_ptr, (config_buffer.len() * 8) as u32, &mut config_needed) == 0 {
                    errors
                        .push(format!("SCM : QueryServiceConfigW({name}) a échoué / failed (code {})", GetLastError()));
                    continue;
                }
                let config = &*config_ptr;
                found.push(Service {
                    name,
                    display_name: wide_string(config.lpDisplayName),
                    state: entry.ServiceStatusProcess.dwCurrentState,
                    start: config.dwStartType,
                    image_path: wide_string(config.lpBinaryPathName),
                    kind: entry.ServiceStatusProcess.dwServiceType,
                });
            }
            if ok != 0 {
                break;
            }
            if GetLastError() != ERROR_MORE_DATA {
                errors.push(format!("SCM : EnumServicesStatusExW a échoué / failed (code {})", GetLastError()));
                break;
            }
            size = (more as usize).max(size * 2).min(64 * 1024 * 1024);
        }
    }
    found
}

// ---------------------------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------------------------

/// One `HKLM\SYSTEM\CurrentControlSet\Services\<name>` key, as read.
#[derive(Debug, Clone, Default)]
struct RegistryService {
    name: String,
    kind: Option<u32>,
    start: Option<u32>,
    image_path: Option<String>,
    group: Option<String>,
    display_name: Option<String>,
    /// Altitudes declared by the minifilter instances, when there are any.
    altitudes: Vec<String>,
}

/// Every service key under `CurrentControlSet\Services`, keyed by lowercased name.
fn registry_services(errors: &mut Vec<String>) -> HashMap<String, RegistryService> {
    let mut found = HashMap::new();
    let services = match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
    {
        Ok(key) => key,
        Err(error) => {
            errors.push(format!("Registre : Services illisible / registry Services unreadable: {error}"));
            return found;
        }
    };
    for (index, name) in services.enum_keys().filter_map(Result::ok).enumerate() {
        if index >= MAX_SERVICES {
            errors.push(format!("Registre : parcours arrêté à {MAX_SERVICES} services / walk capped at {MAX_SERVICES} services"));
            break;
        }
        let Ok(key) = services.open_subkey_with_flags(&name, KEY_READ) else { continue };
        let mut service = RegistryService { name: name.clone(), ..RegistryService::default() };
        service.kind = key.get_value("Type").ok();
        service.start = key.get_value("Start").ok();
        service.image_path = key.get_value("ImagePath").ok();
        service.group = key.get_value("Group").ok();
        service.display_name = key.get_value("DisplayName").ok();
        if let Ok(instances) = key.open_subkey_with_flags("Instances", KEY_READ) {
            for instance in instances.enum_keys().filter_map(Result::ok).take(32) {
                if let Ok(sub) = instances.open_subkey_with_flags(&instance, KEY_READ) {
                    if let Ok(altitude) = sub.get_value::<String, _>("Altitude") {
                        service.altitudes.push(altitude);
                    }
                }
            }
        }
        found.insert(name.to_lowercase(), service);
    }
    found
}

// ---------------------------------------------------------------------------------------------
// Loaded kernel modules
// ---------------------------------------------------------------------------------------------

/// Every module loaded in the kernel right now, as normalized paths.
fn loaded_modules(errors: &mut Vec<String>) -> Vec<PathBuf> {
    let mut found = Vec::new();
    unsafe {
        // One generous buffer, grown if a machine has more drivers: probing with
        // a null buffer is not reliable enough to size the array.
        let mut capacity = 8192usize;
        let mut bases: Vec<*mut std::ffi::c_void> = Vec::new();
        let mut count = 0usize;
        let mut last_error = 0u32;
        for _ in 0..4 {
            bases = vec![std::ptr::null_mut(); capacity];
            let bytes = (capacity * size_of::<*mut std::ffi::c_void>()) as u32;
            let mut needed = 0u32;
            if EnumDeviceDrivers(bases.as_mut_ptr(), bytes, &mut needed) != 0 {
                count = (needed as usize / size_of::<*mut std::ffi::c_void>()).min(capacity);
                break;
            }
            last_error = GetLastError();
            let wanted = needed as usize / size_of::<*mut std::ffi::c_void>();
            if wanted <= capacity {
                break;
            }
            capacity = wanted + 64;
        }
        if count == 0 {
            errors.push(format!("EnumDeviceDrivers a échoué / failed (code {last_error})"));
            return found;
        }
        let mut buffer = vec![0u16; MAX_WIDE];
        let mut hidden = 0usize;
        for base in bases.into_iter().take(count) {
            // Without elevation Windows reports the count but leaves the base
            // addresses null; a null base would name the kernel image.
            if base.is_null() {
                hidden += 1;
                continue;
            }
            let len = GetDeviceDriverFileNameW(base, buffer.as_mut_ptr(), buffer.len() as u32);
            if len == 0 {
                continue;
            }
            let raw = String::from_utf16_lossy(&buffer[..(len as usize).min(buffer.len())]);
            if let Some(path) = normalize_image_path(&raw) {
                found.push(PathBuf::from(path));
            }
        }
        if hidden == count {
            errors.push(
                "EnumDeviceDrivers : adresses masquées sans élévation / base addresses hidden without elevation"
                    .to_owned(),
            );
        }
    }
    let mut seen = HashSet::new();
    found.retain(|path| seen.insert(path_key(path)));
    found
}

// ---------------------------------------------------------------------------------------------
// Known vulnerable drivers (BYOVD)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct VulnerableList {
    #[serde(default)]
    file_names: Vec<String>,
}

static VULNERABLE_DRIVERS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    let list: VulnerableList = serde_json::from_str(include_str!("../vulnerable_drivers.json")).unwrap_or_default();
    list.file_names.into_iter().map(|name| name.to_lowercase()).collect()
});

/// Whether a driver file name is on the curated BYOVD list (case-insensitive).
pub fn is_vulnerable_driver(file_name: &str) -> bool {
    VULNERABLE_DRIVERS.contains(&file_name.to_lowercase())
}

// ---------------------------------------------------------------------------------------------
// Driver imports (goblin, never pe.rs, and the file is only read)
// ---------------------------------------------------------------------------------------------

/// The interesting imports of a driver binary. The file is parsed, never run.
fn dangerous_imports_of(path: &Path) -> Vec<String> {
    if !path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("sys")) {
        return Vec::new();
    }
    let Ok(meta) = std::fs::metadata(path) else { return Vec::new() };
    if !meta.is_file() || meta.len() > MAX_DRIVER_BYTES {
        return Vec::new();
    }
    let Ok(data) = std::fs::read(path) else { return Vec::new() };
    let Ok(pe) = goblin::pe::PE::parse(&data) else { return Vec::new() };
    let mut found: Vec<String> = Vec::new();
    for import in &pe.imports {
        let name = import.name.as_ref();
        if let Some(known) = DANGEROUS_IMPORTS.iter().find(|known| known.eq_ignore_ascii_case(name)) {
            if !found.iter().any(|have| have.eq_ignore_ascii_case(known)) {
                found.push((*known).to_owned());
            }
        }
    }
    found.sort();
    found
}

/// Reads each unique driver file once, keeping the result bounded.
fn import_cache<'a>(paths: impl Iterator<Item = &'a Path>) -> HashMap<String, Vec<String>> {
    let mut cache: HashMap<String, Vec<String>> = HashMap::new();
    for path in paths {
        if cache.len() >= MAX_SCANNED_FILES {
            break;
        }
        let key = path_key(path);
        if cache.contains_key(&key) {
            continue;
        }
        cache.insert(key, dangerous_imports_of(path));
    }
    cache
}

// ---------------------------------------------------------------------------------------------
// Integrity settings and elevation
// ---------------------------------------------------------------------------------------------

/// Whether this process runs with an elevated token.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// The system-wide settings that decide whether unsigned drivers can load.
fn integrity() -> Integrity {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let dword = |path: &str, name: &str| -> Option<u32> {
        hklm.open_subkey_with_flags(path, KEY_READ).ok()?.get_value(name).ok()
    };
    Integrity {
        // `UEFIValue` on some builds, `UEFISecureBootEnabled` on others.
        secure_boot: dword(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFIValue")
            .or_else(|| dword(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled"))
            .map(|value| value == 1),
        test_signing: hklm
            .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Control", KEY_READ)
            .ok()
            .and_then(|key| key.get_value::<String, _>("SystemStartOptions").ok())
            .map(|options| options.split_whitespace().any(|word| word.eq_ignore_ascii_case("TESTSIGNING"))),
        vulnerable_driver_blocklist: dword(r"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable")
            .map(|value| value != 0),
        device_guard: dword(r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity")
            .map(|value| value != 0),
        hvci: dword(
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        )
        .map(|value| value != 0),
    }
}

// ---------------------------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------------------------

/// Facts about one driver, gathered elsewhere with I/O so scoring stays pure.
struct Evidence<'a> {
    name: &'a str,
    /// The best-known normalized image path.
    path: Option<&'a Path>,
    /// Whether that file exists, when it could be probed.
    exists: Option<bool>,
    scm_path: Option<&'a str>,
    registry_path: Option<&'a str>,
    start: Option<u32>,
    imports: &'a [String],
    signed: Option<bool>,
    /// That signature is one Windows puts on its own components.
    windows_signed: bool,
    /// The module is the crash-dump copy Windows keeps of this signed driver.
    dump_of: Option<&'a str>,
    /// The module is loaded but has no service or registry entry.
    unregistered: bool,
    altitudes: &'a [String],
    group: Option<&'a str>,
    display_name: Option<&'a str>,
}

/// The scoring result for one driver.
#[derive(Debug, Default)]
struct Verdict {
    risk: u32,
    reasons: Vec<Reason>,
    byovd: bool,
    masquerade: bool,
}

impl Verdict {
    fn add(&mut self, points: u32, fr: impl Into<String>, en: impl Into<String>) {
        self.risk += points;
        self.reasons.push(Reason { points, fr: fr.into(), en: en.into() });
    }

    /// Context that explains a finding without adding to its score.
    fn context(&mut self, fr: impl Into<String>, en: impl Into<String>) {
        self.reasons.push(Reason { points: 0, fr: fr.into(), en: en.into() });
    }
}

/// What a missing binary costs: worse for a service that starts at boot.
fn missing_points(start: Option<u32>) -> u32 {
    match start {
        Some(0..=2) => 4,
        Some(3) => 2,
        Some(4) => 1,
        _ => 2,
    }
}

/// Raw kernel imports cost points unless the driver carries a valid signature.
fn import_points(count: usize, signed: Option<bool>) -> u32 {
    if signed == Some(true) {
        return 0;
    }
    (count as u32 * 4).min(12)
}

/// Whether a core driver name is loaded from outside `System32\drivers`.
fn is_masquerade(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else { return false };
    CORE_DRIVERS.iter().any(|core| core.eq_ignore_ascii_case(name)) && !is_system_drivers_dir(path)
}

/// Whether the file sits exactly in `%SystemRoot%\System32\drivers`.
fn is_system_drivers_dir(path: &Path) -> bool {
    let expected = PathBuf::from(windows_dir()).join("System32").join("drivers");
    path.parent()
        .is_some_and(|parent| parent.to_string_lossy().eq_ignore_ascii_case(&expected.to_string_lossy()))
}

/// Whether a module sits in a folder Windows itself loads drivers from.
fn is_windows_driver_location(path: &Path) -> bool {
    if !is_under_windows(path) {
        return false;
    }
    let text = path.to_string_lossy().to_ascii_lowercase();
    text.contains(r"\system32\drivers\") || text.contains(r"\system32\driverstore\")
}

/// Whether the path is inside the Windows folder.
fn is_under_windows(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let windows = windows_dir();
    let windows = windows.trim_end_matches('\\');
    match text.get(..windows.len()) {
        Some(head) if head.eq_ignore_ascii_case(windows) => {
            let rest = &text[windows.len()..];
            rest.is_empty() || rest.starts_with('\\')
        }
        _ => false,
    }
}

/// Whether the file is under `%SystemRoot%\System32`.
fn is_under_system32(path: &Path) -> bool {
    let system = PathBuf::from(windows_dir()).join("System32");
    let system = format!("{}\\", system.to_string_lossy().to_lowercase());
    path_key(path).starts_with(&system)
}

/// A folder that programs without administrator rights can write to and that no
/// installer keeps drivers in: a user's folders and the temporary folders.
fn is_user_folder(path: &Path) -> bool {
    let text = path_key(path);
    let temp = format!("{}\\temp\\", windows_dir().trim_end_matches('\\').to_lowercase());
    (text.get(1..).is_some_and(|rest| rest.starts_with(r":\users\")) && !text.contains(r"\appdata\local\programs\"))
        || text.starts_with(&temp)
}

/// Where installed programs keep their files, including per-user installs.
fn is_install_folder(path: &Path) -> bool {
    let text = path_key(path);
    let Some(rest) = text.get(1..) else { return false };
    rest.starts_with(r":\program files\")
        || rest.starts_with(r":\program files (x86)\")
        || rest.starts_with(r":\programdata\")
        || text.contains(r"\appdata\local\programs\")
}

/// What Windows says about a file: whether it vouches for it, and whether the signer
/// is Windows itself. Catalogue signatures count, which is how most of Windows is signed.
fn vouch(path: &Path) -> (bool, bool) {
    let signature = crate::trust::inspect_cached(path, None);
    let signed = signature.status == crate::trust::Status::Verified;
    let windows = signed
        && signature
            .signer
            .as_deref()
            .is_some_and(|signer| WINDOWS_SIGNERS.iter().any(|known| signer.eq_ignore_ascii_case(known)));
    (signed, windows)
}

/// Windows loads copies of the disk drivers named `dump_<driver>.sys` for crash dumps.
/// No such file exists; this names the real driver when it is there and signed.
fn dump_original(path: &Path) -> Option<String> {
    if !is_system_drivers_dir(path) || path.is_file() {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let original = name.get(5..).filter(|_| name[..5].eq_ignore_ascii_case("dump_"))?;
    let file = path.with_file_name(original);
    (file.is_file() && vouch(&file).0).then(|| original.to_owned())
}

/// Scores one driver from its facts alone: no file or registry access.
fn judge(evidence: &Evidence) -> Verdict {
    let mut verdict = Verdict::default();
    let file_name = evidence
        .path
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| {
            if evidence.name.to_ascii_lowercase().ends_with(".sys") {
                evidence.name.to_owned()
            } else {
                format!("{}.sys", evidence.name)
            }
        });

    // The SCM and the registry should describe the same image.
    if let (Some(scm), Some(registry)) = (evidence.scm_path, evidence.registry_path) {
        if let (Some(scm), Some(registry)) = (normalize_image_path(scm), normalize_image_path(registry)) {
            if !scm.eq_ignore_ascii_case(&registry) {
                verdict.add(
                    8,
                    "Chemin d’image différent entre le registre et le SCM",
                    "Image path differs between the registry and the SCM",
                );
            }
        }
    }

    // Windows loads many of its own helper modules because another driver imports
    // them, so they have no service entry; the same goes for its crash-dump copies.
    let inbox_module = evidence.windows_signed && evidence.path.is_some_and(is_under_system32);
    if evidence.unregistered && !inbox_module && evidence.dump_of.is_none() {
        verdict.add(6, "Chargé sans service ni entrée de registre", "Loaded without a service or registry entry");
    }

    match (evidence.path, evidence.exists) {
        (Some(_), Some(false)) if evidence.dump_of.is_none() => {
            let points = missing_points(evidence.start);
            verdict.add(points, "Le binaire du service est absent", "The service binary is missing");
        }
        _ => {}
    }

    if let Some(path) = evidence.path {
        if is_masquerade(path) {
            verdict.masquerade = true;
            verdict.add(
                10,
                "Nom de pilote système chargé hors de System32\\drivers",
                "Core driver name loaded outside System32\\drivers",
            );
        }
        let signed = evidence.signed == Some(true);
        // A driver run from someone's folders or a temporary folder, with nothing to
        // vouch for it, is how driver loaders work, and stays so once the file is gone.
        if !signed && is_resolved(path) && is_user_folder(path) {
            verdict.add(
                6,
                "Pilote non signé enregistré depuis un dossier utilisateur ou temporaire",
                "Unsigned driver registered from a user or temporary folder",
            );
        }
        let sys = path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("sys"));
        if !signed && !sys && is_resolved(path) && !is_under_system32(path) {
            verdict.add(4, "L’image du pilote n’est pas un fichier .sys", "The driver image is not a .sys file");
        }
        // A live driver outside the Windows folder is unusual unless an installed,
        // signed program brought it; a missing one is covered by the reason above.
        if !(evidence.unregistered || signed && is_install_folder(path))
            && evidence.exists == Some(true)
            && evidence.start != Some(4)
            && is_resolved(path)
            && !is_under_windows(path)
        {
            verdict.add(2, "Image du pilote hors du dossier Windows", "Driver image outside the Windows folder");
        }
    }

    if is_vulnerable_driver(&file_name) {
        verdict.byovd = true;
        verdict.add(8, "Pilote vulnérable connu, souvent détourné (BYOVD)", "Known vulnerable driver, often abused (BYOVD)");
    }

    if !evidence.imports.is_empty() {
        let points = import_points(evidence.imports.len(), evidence.signed);
        if points > 0 {
            let names = evidence.imports.join(", ");
            verdict.add(
                points,
                format!("Importe des fonctions noyau dangereuses : {names}"),
                format!("Imports dangerous kernel functions: {names}"),
            );
        }
    }

    if let Some(original) = evidence.dump_of {
        verdict.context(
            format!("Copie de {original} gardée par Windows pour les vidages mémoire"),
            format!("The copy of {original} Windows keeps for crash dumps"),
        );
    }

    if verdict.risk > 0 {
        let mut fr = Vec::new();
        let mut en = Vec::new();
        for altitude in evidence.altitudes {
            fr.push(format!("minifiltre altitude {altitude}"));
            en.push(format!("minifilter altitude {altitude}"));
        }
        if let Some(group) = evidence.group.filter(|group| !group.is_empty()) {
            fr.push(format!("groupe {group}"));
            en.push(format!("group {group}"));
        }
        if let Some(display) = evidence.display_name.filter(|display| !display.is_empty()) {
            fr.push(format!("nom « {display} »"));
            en.push(format!("name \"{display}\""));
        }
        if !fr.is_empty() {
            verdict.context(format!("Détails : {}", fr.join(", ")), format!("Details: {}", en.join(", ")));
        }
    }
    verdict
}

// ---------------------------------------------------------------------------------------------
// Cross-check
// ---------------------------------------------------------------------------------------------

/// One service merged from the SCM and the registry views.
#[derive(Default)]
struct Entry {
    name: String,
    scm: Option<Service>,
    registry: Option<RegistryService>,
}

/// The normalized image path an entry points at, SCM first.
fn entry_path(entry: &Entry) -> Option<PathBuf> {
    let scm = entry.scm.as_ref().map(|service| service.image_path.as_str()).filter(|path| !path.trim().is_empty());
    let registry =
        entry.registry.as_ref().and_then(|service| service.image_path.as_deref()).filter(|path| !path.trim().is_empty());
    scm.and_then(normalize_image_path).or_else(|| registry.and_then(normalize_image_path)).map(PathBuf::from)
}

/// Kernel components that are loaded without any service entry.
fn is_kernel_image(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else { return true };
    let extension = path.extension().and_then(|extension| extension.to_str()).unwrap_or("");
    if !extension.eq_ignore_ascii_case("sys") {
        // .exe and .dll kernel modules are not driver services.
        return true;
    }
    KERNEL_IMAGES.iter().any(|image| image.eq_ignore_ascii_case(name))
}

fn finding(entry: &Entry, imports: &HashMap<String, Vec<String>>) -> DriverFinding {
    let scm = entry.scm.as_ref();
    let registry = entry.registry.as_ref();
    let scm_path = scm.map(|service| service.image_path.clone()).filter(|path| !path.trim().is_empty());
    let registry_path = registry.and_then(|service| service.image_path.clone()).filter(|path| !path.trim().is_empty());
    let path = entry_path(entry);
    let exists = path.as_ref().filter(|path| is_resolved(path)).map(|path| path.is_file());
    let start = scm.map(|service| service.start).or_else(|| registry.and_then(|service| service.start));
    let state = scm.map(|service| service.state);
    let empty = Vec::new();
    let found_imports = path.as_ref().and_then(|path| imports.get(&path_key(path))).unwrap_or(&empty).clone();
    let altitudes = registry.map(|service| service.altitudes.as_slice()).unwrap_or(&[]);

    let mut evidence = Evidence {
        name: &entry.name,
        path: path.as_deref(),
        exists,
        scm_path: scm_path.as_deref(),
        registry_path: registry_path.as_deref(),
        start,
        imports: &found_imports,
        signed: None,
        windows_signed: false,
        dump_of: None,
        unregistered: false,
        altitudes,
        group: registry.and_then(|service| service.group.as_deref()),
        display_name: registry.and_then(|service| service.display_name.as_deref()),
    };
    let preliminary = judge(&evidence);
    if exists == Some(true) && (preliminary.risk > 0 || !found_imports.is_empty()) {
        if let Some(path) = path.as_deref() {
            let (signed, windows) = vouch(path);
            evidence.signed = Some(signed);
            evidence.windows_signed = windows;
        }
    }
    let verdict = judge(&evidence);
    let signed = evidence.signed;

    DriverFinding {
        name: entry.name.clone(),
        state,
        start,
        path,
        signed,
        byovd: verdict.byovd,
        unregistered: false,
        masquerade: verdict.masquerade,
        dangerous_imports: found_imports,
        risk: verdict.risk,
        reasons: verdict.reasons,
    }
}

fn unregistered_finding(path: PathBuf, imports: &HashMap<String, Vec<String>>) -> DriverFinding {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let found_imports = imports.get(&path_key(&path)).cloned().unwrap_or_default();
    let exists = is_resolved(&path).then(|| path.is_file());
    let original = dump_original(&path);
    let mut evidence = Evidence {
        name: &name,
        path: Some(&path),
        exists,
        scm_path: None,
        registry_path: None,
        start: None,
        imports: &found_imports,
        signed: None,
        windows_signed: false,
        dump_of: original.as_deref(),
        unregistered: true,
        altitudes: &[],
        group: None,
        display_name: None,
    };
    let preliminary = judge(&evidence);
    if exists == Some(true) && preliminary.risk > 0 {
        let (signed, windows) = vouch(&path);
        evidence.signed = Some(signed);
        evidence.windows_signed = windows;
    }
    let verdict = judge(&evidence);
    let signed = evidence.signed;
    DriverFinding {
        name,
        state: Some(SERVICE_RUNNING),
        start: None,
        path: Some(path),
        signed,
        byovd: verdict.byovd,
        unregistered: true,
        masquerade: verdict.masquerade,
        dangerous_imports: found_imports,
        risk: verdict.risk,
        reasons: verdict.reasons,
    }
}

/// Compares the three views and scores every driver.
fn cross_check(
    scm: Vec<Service>,
    registry: HashMap<String, RegistryService>,
    loaded: Vec<PathBuf>,
) -> Vec<DriverFinding> {
    let mut entries: HashMap<String, Entry> = HashMap::new();
    for service in scm {
        let key = service.name.to_lowercase();
        let entry = entries.entry(key).or_insert_with(|| Entry { name: service.name.clone(), ..Entry::default() });
        entry.scm = Some(service);
    }
    for (key, service) in registry {
        let entry = entries.entry(key).or_insert_with(|| Entry { name: service.name.clone(), ..Entry::default() });
        entry.registry = Some(service);
    }

    // Where each registered image should be, to recognise a loaded module.
    let mut by_path: HashMap<String, Vec<String>> = HashMap::new();
    for (key, entry) in &entries {
        let paths = entry
            .scm
            .iter()
            .map(|service| &service.image_path)
            .chain(entry.registry.iter().filter_map(|service| service.image_path.as_ref()));
        for raw in paths {
            if let Some(path) = normalize_image_path(raw) {
                by_path.entry(path.to_lowercase()).or_default().push(key.clone());
            }
        }
    }

    // Loaded modules that belong to no service are the interesting ones.
    // Inbox file-system drivers such as `Ntfs` have no `ImagePath` at all; their
    // module is recognised by the service name matching the file stem.
    let nameless: HashSet<String> = entries
        .iter()
        .filter(|(_, entry)| entry_path(entry).is_none())
        .map(|(key, _)| key.clone())
        .collect();
    let mut unregistered = Vec::new();
    for path in loaded {
        if by_path.contains_key(&path_key(&path)) {
            continue;
        }
        let stem = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        // A nameless inbox service only explains the module when the module sits
        // where Windows loads drivers from; `C:\Temp\ntfs.sys` stays suspicious.
        if (nameless.contains(&stem) && is_windows_driver_location(&path)) || is_kernel_image(&path) {
            continue;
        }
        unregistered.push(path);
    }

    // Read every driver file once, whatever the number of services sharing it.
    let mut paths: Vec<PathBuf> = entries.values().filter_map(entry_path).collect();
    paths.extend(unregistered.iter().cloned());
    paths.sort();
    paths.dedup();
    let imports = import_cache(paths.iter().map(PathBuf::as_path));

    let mut findings: Vec<DriverFinding> = Vec::new();
    for entry in entries.values() {
        let is_driver = entry.scm.is_some()
            || entry.registry.as_ref().is_some_and(|service| service.kind.is_some_and(|kind| kind & DRIVER_TYPES != 0));
        if !is_driver {
            continue;
        }
        findings.push(finding(entry, &imports));
    }
    for path in unregistered {
        findings.push(unregistered_finding(path, &imports));
    }
    findings.sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    findings
}

// ---------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------

/// Runs the whole kernel audit. Read-only: every failure lands in `errors`
/// instead of stopping the rest.
pub fn audit() -> Audit {
    let mut errors = Vec::new();
    let elevated = is_elevated();
    let scm = services(&mut errors);
    let registry = registry_services(&mut errors);
    let loaded = loaded_modules(&mut errors);
    let integrity = integrity();
    let drivers = cross_check(scm, registry, loaded);
    Audit { elevated, drivers, integrity, errors }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"C:\Windows";

    #[test]
    fn resolves_systemroot_prefixes() {
        assert_eq!(
            normalize_with(r"\SystemRoot\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r"SystemRoot\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(normalize_with(r"\SystemRoot", ROOT).as_deref(), Some(ROOT));
    }

    #[test]
    fn resolves_object_manager_prefixes() {
        assert_eq!(
            normalize_with(r"\??\C:\Windows\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r"\DosDevices\C:\Windows\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r"\\?\C:\Windows\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
    }

    #[test]
    fn resolves_environment_variables() {
        assert_eq!(
            normalize_with(r"%SystemRoot%\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r"%windir%\system32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\system32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r"%SystemDrive%\Windows\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        // An unknown variable is kept rather than guessed.
        assert_eq!(normalize_with(r"%Other%\foo.sys", ROOT).as_deref(), Some(r"C:\Windows\System32\%Other%\foo.sys"));
    }

    #[test]
    fn resolves_relative_paths_from_system32() {
        assert_eq!(
            normalize_with(r"system32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r"\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(normalize_with(r"drivers\foo.sys", ROOT).as_deref(), Some(r"C:\Windows\System32\drivers\foo.sys"));
        assert_eq!(normalize_with(r"foo.sys", ROOT).as_deref(), Some(r"C:\Windows\System32\foo.sys"));
    }

    #[test]
    fn resolves_root_relative_and_drive_relative_paths() {
        assert_eq!(
            normalize_with(r"\WINDOWS\system32\ntoskrnl.exe", ROOT).as_deref(),
            Some(r"C:\WINDOWS\system32\ntoskrnl.exe")
        );
        assert_eq!(normalize_with(r"C:foo.sys", ROOT).as_deref(), Some(r"C:\foo.sys"));
        assert_eq!(
            normalize_with(r"C:\Windows\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r"c:/windows/system32/drivers/foo.sys", ROOT).as_deref(),
            Some(r"c:\windows\system32\drivers\foo.sys")
        );
    }

    #[test]
    fn strips_quotes_and_arguments() {
        assert_eq!(
            normalize_with(r#""\SystemRoot\System32\drivers\foo.sys""#, ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            normalize_with(r#""C:\Windows\System32\drivers\foo.sys" -fast"#, ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
    }

    #[test]
    fn rejects_paths_that_cannot_be_mapped() {
        assert_eq!(normalize_with("", ROOT), None);
        assert_eq!(normalize_with("   ", ROOT), None);
        assert_eq!(normalize_with(r#""""#, ROOT), None);
        assert_eq!(normalize_with(r"\Device\HarddiskVolume2\evil.sys", ROOT), None);
        assert_eq!(normalize_with(r"\\server\share\evil.sys", ROOT), None);
        assert_eq!(normalize_with(r"\\?\UNC\server\share\evil.sys", ROOT), None);
    }

    #[test]
    fn collapses_duplicate_separators() {
        assert_eq!(
            normalize_with(r"C:\Windows\\System32\drivers\foo.sys", ROOT).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
    }

    #[test]
    fn public_normalizer_uses_the_real_windows_folder() {
        let expected = format!(r"{}\System32\drivers\foo.sys", windows_dir().trim_end_matches('\\'));
        assert_eq!(normalize_image_path(r"\SystemRoot\System32\drivers\foo.sys").as_deref(), Some(expected.as_str()));
        assert_eq!(normalize_image_path(""), None);
    }

    #[test]
    fn missing_binary_costs_more_at_boot() {
        assert_eq!(missing_points(Some(0)), 4);
        assert_eq!(missing_points(Some(3)), 2);
        assert_eq!(missing_points(Some(4)), 1);
        assert_eq!(missing_points(None), 2);

        let path = Path::new(r"C:\Nowhere\missing.sys");
        let verdict = judge(&basic("missing", Some(path), Some(false), Some(2)));
        assert_eq!(verdict.risk, 4);
        assert_eq!(verdict.reasons.len(), 1);
        assert!(verdict.reasons[0].fr.contains("absent"));
        assert!(verdict.reasons[0].en.contains("missing"));
    }

    #[test]
    fn import_points_need_an_unsigned_driver() {
        assert_eq!(import_points(1, Some(false)), 4);
        assert_eq!(import_points(3, Some(false)), 12);
        assert_eq!(import_points(9, Some(false)), 12);
        assert_eq!(import_points(2, Some(true)), 0);
        assert_eq!(import_points(2, None), 8);
    }

    #[test]
    fn a_known_vulnerable_driver_is_flagged() {
        assert!(is_vulnerable_driver("DBUTIL_2_3.SYS"));
        assert!(is_vulnerable_driver("gdrv.sys"));
        assert!(!is_vulnerable_driver("totally_unknown_driver.sys"));

        let path = Path::new(r"C:\Windows\System32\drivers\dbutil_2_3.sys");
        let verdict = judge(&basic("dbutil", Some(path), Some(true), Some(3)));
        assert!(verdict.byovd);
        assert!(verdict.risk >= 8);
    }

    #[test]
    fn a_core_driver_outside_drivers_is_a_masquerade() {
        let drivers = PathBuf::from(windows_dir()).join("System32").join("drivers");
        assert!(!is_masquerade(&drivers.join("ntfs.sys")));
        assert!(is_masquerade(Path::new(r"C:\Temp\ntfs.sys")));
        assert!(!is_masquerade(Path::new(r"C:\Temp\readme.txt")));

        let verdict = judge(&basic("Ntfs", Some(Path::new(r"C:\Temp\ntfs.sys")), Some(true), Some(0)));
        assert!(verdict.masquerade);
        assert!(verdict.risk >= 10);
    }

    #[test]
    fn unregistered_and_imports_add_up() {
        let imports = vec!["MmMapIoSpace".to_owned(), "ZwOpenProcess".to_owned()];
        let verdict = judge(&Evidence {
            name: "evil.sys",
            path: Some(Path::new(r"C:\Temp\evil.sys")),
            exists: Some(true),
            scm_path: None,
            registry_path: None,
            start: None,
            imports: &imports,
            signed: Some(false),
            unregistered: true,
            altitudes: &[],
            group: None,
            display_name: None,
            windows_signed: false,
            dump_of: None,
        });
        // 6 for being unregistered, 8 for two raw imports.
        assert_eq!(verdict.risk, 14);
        let sum: u32 = verdict.reasons.iter().map(|reason| reason.points).sum();
        assert_eq!(sum, verdict.risk);
        assert!(verdict.reasons.iter().all(|reason| !reason.fr.is_empty() && !reason.en.is_empty()));
    }

    #[test]
    fn differing_scm_and_registry_paths_are_tampering() {
        let path = Path::new(r"C:\Windows\System32\drivers\same.sys");
        let scm = r"\SystemRoot\System32\drivers\same.sys";
        let registry = format!(r"{}\System32\drivers\same.sys", windows_dir());
        let matching = judge(&Evidence {
            name: "same",
            path: Some(path),
            exists: Some(true),
            scm_path: Some(scm),
            registry_path: Some(&registry),
            start: Some(3),
            imports: &[],
            signed: None,
            unregistered: false,
            altitudes: &[],
            group: None,
            display_name: None,
            windows_signed: false,
            dump_of: None,
        });
        assert_eq!(matching.risk, 0);

        let other = format!(r"{}\System32\drivers\other.sys", windows_dir());
        let different = judge(&Evidence {
            name: "same",
            path: Some(path),
            exists: Some(true),
            scm_path: Some(scm),
            registry_path: Some(&other),
            start: Some(3),
            imports: &[],
            signed: None,
            unregistered: false,
            altitudes: &[],
            group: None,
            display_name: None,
            windows_signed: false,
            dump_of: None,
        });
        assert_eq!(different.risk, 8);
    }

    #[test]
    fn context_reasons_carry_no_points() {
        let imports = vec!["MmMapIoSpace".to_owned()];
        let altitudes = vec!["385200".to_owned()];
        let verdict = judge(&Evidence {
            name: "filter",
            path: Some(Path::new(r"C:\Windows\System32\drivers\filter.sys")),
            exists: Some(true),
            scm_path: None,
            registry_path: None,
            start: Some(3),
            imports: &imports,
            signed: Some(false),
            unregistered: false,
            altitudes: &altitudes,
            group: Some("FSFilter Activity Monitor"),
            display_name: Some("Filter Driver"),
            windows_signed: false,
            dump_of: None,
        });
        assert_eq!(verdict.risk, 4);
        assert!(verdict.reasons.iter().any(|reason| reason.points == 0 && reason.fr.contains("altitude")));
    }

    #[test]
    fn a_live_driver_outside_windows_is_flagged() {
        let verdict = judge(&basic("live", Some(Path::new(r"C:\Temp\live.sys")), Some(true), Some(3)));
        assert_eq!(verdict.risk, 2);
        assert!(verdict.reasons.iter().any(|reason| reason.en.contains("outside the Windows folder")));
        // A driver under the Windows folder gets nothing.
        let inside = PathBuf::from(windows_dir()).join(r"System32\drivers\live.sys");
        let verdict = judge(&basic("live", Some(&inside), Some(true), Some(3)));
        assert_eq!(verdict.risk, 0);
    }

    fn kernel_service(name: &str, image: &str) -> Service {
        Service {
            name: name.to_owned(),
            display_name: name.to_owned(),
            state: SERVICE_RUNNING,
            start: 3,
            image_path: image.to_owned(),
            kind: SERVICE_KERNEL_DRIVER,
        }
    }

    #[test]
    fn a_loaded_module_without_a_service_is_unregistered() {
        let good = normalize_image_path(r"\SystemRoot\System32\drivers\good.sys").expect("good path");
        let loaded = vec![PathBuf::from(good), PathBuf::from(r"C:\RadoTestDoesNotExist\evil.sys")];
        let findings =
            cross_check(vec![kernel_service("Good", r"\SystemRoot\System32\drivers\good.sys")], HashMap::new(), loaded);
        assert!(findings.iter().any(|finding| finding.name == "evil.sys" && finding.unregistered));
        assert!(!findings.iter().any(|finding| finding.name == "Good" && finding.unregistered));
    }

    #[test]
    fn a_nameless_inbox_service_explains_its_module_only_in_windows() {
        let mut registry = HashMap::new();
        registry.insert(
            "ntfs".to_owned(),
            RegistryService {
                name: "Ntfs".to_owned(),
                kind: Some(SERVICE_FILE_SYSTEM_DRIVER),
                start: Some(3),
                ..RegistryService::default()
            },
        );
        let inbox = PathBuf::from(windows_dir()).join(r"System32\drivers\ntfs.sys");
        let findings = cross_check(Vec::new(), registry.clone(), vec![inbox]);
        assert!(!findings.iter().any(|finding| finding.unregistered));

        // The same name loaded from elsewhere stays suspicious.
        let findings = cross_check(Vec::new(), registry, vec![PathBuf::from(r"C:\RadoTestDoesNotExist\ntfs.sys")]);
        let fake = findings.iter().find(|finding| finding.name == "ntfs.sys").expect("unregistered ntfs.sys");
        assert!(fake.unregistered);
        assert!(fake.masquerade);
    }

    /// The smallest evidence for tests that do not care about the rest.
    fn basic<'a>(name: &'a str, path: Option<&'a Path>, exists: Option<bool>, start: Option<u32>) -> Evidence<'a> {
        Evidence {
            name,
            path,
            exists,
            scm_path: None,
            registry_path: None,
            start,
            imports: &[],
            signed: None,
            unregistered: false,
            altitudes: &[],
            group: None,
            display_name: None,
            windows_signed: false,
            dump_of: None,
        }
    }

    #[test]
    fn windows_own_modules_without_a_service_are_quiet() {
        let module = PathBuf::from(windows_dir()).join(r"System32\drivers\ks.sys");
        let mut evidence = basic("ks.sys", Some(&module), Some(true), None);
        evidence.unregistered = true;
        evidence.signed = Some(true);
        evidence.windows_signed = true;
        assert_eq!(judge(&evidence).risk, 0);

        // Signed by someone else, or Microsoft's name outside System32: still flagged.
        evidence.windows_signed = false;
        assert_eq!(judge(&evidence).risk, 6);
        evidence.windows_signed = true;
        evidence.path = Some(Path::new(r"C:\Temp\ks.sys"));
        assert!(judge(&evidence).risk >= 6);

        // A known vulnerable driver is flagged whoever signed it.
        let vulnerable = PathBuf::from(windows_dir()).join(r"System32\drivers\rtcore64.sys");
        let mut evidence = basic("rtcore64.sys", Some(&vulnerable), Some(true), None);
        evidence.signed = Some(true);
        evidence.windows_signed = true;
        assert!(judge(&evidence).byovd);
        assert_eq!(judge(&evidence).risk, 8);
    }

    #[test]
    fn a_crash_dump_copy_is_not_a_hidden_driver() {
        let copy = PathBuf::from(windows_dir()).join(r"System32\drivers\dump_stornvme.sys");
        let mut evidence = basic("dump_stornvme.sys", Some(&copy), Some(false), None);
        evidence.unregistered = true;
        assert!(judge(&evidence).risk > 0);
        evidence.dump_of = Some("stornvme.sys");
        assert_eq!(judge(&evidence).risk, 0);
    }

    #[test]
    fn a_signed_driver_of_an_installed_program_is_quiet() {
        let path = Path::new(r"C:\Program Files\Vendor\driver.sys");
        let mut evidence = basic("vendor", Some(path), Some(true), Some(3));
        evidence.signed = Some(true);
        assert_eq!(judge(&evidence).risk, 0);
        evidence.signed = Some(false);
        assert_eq!(judge(&evidence).risk, 2);

        // Signed, but dropped in a temporary folder: still shown.
        evidence.path = Some(Path::new(r"C:\Users\someone\AppData\Local\Temp\driver.sys"));
        evidence.signed = Some(true);
        assert_eq!(judge(&evidence).risk, 2);
    }

    #[test]
    fn a_driver_left_behind_by_a_loader_stands_out() {
        // A service pointing at a file in Temp that is not even a .sys, since deleted.
        let path = Path::new(r"C:\Users\someone\AppData\Local\Temp\qWeRtY.log");
        let verdict = judge(&basic("qWeRtY", Some(path), Some(false), Some(3)));
        assert_eq!(verdict.risk, 12);
    }

    #[test]
    fn audit_does_not_panic() {
        let audit = audit();
        println!(
            "audit: {} drivers, {} loaded findings, elevated = {}, {} errors, integrity = {:?}",
            audit.drivers.len(),
            audit.drivers.iter().filter(|driver| driver.state == Some(SERVICE_RUNNING)).count(),
            audit.elevated,
            audit.errors.len(),
            audit.integrity
        );
        // A machine has hundreds of drivers, never none and never unboundedly many.
        assert!(audit.drivers.len() < 100_000);
    }

    #[test]
    #[ignore]
    fn live_audit() {
        let mut audit = audit();
        let mut errors = Vec::new();
        let scm = services(&mut errors);
        let registry = registry_services(&mut errors);
        let mut loaded = loaded_modules(&mut errors);
        // Windows hides module addresses without elevation; a list of the loaded
        // paths taken another way (one per line) stands in for them.
        if let Ok(list) = std::env::var("RADO_LOADED_LIST") {
            let text = std::fs::read_to_string(list).expect("readable module list");
            loaded = text.lines().filter_map(normalize_image_path).map(PathBuf::from).collect();
            audit.drivers = cross_check(scm.clone(), registry.clone(), loaded.clone());
        }
        println!("audit rows: {}", audit.drivers.len());
        println!("SCM driver services: {}", scm.len());
        println!("registry service keys: {}", registry.len());
        println!("loaded modules: {} ({errors:?})", loaded.len());
        println!("flagged: {}", audit.drivers.iter().filter(|driver| driver.risk > 0).count());
        for driver in audit.drivers.iter().filter(|driver| driver.risk > 0) {
            println!(
                "{:>3} {:<28} byovd={} unreg={} masq={} signed={:?} imports={:?} path={:?}",
                driver.risk,
                driver.name,
                driver.byovd,
                driver.unregistered,
                driver.masquerade,
                driver.signed,
                driver.dangerous_imports,
                driver.path
            );
        }
        println!("errors: {:?}", audit.errors);
    }
}
