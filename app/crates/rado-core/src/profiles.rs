//! Whose folders to look after. A program started by a person looks after that person; the
//! background service runs as SYSTEM, whose own folders are empty, so it looks after every
//! account on the PC.

use std::path::PathBuf;

use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

/// True when running as the SYSTEM account.
pub fn is_system_account() -> bool {
    std::env::var("USERPROFILE").is_ok_and(|home| home.to_ascii_lowercase().ends_with(r"config\systemprofile"))
}

/// Real people's profile folders, from the registry. Service accounts are left out.
fn registered() -> Vec<PathBuf> {
    let Ok(list) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")
    else {
        return Vec::new();
    };
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    list.enum_keys()
        .filter_map(Result::ok)
        // Local and domain accounts, and Entra ID ones.
        .filter(|sid| sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"))
        .filter_map(|sid| list.open_subkey(sid).ok()?.get_value::<String, _>("ProfileImagePath").ok())
        .map(|path| PathBuf::from(path.replace("%SystemDrive%", &drive)))
        .filter(|path| path.is_dir())
        .collect()
}

pub fn homes() -> Vec<PathBuf> {
    if is_system_account() {
        return registered();
    }
    std::env::var_os("USERPROFILE").map(PathBuf::from).into_iter().collect()
}

/// The temporary folders where droppers land: each profile's, and this process's own.
pub fn temp_folders() -> Vec<PathBuf> {
    let mut folders = vec![std::env::temp_dir()];
    if is_system_account() {
        folders.extend(registered().into_iter().map(|home| home.join(r"AppData\Local\Temp")));
    }
    folders.retain(|p| p.is_dir());
    folders
}
