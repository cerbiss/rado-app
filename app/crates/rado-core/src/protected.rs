//! Windows' own folders are never read, moved or deleted.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Lowercase components of the real path, so comparison ignores case and `\\?\` prefixes.
fn key(path: &Path) -> Option<Vec<String>> {
    let real = std::fs::canonicalize(path).or_else(|_| std::path::absolute(path)).ok()?;
    let text = real.to_string_lossy().to_lowercase();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    Some(text.split(['\\', '/']).filter(|part| !part.is_empty()).map(str::to_owned).collect())
}

static ROOTS: LazyLock<Vec<Vec<String>>> = LazyLock::new(|| {
    let mut roots: Vec<PathBuf> = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    if let Ok(drive) = std::env::var("SystemDrive") {
        roots.push(PathBuf::from(format!(r"{drive}\Boot")));
        roots.push(PathBuf::from(format!(r"{drive}\Recovery")));
    }
    roots.iter().filter_map(|r| key(r)).collect()
});

static INSTALLED: LazyLock<Vec<Vec<String>>> = LazyLock::new(|| {
    ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(std::env::var_os)
        .filter_map(|r| key(Path::new(&r)))
        .collect()
});

/// True if the path certainly lies in Windows' or the installed programs' folders. Unlike
/// [`is_protected`] this leaves out ProgramData, where any user can create files, and in
/// doubt it says no.
pub fn is_installed(path: &Path) -> bool {
    std::fs::canonicalize(path).is_ok() && key(path).is_some_and(|parts| INSTALLED.iter().any(|root| parts.starts_with(root)))
}

/// True if the path lies in a protected system folder. In doubt, it is protected.
pub fn is_protected(path: &Path) -> bool {
    match key(path) {
        Some(parts) => ROOTS.iter().any(|root| parts.starts_with(root)),
        None => true,
    }
}
