//! The RADO background service: it owns the engine, the quarantine, the history and the
//! configuration, and answers the app over a named pipe.
//!
//! The app uses the same [`host::Host`] in-process when the service is not installed, so
//! there is one implementation of every request.

pub mod config;
pub mod db;
pub mod elevate;
pub mod host;
pub mod kernel;
pub mod schedule;
pub mod server;
pub mod service;
pub mod vault;
pub mod win;

use std::path::PathBuf;

/// Where the installed service keeps its data: `%ProgramData%\RADO`.
pub fn machine_data_dir() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("RADO")
}

/// The only place the service runs from once installed. SYSTEM must never run a program a
/// signed-in user can overwrite.
pub fn install_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("RADO Security Plus")
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}
