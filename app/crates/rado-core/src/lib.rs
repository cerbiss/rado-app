//! Detection engine of RADO: reads files, never runs them.

#[cfg(not(windows))]
compile_error!("RADO is a Windows antivirus");

#[path = "amsi.rs"]
pub mod antivirus;
pub mod ai;
pub mod archive;
pub mod autoruns;
pub mod cmdline;
pub mod containers;
pub mod definitions;
pub mod deobfuscate;
pub mod feeds;
pub mod guard;
pub mod identity;
pub mod ioc;
pub mod kernel;
pub mod lnk;
pub mod memory;
pub mod monitor;
pub mod office;
pub mod pdf;
pub mod pe;
pub mod polyglot;
pub mod processes;
pub mod profiles;
pub mod protected;
pub mod provenance;
pub mod quarantine;
pub mod rules;
pub mod scan;
pub mod script;
pub mod settings;
pub mod system;
mod trust;
pub mod virustotal;
pub mod watch;

use std::path::{Path, PathBuf};

pub(crate) fn trust_check(path: &Path) -> bool {
    trust::is_signed_cached(path, None)
}

/// [`trust_check`] for a file already read: the digest spares a second read, and the
/// answer is remembered by content.
pub(crate) fn trust_check_data(path: &Path, digest: [u8; 32]) -> bool {
    trust::is_signed_cached(path, Some(digest))
}

/// Whether Windows vouches for this program, by its own signature or by a system catalogue.
pub fn is_trusted(path: &Path) -> bool {
    trust::inspect_cached(path, None).status == trust::Status::Verified
}

/// Where signatures, rules and quarantined files live. `RADO_DATA_DIR` overrides it.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("RADO_DATA_DIR") {
        return PathBuf::from(dir);
    }
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("RADO")
}
