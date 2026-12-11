//! The quarantine vault. Each file is encrypted with AES-256-GCM; what the database says
//! about it (origin, hash, size) is authenticated with it, so neither can be quietly edited.
//! The key is sealed with Windows data protection.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, OsRng, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rado_core::protected::is_protected;
use rado_ipc::{ErrorCode, IpcError, Level, QuarantineEntry};
use sha2::{Digest, Sha256};

use crate::db::Db;
use crate::win::{self, Caller};

/// Largest file the vault takes: it is encrypted in memory.
const MAX_ITEM: u64 = 2 << 30;

pub struct Vault {
    folder: PathBuf,
    /// Never quarantine anything of our own.
    data_dir: PathBuf,
    cipher: Aes256Gcm,
}

fn failed(error: impl std::fmt::Display) -> IpcError {
    IpcError::new(ErrorCode::Failed, error.to_string())
}

fn protected() -> IpcError {
    IpcError::new(ErrorCode::Protected, "This is a protected system location")
}

pub fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    buffer.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the ciphertext is bound to.
fn bound(entry: &QuarantineEntry) -> Vec<u8> {
    format!("rado-vault-1\0{}\0{}\0{}\0{}", entry.id, entry.origin, entry.sha256, entry.size).into_bytes()
}

/// The real location of `path`, even if it does not exist yet.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    let mut base = path;
    let mut rest = Vec::new();
    loop {
        match fs::canonicalize(base) {
            Ok(mut real) => {
                real.extend(rest.iter().rev());
                return Ok(real);
            }
            Err(error) => match (base.parent(), base.file_name()) {
                (Some(parent), Some(name)) => {
                    rest.push(name);
                    base = parent;
                }
                _ => return Err(error),
            },
        }
    }
}

/// Writes a restored file, as the caller. Never overwrites, never into a system folder,
/// however the path is dressed up.
pub fn write_back(origin: &Path, content: &[u8]) -> Result<(), IpcError> {
    if !origin.is_absolute() || origin.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(protected());
    }
    let (Some(parent), Some(name)) = (origin.parent(), origin.file_name()) else { return Err(protected()) };
    if is_protected(origin) || is_protected(&resolve(parent).map_err(failed)?.join(name)) {
        return Err(protected());
    }
    fs::create_dir_all(parent).map_err(failed)?;
    // Again now that the folders exist: one could have been swapped for a junction.
    if is_protected(&fs::canonicalize(parent).map_err(failed)?.join(name)) {
        return Err(protected());
    }
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(origin).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => failed("A file already exists at the original location"),
        _ => failed(e),
    })?;
    if let Err(e) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(origin);
        return Err(failed(e));
    }
    Ok(())
}

impl Vault {
    /// `machine` ties the key to the PC (the service) rather than to one user (the app).
    pub fn open(data_dir: &Path, machine: bool) -> io::Result<Self> {
        let folder = data_dir.join("vault");
        fs::create_dir_all(&folder)?;
        let key_file = data_dir.join("vault.key");
        let key = match fs::read(&key_file) {
            Ok(sealed) => win::unprotect(&sealed, machine)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut key = vec![0u8; 32];
                OsRng.fill_bytes(&mut key);
                let sealed = win::protect(&key, machine)?;
                fs::OpenOptions::new().write(true).create_new(true).open(&key_file)?.write_all(&sealed)?;
                key
            }
            Err(e) => return Err(e),
        };
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| io::Error::other("the vault key is damaged"))?;
        let data_dir = fs::canonicalize(data_dir)?;
        Ok(Self { folder, data_dir, cipher })
    }

    fn blob(&self, id: &str) -> PathBuf {
        self.folder.join(format!("{id}.rvq"))
    }

    /// Encrypts `content` into the vault and lists it. The original is not touched.
    #[allow(clippy::too_many_arguments)]
    pub fn store(
        &self,
        db: &Db,
        origin: &Path,
        content: &[u8],
        threat: &str,
        level: Level,
        quarantined_at: u64,
        limit_bytes: u64,
    ) -> Result<QuarantineEntry, IpcError> {
        if db.quarantine_totals().1.saturating_add(content.len() as u64) > limit_bytes {
            return Err(failed("The quarantine is full: delete items or raise its size limit"));
        }
        let entry = QuarantineEntry {
            id: random_hex(16),
            origin: origin.to_string_lossy().into_owned(),
            threat: threat.to_owned(),
            level,
            quarantined_at,
            size: content.len() as u64,
            sha256: hex(&Sha256::digest(content)),
        };
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let sealed = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: content, aad: &bound(&entry) })
            .map_err(|_| failed("The file could not be encrypted"))?;

        let blob = self.blob(&entry.id);
        let written = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&blob)
            .and_then(|mut file| file.write_all(&sealed).and_then(|()| file.sync_all()));
        if let Err(e) = written.map_err(failed).and_then(|()| db.add_quarantine(&entry, &nonce).map_err(failed)) {
            let _ = fs::remove_file(&blob);
            return Err(e);
        }
        Ok(entry)
    }

    /// Moves a file into the vault. It is opened with the caller's rights and held open
    /// throughout, so what is stored is what is deleted, wherever links point.
    pub fn add(
        &self,
        db: &Db,
        caller: &Caller,
        path: &Path,
        threat: &str,
        level: Level,
        limit_bytes: u64,
    ) -> Result<QuarantineEntry, IpcError> {
        let path = std::path::absolute(path).map_err(failed)?;
        if is_protected(&path) {
            return Err(protected());
        }
        let mut held = caller.run_as(|| win::hold(&path)).map_err(failed)?.map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => IpcError::new(ErrorCode::NotFound, "The file no longer exists"),
            io::ErrorKind::PermissionDenied => IpcError::new(ErrorCode::Protected, "You are not allowed to remove that file"),
            _ => failed(e),
        })?;
        if is_protected(&held.real_path) {
            return Err(protected());
        }
        if fs::canonicalize(&held.real_path).map_err(failed)?.starts_with(&self.data_dir) {
            return Err(failed("RADO's own files cannot be quarantined"));
        }
        if held.size > MAX_ITEM {
            return Err(failed("The file is too large for the quarantine"));
        }
        let mut content = Vec::with_capacity(held.size as usize);
        held.file.read_to_end(&mut content).map_err(failed)?;
        let origin = held.real_path.clone();
        let entry = self.store(db, &origin, &content, threat, level, crate::now(), limit_bytes)?;
        if let Err(e) = held.delete() {
            self.discard(db, &entry.id)?;
            return Err(failed(format!("The file could not be removed: {e}")));
        }
        Ok(entry)
    }

    /// The decrypted content of an item, only if neither it nor its record was altered.
    pub fn open_item(&self, db: &Db, id: &str) -> Result<(QuarantineEntry, Vec<u8>), IpcError> {
        // Ids come from the database, never straight into a path.
        let (entry, nonce) = db
            .quarantine_item(id)
            .map_err(failed)?
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "No such item in quarantine"))?;
        let sealed = fs::read(self.blob(&entry.id)).map_err(failed)?;
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| failed("The quarantine record is damaged"))?;
        let content = self
            .cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &sealed, aad: &bound(&entry) })
            .map_err(|_| failed("The quarantined file or its record was altered"))?;
        Ok((entry, content))
    }

    /// Removes an item for good.
    pub fn discard(&self, db: &Db, id: &str) -> Result<(), IpcError> {
        let (entry, _) = db
            .quarantine_item(id)
            .map_err(failed)?
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "No such item in quarantine"))?;
        match fs::remove_file(self.blob(&entry.id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(e)),
            _ => {}
        }
        db.remove_quarantine(&entry.id).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("rado-vault-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(path.join("data")).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const LIMIT: u64 = 1 << 30;

    #[test]
    fn aes_quarantine_round_trip_restores_the_exact_bytes() {
        let temp = Temp::new("trip");
        let db = Db::open(&temp.0.join("data").join("rado.db")).unwrap();
        let vault = Vault::open(&temp.0.join("data"), false).unwrap();
        let victim = temp.0.join("virus.bin");
        let payload: Vec<u8> = (0..=255).cycle().take(100_000).collect();
        fs::write(&victim, &payload).unwrap();

        let entry = vault.add(&db, &Caller::local(), &victim, "Test.Virus", Level::Severe, LIMIT).unwrap();
        assert!(!victim.exists());
        let sealed = fs::read(vault.blob(&entry.id)).unwrap();
        assert!(!sealed.windows(64).any(|w| w == &payload[..64]), "stored in the clear");

        let (listed, content) = vault.open_item(&db, &entry.id).unwrap();
        assert_eq!(content, payload);
        write_back(Path::new(&listed.origin), &content).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), payload);
        // A second restore must not overwrite.
        assert!(write_back(Path::new(&listed.origin), b"other").is_err());
        vault.discard(&db, &entry.id).unwrap();
        assert!(!vault.blob(&entry.id).exists() && db.quarantine().unwrap().is_empty());
    }

    #[test]
    fn tampering_with_the_file_or_the_record_is_noticed() {
        let temp = Temp::new("tamper");
        let db = Db::open(&temp.0.join("data").join("rado.db")).unwrap();
        let vault = Vault::open(&temp.0.join("data"), false).unwrap();
        let entry = vault.store(&db, &temp.0.join("a.exe"), b"content", "T", Level::Likely, 1, LIMIT).unwrap();

        // The record is edited to send the restore somewhere else.
        let (mut forged, nonce) = db.quarantine_item(&entry.id).unwrap().unwrap();
        forged.origin = temp.0.join("elsewhere.exe").to_string_lossy().into_owned();
        db.remove_quarantine(&entry.id).unwrap();
        db.add_quarantine(&forged, &nonce).unwrap();
        assert!(vault.open_item(&db, &entry.id).is_err());

        let blob = vault.blob(&entry.id);
        let mut bytes = fs::read(&blob).unwrap();
        bytes[0] ^= 1;
        fs::write(&blob, bytes).unwrap();
        assert!(vault.open_item(&db, &entry.id).is_err());
    }

    #[test]
    fn protected_places_own_files_and_full_vaults_are_refused() {
        let temp = Temp::new("refuse");
        let db = Db::open(&temp.0.join("data").join("rado.db")).unwrap();
        let vault = Vault::open(&temp.0.join("data"), false).unwrap();
        let caller = Caller::local();

        let system = Path::new(r"C:\Windows\System32\kernel32.dll");
        assert_eq!(vault.add(&db, &caller, system, "T", Level::Severe, LIMIT).unwrap_err().code, ErrorCode::Protected);
        assert_eq!(write_back(Path::new(r"C:\Windows\System32\x.dll"), b"x").unwrap_err().code, ErrorCode::Protected);

        let own = temp.0.join("data").join("vault.key");
        assert!(vault.add(&db, &caller, &own, "T", Level::Severe, LIMIT).is_err());
        assert!(own.exists());

        let big = temp.0.join("big.bin");
        fs::write(&big, vec![1u8; 2048]).unwrap();
        assert!(vault.add(&db, &caller, &big, "T", Level::Severe, 1024).is_err());
        assert!(big.exists());
    }
}
