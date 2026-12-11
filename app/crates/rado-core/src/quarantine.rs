//! Suspicious files are moved aside, with a way back.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::protected::is_protected;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: String,
    pub origin: PathBuf,
    pub threat: String,
    /// Seconds since 1970.
    pub quarantined_at: u64,
}

#[derive(Debug)]
pub enum Error {
    Protected,
    Unknown,
    Occupied,
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Protected => f.write_str("This is a protected system location"),
            Self::Unknown => f.write_str("No such item in quarantine"),
            Self::Occupied => f.write_str("A file already exists at the original location"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Moves a file without overwriting, or following, whatever is already at `to`.
/// `fs::rename` is deliberately not used: on Windows it replaces an existing
/// destination, so a file or link planted at the target could hijack the move.
fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    // Same volume: a hard link is atomic and fails when `to` exists.
    if fs::hard_link(from, to).is_ok() {
        return fs::remove_file(from).inspect_err(|_| {
            let _ = fs::remove_file(to);
        });
    }
    // Across volumes: reserve the destination exclusively, then copy into it.
    let mut source = fs::File::open(from)?;
    let mut target = fs::OpenOptions::new().write(true).create_new(true).open(to)?;
    if let Err(e) = io::copy(&mut source, &mut target) {
        drop(target);
        let _ = fs::remove_file(to);
        return Err(e);
    }
    if let Err(e) = target.sync_all() {
        drop(target);
        let _ = fs::remove_file(to);
        return Err(e);
    }
    drop(target);
    fs::remove_file(from)
}

/// The real location of `path`, even if it does not exist yet: the deepest existing
/// ancestor is resolved (junctions and links followed) and the rest is appended.
fn real_path(path: &Path) -> io::Result<PathBuf> {
    let mut base = path;
    let mut rest: Vec<PathBuf> = Vec::new();
    loop {
        match fs::canonicalize(base) {
            Ok(mut real) => {
                for part in rest.iter().rev() {
                    real.push(part);
                }
                return Ok(real);
            }
            Err(_) => match (base.parent(), base.file_name()) {
                (Some(parent), Some(name)) => {
                    rest.push(PathBuf::from(name));
                    base = parent;
                }
                _ => return fs::canonicalize(path),
            },
        }
    }
}

pub struct Quarantine {
    folder: PathBuf,
    index: PathBuf,
}

impl Quarantine {
    pub fn open(data_dir: &Path) -> io::Result<Self> {
        let folder = data_dir.join("quarantine");
        fs::create_dir_all(&folder)?;
        Ok(Self { folder, index: data_dir.join("quarantine.json") })
    }

    pub fn list(&self) -> Result<Vec<Item>, Error> {
        match fs::read(&self.index) {
            // A damaged index is an error, so that saving can never wipe it.
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| Error::Io(e.into())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }

    fn save(&self, items: &[Item]) -> Result<(), Error> {
        let temp = self.index.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(items).map_err(io::Error::from)?;
        // Whatever sits at the temporary path is not trusted: drop it, then create the
        // file exclusively so a race fails instead of following a planted link.
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temp, &self.index)?;
        Ok(())
    }

    fn stored(&self, id: &str) -> PathBuf {
        self.folder.join(format!("{id}.quar"))
    }

    pub fn add(&self, path: &Path, threat: &str) -> Result<Item, Error> {
        // The origin is a write target on restore, so record it absolute and free of
        // `.`/`..` from the start.
        let path = std::path::absolute(path)?;
        if is_protected(&path) {
            return Err(Error::Protected);
        }
        // Only plain files: folders and links cannot be stored and restored safely.
        if !fs::symlink_metadata(&path)?.file_type().is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "only regular files can be quarantined").into());
        }
        // Quarantining the quarantine itself would destroy the index or stored files.
        let real = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let folder = fs::canonicalize(&self.folder).unwrap_or_else(|_| self.folder.clone());
        let index = fs::canonicalize(&self.index).unwrap_or_else(|_| self.index.clone());
        if real.starts_with(&folder) || real == index {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the quarantine cannot quarantine itself").into());
        }

        let mut items = self.list()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let seed = format!("{}{}", path.display(), now.as_nanos());
        let mut id: String = Sha256::digest(seed.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
        // A leftover file from a lost index must never be reused or overwritten.
        while items.iter().any(|i| i.id == id) || fs::symlink_metadata(self.stored(&id)).is_ok() {
            id = Sha256::digest(id.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
        }
        let item = Item { id, origin: path, threat: threat.to_owned(), quarantined_at: now.as_secs() };

        // Record first: a file that is moved but not listed could never be restored.
        items.push(item.clone());
        self.save(&items)?;
        if let Err(e) = move_file(&item.origin, &self.stored(&item.id)) {
            items.pop();
            self.save(&items)?;
            return Err(e.into());
        }
        Ok(item)
    }

    /// Ids come from the index only, never straight from the caller into a path.
    fn find(&self, id: &str) -> Result<(Vec<Item>, usize), Error> {
        let items = self.list()?;
        let valid = !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit());
        let at = items.iter().position(|i| valid && i.id == id).ok_or(Error::Unknown)?;
        Ok((items, at))
    }

    pub fn restore(&self, id: &str) -> Result<PathBuf, Error> {
        let (mut items, at) = self.find(id)?;
        let origin = items[at].origin.clone();
        // The index is a plain file on the user's disk: treat its paths as untrusted.
        if !origin.is_absolute()
            || origin.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(Error::Protected);
        }
        let Some(name) = origin.file_name() else { return Err(Error::Protected) };
        if is_protected(&origin) {
            return Err(Error::Protected);
        }
        let stored = self.stored(id);
        // Only a plain file: a link planted in the quarantine folder must not decide
        // what gets read or moved.
        if !fs::symlink_metadata(&stored)?.file_type().is_file() {
            return Err(Error::Unknown);
        }
        if origin.exists() {
            return Err(Error::Occupied);
        }
        let parent = origin.parent().ok_or(Error::Protected)?;
        // Resolve the real parent before creating anything: a junction on the way must
        // not smuggle the restore into a protected folder.
        if is_protected(&real_path(parent)?.join(name)) {
            return Err(Error::Protected);
        }
        fs::create_dir_all(parent)?;
        // Check again once the folders exist: one of them could have been swapped.
        if is_protected(&fs::canonicalize(parent)?.join(name)) {
            return Err(Error::Protected);
        }
        move_file(&stored, &origin)?;
        items.remove(at);
        self.save(&items)?;
        Ok(origin)
    }

    pub fn delete(&self, id: &str) -> Result<(), Error> {
        let (mut items, at) = self.find(id)?;
        match fs::remove_file(self.stored(id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        items.remove(at);
        self.save(&items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A private folder that deletes itself: the crate has no temp-dir dependency.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "rado-quarantine-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn evil() -> &'static str {
        "MZ evil payload"
    }

    fn tamper(q: &Quarantine, change: impl FnOnce(&mut Item)) {
        let mut items = q.list().unwrap();
        change(&mut items[0]);
        fs::write(&q.index, serde_json::to_vec(&items).unwrap()).unwrap();
    }

    #[test]
    fn add_list_restore_delete() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let victim = temp.0.join("downloads").join("virus.exe");
        write(&victim, evil());

        let item = q.add(&victim, "Test.Virus").unwrap();
        assert!(!victim.exists());
        assert!(q.stored(&item.id).exists());
        assert_eq!(q.list().unwrap().len(), 1);
        assert_eq!(q.list().unwrap()[0].origin, victim);

        assert_eq!(q.restore(&item.id).unwrap(), victim);
        assert_eq!(fs::read_to_string(&victim).unwrap(), evil());
        assert!(q.list().unwrap().is_empty());
        assert!(!q.stored(&item.id).exists());

        let item = q.add(&victim, "Test.Virus").unwrap();
        q.delete(&item.id).unwrap();
        assert!(!q.stored(&item.id).exists());
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn restore_never_overwrites_a_file_created_meanwhile() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let victim = temp.0.join("virus.exe");
        write(&victim, evil());
        let item = q.add(&victim, "Test.Virus").unwrap();

        write(&victim, "important data");
        assert!(matches!(q.restore(&item.id), Err(Error::Occupied)));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "important data");
        assert!(q.stored(&item.id).exists());
    }

    #[test]
    fn move_file_never_clobbers() {
        let temp = TempDir::new();
        let from = temp.0.join("from");
        let to = temp.0.join("to");
        write(&from, "new");
        write(&to, "old");

        assert!(move_file(&from, &to).is_err());
        assert_eq!(fs::read_to_string(&to).unwrap(), "old");
        assert_eq!(fs::read_to_string(&from).unwrap(), "new");
    }

    #[test]
    fn restore_refuses_a_tampered_origin() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let victim = temp.0.join("virus.exe");
        write(&victim, evil());
        let item = q.add(&victim, "Test.Virus").unwrap();

        let looks = [
            PathBuf::from(r"C:\Windows\System32\evil.dll"),
            PathBuf::from("relative.exe"),
            temp.0.join("..").join("escape.exe"),
        ];
        for origin in looks {
            tamper(&q, |i| i.origin = origin.clone());
            assert!(matches!(q.restore(&item.id), Err(Error::Protected)), "{}", origin.display());
        }
        // Nothing was moved to any of those places.
        assert!(q.stored(&item.id).exists());
        assert!(!victim.exists());
    }

    #[test]
    fn ids_from_the_caller_cannot_become_paths() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let outside = temp.0.join("outside.txt");
        write(&outside, "keep");

        for id in ["../../outside", r"..\..\outside", "", ".", "id/../../x", "abc.txt"] {
            assert!(matches!(q.restore(id), Err(Error::Unknown)), "{id:?}");
            assert!(matches!(q.delete(id), Err(Error::Unknown)), "{id:?}");
        }
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
    }

    #[test]
    fn a_corrupt_index_is_never_wiped() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let victim = temp.0.join("virus.exe");
        write(&victim, evil());
        fs::write(&q.index, b"{ not json").unwrap();

        assert!(q.list().is_err());
        assert!(q.add(&victim, "Test.Virus").is_err());
        assert_eq!(fs::read(&q.index).unwrap(), b"{ not json");
        assert!(victim.exists());
    }

    #[test]
    fn the_quarantine_cannot_quarantine_itself() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let inside = q.folder.join("stored.bin");
        write(&inside, "x");

        assert!(q.add(&inside, "Test").is_err());
        assert!(inside.exists());
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn only_regular_files_are_quarantined() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let folder = temp.0.join("folder");
        fs::create_dir_all(&folder).unwrap();

        assert!(q.add(&folder, "Test").is_err());
        assert!(folder.exists());
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn restore_requires_a_plain_stored_file() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let victim = temp.0.join("virus.exe");
        write(&victim, evil());
        let item = q.add(&victim, "Test.Virus").unwrap();

        fs::remove_file(q.stored(&item.id)).unwrap();
        fs::create_dir_all(q.stored(&item.id)).unwrap();
        assert!(matches!(q.restore(&item.id), Err(Error::Unknown)));
        assert!(!victim.exists());
    }

    #[test]
    fn the_origin_is_recorded_absolute_and_normalized() {
        let temp = TempDir::new();
        let q = Quarantine::open(&temp.0).unwrap();
        let victim = temp.0.join("virus.exe");
        write(&victim, evil());
        fs::create_dir_all(temp.0.join("sub")).unwrap();

        let messy = temp.0.join("sub").join("..").join("virus.exe");
        let item = q.add(&messy, "Test").unwrap();
        assert_eq!(item.origin, victim);
        q.restore(&item.id).unwrap();
        assert!(victim.exists());
    }

    #[test]
    fn real_path_resolves_existing_ancestors() {
        let temp = TempDir::new();
        let base = temp.0.join("base");
        fs::create_dir_all(&base).unwrap();

        let resolved = real_path(&base.join("missing").join("deep")).unwrap();
        assert_eq!(resolved, fs::canonicalize(&base).unwrap().join("missing").join("deep"));
    }

    #[test]
    fn real_path_follows_a_junction() {
        let temp = TempDir::new();
        let target = temp.0.join("target");
        fs::create_dir_all(&target).unwrap();
        let link = temp.0.join("link");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if !made {
            // Some filesystems refuse junctions; then there is nothing to follow.
            return;
        }
        let resolved = real_path(&link.join("new").join("deep")).unwrap();
        assert_eq!(resolved, fs::canonicalize(&target).unwrap().join("new").join("deep"));
    }
}
