//! The ShadowCache: a copy of each protected document, taken just before something opens it
//! for change. Phase 3 uses it to undo ransomware; until then the copies are simply kept.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

/// Larger documents are not copied: the writer is waiting while we do it.
const MAX_COPY: u64 = 50 << 20;

pub struct ShadowCache {
    folder: PathBuf,
    /// Keeps the index and the trimming whole. Not held while a document is copied: a
    /// large one would make every other writer wait for its verdict.
    lock: Mutex<()>,
    parts: AtomicU64,
}

impl ShadowCache {
    pub fn new(data_dir: &Path) -> Self {
        Self { folder: data_dir.join("ShadowCache"), lock: Mutex::new(()), parts: AtomicU64::new(0) }
    }

    /// Saves `path` as it is now, unless this very version is saved already. `Ok(false)`
    /// means there was nothing to save (missing, empty, not a plain file, or too large).
    pub fn save(&self, path: &Path, max_bytes: u64) -> io::Result<bool> {
        let Ok(meta) = fs::symlink_metadata(path) else { return Ok(false) };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_COPY.min(max_bytes) {
            return Ok(false);
        }
        let modified = meta.modified()?.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
        let name: String = Sha256::digest(path.to_string_lossy().to_lowercase().as_bytes())
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect();
        fs::create_dir_all(&self.folder)?;
        let copy = self.folder.join(format!("{name}-{modified}-{}.bak", meta.len()));
        if copy.exists() {
            return Ok(false);
        }
        // Written aside first, so a half copy never passes for a whole one.
        let part = copy.with_extension(format!("{}.part", self.parts.fetch_add(1, Ordering::Relaxed)));
        let content = fs::read(path)?;
        fs::write(&part, content)?;
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if copy.exists() {
            let _ = fs::remove_file(&part);
            return Ok(false);
        }
        fs::rename(&part, &copy)?;
        let line = serde_json::json!({ "copy": copy.file_name().map(|n| n.to_string_lossy()), "origin": path });
        let mut index = fs::OpenOptions::new().create(true).append(true).open(self.folder.join("index.jsonl"))?;
        writeln!(index, "{line}")?;
        self.trim(max_bytes, Duration::MAX)?;
        Ok(true)
    }

    /// Drops copies that are too old, then the oldest until the cache fits.
    pub fn prune(&self, max_bytes: u64, keep: Duration) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.trim(max_bytes, keep)
    }

    fn trim(&self, max_bytes: u64, keep: Duration) -> io::Result<()> {
        let Ok(entries) = fs::read_dir(&self.folder) else { return Ok(()) };
        let mut copies: Vec<(SystemTime, u64, PathBuf)> = entries
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "bak"))
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                Some((meta.modified().ok()?, meta.len(), e.path()))
            })
            .collect();
        copies.sort();
        let mut total: u64 = copies.iter().map(|c| c.1).sum();
        for (made, size, path) in copies {
            let expired = made.elapsed().is_ok_and(|age| age > keep);
            if !expired && total <= max_bytes {
                break;
            }
            fs::remove_file(path)?;
            total -= size;
        }
        Ok(())
    }

    #[cfg(test)]
    fn copies(&self) -> usize {
        fs::read_dir(&self.folder)
            .map(|d| d.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "bak")).count())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_is_saved_once_and_the_cache_stays_within_its_size() {
        let folder = std::env::temp_dir().join(format!("rado-shadow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let cache = ShadowCache::new(&folder);
        let document = folder.join("report.docx");

        assert!(!cache.save(&document, 1000).unwrap(), "nothing there yet");
        fs::write(&document, vec![1u8; 400]).unwrap();
        assert!(cache.save(&document, 1000).unwrap());
        assert!(!cache.save(&document, 1000).unwrap(), "same version again");
        assert_eq!(cache.copies(), 1);

        for size in [401, 402] {
            std::thread::sleep(Duration::from_millis(20));
            fs::write(&document, vec![2u8; size]).unwrap();
            assert!(cache.save(&document, 1000).unwrap());
        }
        // Three versions do not fit in 1000 bytes: the oldest went.
        assert_eq!(cache.copies(), 2);
        cache.prune(1000, Duration::ZERO).unwrap();
        assert_eq!(cache.copies(), 0);
        let _ = fs::remove_dir_all(folder);
    }
}
