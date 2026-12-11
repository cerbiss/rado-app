//! A bounded memory of clean verdicts for the file driver.
//!
//! The driver keeps its own cache in the stream context, but Windows drops that under
//! memory pressure and it is wiped whenever the drivers are handed new settings. The
//! service therefore remembers the files it judged clean itself, keyed by a file
//! version that cannot survive a write, a rename or an added data stream (see
//! [`identity`]), and only under the generation of rules and settings it judged them
//! with. Where Windows cannot number versions, nothing is remembered.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rado_core::identity::{self, Identity};
use rado_core::scan::{Checked, Detection, Scanner};

/// Enough for a build storm; each entry is a few dozen bytes plus its path.
const CAPACITY: usize = 8192;
/// The driver would have asked again long before this.
const KEEP: Duration = Duration::from_secs(10 * 60);

/// Everything a verdict depended on that Windows can change behind our back.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Key {
    id: Identity,
    /// The path matters too: two names for one content are judged differently
    /// (extension rules, protected folders, startup folders).
    path: String,
}

impl Key {
    /// The file as it is now, to look an answer up.
    pub fn of(path: &Path) -> Option<Self> {
        identity::of(path).map(|id| Self::at(path, id))
    }

    /// The file as it is about to be judged, to remember the answer against: any later
    /// change gives [`Key::of`] a different key. `None` while someone can still write it.
    pub fn sealed(path: &Path) -> Option<Self> {
        identity::sealed(path).map(|id| Self::at(path, id))
    }

    fn at(path: &Path, id: Identity) -> Self {
        Self { id, path: path.to_string_lossy().to_lowercase() }
    }
}

#[derive(Default)]
struct Inner {
    generation: u64,
    entries: HashMap<Key, Instant>,
    order: VecDeque<Key>,
}

impl Inner {
    /// A generation is a rules-and-settings snapshot: after one, nothing old applies.
    /// `false` for a worker still finishing under an older one: it gets nothing, and
    /// must not clear what the newer rules have judged.
    fn align(&mut self, generation: u64) -> bool {
        if generation > self.generation {
            self.generation = generation;
            self.entries.clear();
            self.order.clear();
        }
        generation == self.generation
    }
}

#[derive(Default)]
pub struct VerdictCache {
    inner: Mutex<Inner>,
}

impl VerdictCache {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether this exact file version was already judged clean under these rules.
    pub fn is_clean(&self, key: &Key, generation: u64) -> bool {
        let mut inner = self.lock();
        inner.align(generation) && inner.entries.get(key).is_some_and(|at| at.elapsed() < KEEP)
    }

    /// Remembers a clean answer. Only clean ones are kept: a detection is acted on now
    /// and the file changes (or is quarantined) anyway.
    pub fn remember(&self, key: Key, generation: u64) {
        let mut inner = self.lock();
        if !inner.align(generation) {
            return;
        }
        if inner.entries.insert(key.clone(), Instant::now()).is_none() {
            inner.order.push_back(key);
        }
        while inner.entries.len() > CAPACITY {
            let Some(oldest) = inner.order.pop_front() else { break };
            inner.entries.remove(&oldest);
        }
    }

    /// What `scanner` says of a file, without reading again a version it already found
    /// clean. `generation` is the rules and settings that scanner stands for.
    pub fn check(&self, scanner: &Scanner, path: &Path, generation: u64) -> Option<Detection> {
        if Key::of(path).is_some_and(|key| self.is_clean(&key, generation)) {
            return None;
        }
        let before = Key::sealed(path);
        match scanner.check_file_checked(path) {
            Checked::Malicious(found) => Some(found),
            Checked::Clean => {
                // Only if it is still the version that was there before it was read.
                if let Some(key) = before.filter(|key| Key::of(path).as_ref() == Some(key)) {
                    self.remember(key, generation);
                }
                None
            }
            // Never remembered: a file that was not really judged may be judged
            // differently after a rename or a settings change.
            Checked::Skipped => None,
        }
    }

    /// Drops expired entries; called from the supervisor's upkeep.
    pub fn prune(&self) {
        let mut inner = self.lock();
        inner.entries.retain(|_, at| at.elapsed() < KEEP);
        let live: std::collections::HashSet<Key> = inner.entries.keys().cloned().collect();
        inner.order.retain(|key| live.contains(key));
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(path: &Path) -> Key {
        Key::of(path).expect("identity")
    }

    #[test]
    fn a_clean_answer_is_reused_until_the_file_or_the_rules_change() {
        let folder = std::env::temp_dir().join(format!("rado-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("notes.txt");
        std::fs::write(&file, "hello").unwrap();
        let cache = VerdictCache::default();

        let first = Key::sealed(&file).expect("identity");
        assert_eq!(first, key(&file));
        assert!(!cache.is_clean(&first, 1));
        cache.remember(first.clone(), 1);
        assert!(cache.is_clean(&first, 1));
        // New rules: the old answer no longer applies.
        assert!(!cache.is_clean(&first, 2));
        assert_eq!(cache.len(), 0, "a generation change clears");
        // A worker that started under the old rules can neither read nor write.
        cache.remember(first.clone(), 1);
        assert_eq!(cache.len(), 0);

        // New content: a different key, so nothing is applied to it.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&file, "something else entirely").unwrap();
        let second = key(&file);
        assert_ne!(first, second);
        assert!(!cache.is_clean(&second, 2));
        cache.remember(second.clone(), 2);
        assert!(cache.is_clean(&second, 2));
        assert!(!cache.is_clean(&first, 2), "the old version is not the new one");

        // A rename is a different path and so a different key: extension rules may differ.
        let renamed = folder.join("notes.exe");
        std::fs::rename(&file, &renamed).unwrap();
        assert!(!cache.is_clean(&key(&renamed), 2));

        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn the_cache_stays_bounded() {
        let cache = VerdictCache::default();
        let folder = std::env::temp_dir().join(format!("rado-cache-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        for i in 0..CAPACITY + 100 {
            let file = folder.join(format!("{i}.txt"));
            std::fs::write(&file, format!("{i}")).unwrap();
            cache.remember(key(&file), 1);
        }
        assert!(cache.len() <= CAPACITY, "{}", cache.len());
        let _ = std::fs::remove_dir_all(folder);
    }
}
