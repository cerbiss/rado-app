//! Real-time protection for files: anything new or changed in the folders where threats
//! arrive is scanned as soon as it has stopped being written.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use notify::{Event, EventKind, RecursiveMode, Watcher};

use crate::scan::{Detection, Scanner};

const SETTLE: Duration = Duration::from_millis(700);
/// Downloads still in progress; they are scanned once renamed.
const PARTIAL: [&str; 4] = ["crdownload", "part", "partial", "tmp"];

/// Watches until dropped.
pub struct Watch {
    _watcher: notify::RecommendedWatcher,
}

pub fn folders() -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> = crate::profiles::homes()
        .iter()
        .flat_map(|home| ["Downloads", "Desktop", "Documents"].map(|f| home.join(f)))
        .collect();
    folders.extend(crate::profiles::temp_folders());
    folders.extend(crate::autoruns::startup_folders());
    folders.retain(|p| p.is_dir());
    folders
}

fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    meta.is_file().then(|| (meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), meta.len()))
}

/// Work nobody is waiting for gives way to whatever the user is doing.
pub fn lower_priority() {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
    // SAFETY: the pseudo-handle of the calling thread is always valid.
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
}

pub fn start(
    folders: &[PathBuf],
    scanner: Arc<Scanner>,
    report: impl Fn(Detection) + Send + 'static,
) -> notify::Result<Watch> {
    start_with(folders, move |path| scanner.check_file(path), report)
}

/// [`start`] with the judging done by the caller, who may know a file was just judged.
pub fn start_with(
    folders: &[PathBuf],
    check: impl Fn(&Path) -> Option<Detection> + Send + 'static,
    report: impl Fn(Detection) + Send + 'static,
) -> notify::Result<Watch> {
    let (send, receive) = mpsc::channel::<PathBuf>();
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<Event>| {
        let Ok(event) = event else { return };
        if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
            event.paths.into_iter().for_each(|p| {
                let _ = send.send(p);
            });
        }
    })?;
    for folder in folders {
        // A folder that cannot be watched does not stop the others.
        let _ = watcher.watch(folder, RecursiveMode::Recursive);
    }

    thread::spawn(move || {
        lower_priority();
        let mut waiting: HashMap<PathBuf, Instant> = HashMap::new();
        let mut reported: HashSet<(PathBuf, SystemTime, u64)> = HashSet::new();
        let note = |path: PathBuf, waiting: &mut HashMap<PathBuf, Instant>| {            let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
            if !PARTIAL.contains(&ext.as_str()) {
                waiting.insert(path, Instant::now());
            }
        };
        loop {
            // Sleep exactly until the oldest pending file has settled; with nothing
            // pending, sleep until an event arrives. The loop used to wake every 200 ms.
            let wait = waiting.values().map(|at| SETTLE.saturating_sub(at.elapsed())).min();
            let first = match wait {
                Some(limit) => match receive.recv_timeout(limit) {
                    Ok(path) => Some(path),
                    Err(RecvTimeoutError::Timeout) => None,
                    // The watcher is gone: protection was turned off.
                    Err(RecvTimeoutError::Disconnected) => break,
                },
                None => match receive.recv() {
                    Ok(path) => Some(path),
                    Err(_) => break,
                },
            };
            if let Some(path) = first {
                note(path, &mut waiting);
                // A burst (a download, an unzip, a build) is taken in one go.
                while let Ok(path) = receive.try_recv() {
                    note(path, &mut waiting);
                }
            }
            let ready: Vec<PathBuf> = waiting.iter().filter(|(_, at)| at.elapsed() >= SETTLE).map(|(p, _)| p.clone()).collect();
            for path in ready {
                waiting.remove(&path);
                let Some((modified, size)) = stamp(&path) else { continue };
                if reported.contains(&(path.clone(), modified, size)) {
                    continue;
                }
                if let Some(detection) = check(&path) {
                    reported.insert((path, modified, size));
                    report(detection);
                }
            }
        }
    });
    Ok(Watch { _watcher: watcher })
}
