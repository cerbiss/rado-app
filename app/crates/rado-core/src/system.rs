//! Checks of the running machine: what starts by itself, what is running, and where to
//! look during a quick or full scan.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rayon::prelude::*;

use crate::scan::{Detection, Engine, Scanner};
use crate::script::Reason;
use crate::{autoruns, cmdline, memory, processes};

/// Folders where downloads and droppers land.
pub fn quick_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> =
        crate::profiles::homes().iter().flat_map(|home| ["Downloads", "Desktop"].map(|f| home.join(f))).collect();
    roots.extend(crate::profiles::temp_folders());
    roots.extend(autoruns::startup_folders());
    roots.retain(|p| p.is_dir());
    roots
}

/// Types that run, or carry something that does.
const RUNNABLE: [&str; 39] = [
    "exe", "dll", "com", "scr", "msi", "sys", "cpl", "pif", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "py", "pyw", "jar", "lnk", "reg", "iso", "img", "cab", "gz", "tar", "zip", "rar", "7z", "docm", "xlsm",
    "pptm", "xll", "chm", "one", "inf",
];
/// Folders full of a developer's own files. A full scan still reads them.
const BUILD_FOLDERS: [&str; 7] = ["node_modules", "target", ".git", ".next", "site-packages", "venv", ".venv"];
const RECENT: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// What a quick scan reads: whatever starts with Windows, and elsewhere only things that can
/// run and that arrived or changed in the last two weeks.
pub fn quick_filter() -> impl Fn(&walkdir::DirEntry) -> bool + Sync {
    let startup = autoruns::startup_folders();
    move |entry| {
        if startup.iter().any(|folder| entry.path().starts_with(folder)) {
            return true;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if entry.file_type().is_dir() {
            return !BUILD_FOLDERS.contains(&name.as_str());
        }
        name.rsplit_once('.').is_some_and(|(_, ext)| RUNNABLE.contains(&ext))
            && entry.metadata().is_ok_and(|meta| {
                [meta.created(), meta.modified()].into_iter().flatten().any(|t| t.elapsed().map_or(true, |age| age < RECENT))
            })
    }
}

pub fn fixed_drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|root| {
            let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
            (unsafe { GetDriveTypeW(wide.as_ptr()) }) == FIXED
        })
        .map(PathBuf::from)
        .collect()
}

fn command_detection(path: PathBuf, command: &str, origin: (String, String)) -> Option<Detection> {
    let found = cmdline::judge(command)?;
    let mut reasons = found.reasons;
    reasons.push(Reason { points: 0, fr: origin.0, en: origin.1 });
    Some(Detection {
        protected: crate::protected::is_protected(&path),
        path,
        name: "Suspicious.Command".into(),
        level: found.level,
        engines: vec![Engine::Behaviour],
        reasons,
    })
}

/// Autostart entries, running programs and what they hold in memory. Returns the number of things looked at.
pub fn check(scanner: &Scanner, cancel: &AtomicBool, on_item: impl Fn(&str, usize) + Sync) -> (usize, Vec<Detection>) {
    let mut detections = Vec::new();
    let mut seen = HashSet::new();
    // The files to read, each with why it is being looked at.
    let mut files = Vec::new();

    for entry in autoruns::list() {
        let target = autoruns::target(&entry.command);
        let fr = format!("Se lance tout seul ({} : {})", entry.source, entry.name);
        let en = format!("Starts by itself ({}: {})", entry.source, entry.name);
        let path = target.clone().unwrap_or_else(|| PathBuf::from(&entry.name));
        detections.extend(command_detection(path, &entry.command, (fr.clone(), en.clone())));

        // The program it starts, and any script named in its arguments.
        for file in target.into_iter().chain(crate::guard::script_in(&entry.command)) {
            if seen.insert(file.clone()) {
                files.push((file, fr.clone(), en.clone()));
            }
        }
    }

    let me = std::process::id();
    for process in processes::list().into_iter().filter(|p| p.pid > 4 && p.pid != me) {
        let Some(image) = processes::image_path(process.pid) else { continue };
        let fr = format!("En cours d’exécution (processus {})", process.pid);
        let en = format!("Running right now (process {})", process.pid);
        if crate::guard::is_host(&process.name) {
            if let Some(command) = processes::command_line(process.pid) {
                detections.extend(command_detection(image.clone(), &command, (fr.clone(), en.clone())));
            }
        }
        if seen.insert(image.clone()) {
            files.push((image, fr, en));
        }
    }

    let checked = AtomicUsize::new(0);
    let found: Vec<Detection> = files
        .par_iter()
        .filter_map(|(file, fr, en)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            on_item(&file.to_string_lossy(), checked.fetch_add(1, Ordering::Relaxed));
            let mut found = scanner.check_file(file)?;
            found.reasons.push(Reason { points: 0, fr: fr.clone(), en: en.clone() });
            Some(found)
        })
        .collect();
    detections.extend(found);
    let so_far = checked.into_inner();
    let looked = AtomicUsize::new(so_far);
    let (read, in_memory) = memory::check(scanner, cancel, |name| {
        on_item(name, looked.fetch_add(1, Ordering::Relaxed));
    });
    detections.extend(in_memory);
    (so_far + read, detections)
}
