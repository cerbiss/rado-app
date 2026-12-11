//! Real-time event correlation: download lifecycle, archive drops, ransomware bursts.
//!
//! Pure logic: nothing here touches the filesystem. The watcher turns `notify`
//! events into [`Event`]s and feeds them to a [`Correlator`], which decides what
//! deserves an [`Alert`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What happened to the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// The path appeared.
    Created,
    /// The content of an existing path changed.
    Modified,
    /// A file or folder was renamed to this path.
    RenamedTo,
}

/// One filesystem event.
///
/// The timestamp travels with the event instead of being read from the clock,
/// so tests are deterministic and never sleep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub path: PathBuf,
    pub kind: EventKind,
    pub at: Instant,
}

impl Event {
    pub fn new(path: impl Into<PathBuf>, kind: EventKind, at: Instant) -> Self {
        Self { path: path.into(), kind, at }
    }
}

/// Something the user should be told about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alert {
    /// An archive was written, then an executable plus a non-system DLL, or a
    /// shortcut plus a script, appeared within the correlation window.
    ArchiveDrop {
        /// The archive that arrived first.
        archive: PathBuf,
        /// Candidate files that appeared after it, in arrival order.
        dropped: Vec<PathBuf>,
    },
    /// Many files were renamed or written to suspicious extensions in one
    /// folder in a short time.
    RansomwareBurst {
        /// Folder under attack.
        folder: PathBuf,
        /// Number of distinct suspicious files counted in the window.
        count: usize,
        /// Up to [`MAX_SAMPLES`] of them, in arrival order.
        samples: Vec<PathBuf>,
    },
}

/// Repeated events for one path closer than this are coalesced.
const DEBOUNCE: Duration = Duration::from_millis(500);
/// Hard cap on remembered events; the oldest are dropped first.
const MAX_EVENTS: usize = 2048;
/// Ransomware writes are counted in a sliding window of this size.
const RANSOM_WINDOW: Duration = Duration::from_secs(10);
/// Distinct suspicious files in one folder needed for a burst alert.
const BURST_THRESHOLD: usize = 8;
/// Paths carried with a burst alert.
const MAX_SAMPLES: usize = 8;
/// First delay before retrying a locked file.
const RETRY_FIRST: Duration = Duration::from_millis(50);
/// Retry delays stop growing here.
const RETRY_MAX: Duration = Duration::from_secs(1);
/// Number of delays returned by [`retry_delays`].
const RETRY_STEPS: usize = 11;

/// Is this the name of an unfinished file (download in progress, editor lock,
/// installer scratch)? The watcher skips these: they are not the final content.
///
/// `name` may be a bare file name or a whole path.
pub fn is_transient(name: &str) -> bool {
    let file = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or(name);
    // Office and some editors keep "~$document.docx" next to the real file.
    if file.starts_with("~$") {
        return true;
    }
    matches!(
        extension(Path::new(file)).as_str(),
        "crdownload" | "part" | "tmp" | "opdownload" | "download" | "filepart"
    )
}

/// Delays between attempts on a file that its writer briefly keeps locked:
/// 50 ms doubling up to 1 s, about 7.5 s in total.
pub fn retry_delays() -> impl Iterator<Item = Duration> {
    std::iter::successors(Some(RETRY_FIRST), |delay| Some((*delay * 2).min(RETRY_MAX))).take(RETRY_STEPS)
}

/// A writer is done when two metadata reads agree on the size; the caller takes
/// the two reads (the first and the second `metadata().len()`).
pub fn size_is_stable(first: u64, second: u64) -> bool {
    first == second
}

/// One event kept in the bounded memory of the correlator.
#[derive(Debug)]
struct Remembered {
    path: PathBuf,
    at: Instant,
}

/// An archive waiting for suspicious files to appear.
#[derive(Debug)]
struct PendingArchive {
    archive: PathBuf,
    at: Instant,
    dropped: Vec<PathBuf>,
    fired: bool,
}

impl PendingArchive {
    /// The drop looks executed? An EXE with a non-system DLL, or a LNK with a
    /// script, is the classic "downloaded archive, ran the payload" pattern.
    fn alert(&self) -> Option<Alert> {
        let has_exe = self.dropped.iter().any(|path| extension(path) == "exe");
        let has_untrusted_dll = self.dropped.iter().any(|path| extension(path) == "dll" && !is_system_dll(path));
        let has_lnk = self.dropped.iter().any(|path| extension(path) == "lnk");
        let has_script = self.dropped.iter().any(|path| is_script(path));
        if (has_exe && has_untrusted_dll) || (has_lnk && has_script) {
            Some(Alert::ArchiveDrop { archive: self.archive.clone(), dropped: self.dropped.clone() })
        } else {
            None
        }
    }
}

/// One suspicious write, counted by the ransomware detector.
#[derive(Debug)]
struct BurstEntry {
    folder: PathBuf,
    path: PathBuf,
    at: Instant,
}

/// Stateful correlation of a stream of events.
///
/// Feed it every event in order; it returns the alerts each event completes.
/// Memory is bounded: at most [`MAX_EVENTS`] events are remembered, and every
/// alert fires at most once until its situation clears.
#[derive(Debug)]
pub struct Correlator {
    window: Duration,
    events: VecDeque<Remembered>,
    last_seen: HashMap<PathBuf, Instant>,
    archive: Option<PendingArchive>,
    bursts: VecDeque<BurstEntry>,
    alerted: HashSet<PathBuf>,
}

impl Correlator {
    /// `window` is how long an archive stays "fresh" for a drop correlation.
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            events: VecDeque::new(),
            last_seen: HashMap::new(),
            archive: None,
            bursts: VecDeque::new(),
            alerted: HashSet::new(),
        }
    }

    /// How many events are currently remembered (the rest were coalesced or
    /// dropped by the window cap). Mostly useful to tests.
    pub fn remembered(&self) -> usize {
        self.events.len()
    }

    /// Processes one event and returns the alerts it completes.
    pub fn push(&mut self, event: Event) -> Vec<Alert> {
        // Unfinished files are noise: their final name will come as a rename.
        if is_transient(&event.path.to_string_lossy()) {
            return Vec::new();
        }

        // Debounce: coalesce repeats of the same path, restarting the timer so
        // a file written every 400 ms counts once.
        let coalesce = self
            .last_seen
            .get(&event.path)
            .is_some_and(|last| event.at.saturating_duration_since(*last) <= DEBOUNCE);
        if coalesce {
            self.last_seen.insert(event.path.clone(), event.at);
            return Vec::new();
        }
        self.last_seen.insert(event.path.clone(), event.at);

        self.remember(event.path.clone(), event.at);
        self.prune(event.at);

        let mut alerts = self.archive_alerts(&event);
        alerts.extend(self.burst_alert(&event));
        alerts
    }

    /// Remembers an event, dropping the oldest when the cap is reached.
    fn remember(&mut self, path: PathBuf, at: Instant) {
        self.events.push_back(Remembered { path, at });
        while self.events.len() > MAX_EVENTS {
            self.forget_oldest();
        }
    }

    /// Drops the oldest remembered event, and its debounce entry when no newer
    /// event for the same path supersedes it.
    fn forget_oldest(&mut self) {
        if let Some(old) = self.events.pop_front() {
            if self.last_seen.get(&old.path) == Some(&old.at) {
                self.last_seen.remove(&old.path);
            }
        }
    }

    /// Drops remembered events and burst entries that are too old to matter,
    /// and keeps the debounce table bounded.
    fn prune(&mut self, now: Instant) {
        let retention = self.window.max(RANSOM_WINDOW);
        while self.events.front().is_some_and(|front| now.saturating_duration_since(front.at) > retention) {
            self.forget_oldest();
        }
        while self.bursts.front().is_some_and(|front| now.saturating_duration_since(front.at) > RANSOM_WINDOW) {
            self.bursts.pop_front();
        }
        if self.last_seen.len() > MAX_EVENTS {
            self.last_seen.retain(|_, at| now.saturating_duration_since(*at) <= DEBOUNCE);
        }
    }

    /// Archive-drop correlation.
    fn archive_alerts(&mut self, event: &Event) -> Vec<Alert> {
        if !matches!(event.kind, EventKind::Created | EventKind::RenamedTo) {
            return Vec::new();
        }

        if is_archive(&event.path) {
            // A new archive replaces the previous one: only the latest matters.
            self.archive = Some(PendingArchive {
                archive: event.path.clone(),
                at: event.at,
                dropped: Vec::new(),
                fired: false,
            });
            return Vec::new();
        }

        let expired = self
            .archive
            .as_ref()
            .is_some_and(|pending| event.at.saturating_duration_since(pending.at) > self.window);
        if expired {
            self.archive = None;
            return Vec::new();
        }
        let Some(pending) = &mut self.archive else { return Vec::new() };
        if !is_dropped_candidate(&event.path) {
            return Vec::new();
        }
        if !pending.dropped.contains(&event.path) {
            pending.dropped.push(event.path.clone());
        }
        if pending.fired {
            return Vec::new();
        }
        let alert = pending.alert();
        if alert.is_some() {
            pending.fired = true;
        }
        alert.into_iter().collect()
    }

    /// Ransomware-burst correlation: distinct suspicious files per folder in a
    /// sliding window of [`RANSOM_WINDOW`].
    fn burst_alert(&mut self, event: &Event) -> Vec<Alert> {
        if is_ransomware_ext(&event.path) {
            if let Some(folder) = event.path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                self.bursts.push_back(BurstEntry {
                    folder: folder.to_path_buf(),
                    path: event.path.clone(),
                    at: event.at,
                });
                while self.bursts.len() > MAX_EVENTS {
                    self.bursts.pop_front();
                }
            }
        }

        // Distinct paths per folder, in arrival order.
        let mut seen: HashSet<(&Path, &Path)> = HashSet::new();
        let mut per_folder: HashMap<&Path, Vec<&Path>> = HashMap::new();
        for entry in &self.bursts {
            if seen.insert((entry.folder.as_path(), entry.path.as_path())) {
                per_folder.entry(entry.folder.as_path()).or_default().push(entry.path.as_path());
            }
        }

        let mut alerts = Vec::new();
        for (folder, samples) in &per_folder {
            if samples.len() >= BURST_THRESHOLD && !self.alerted.contains(*folder) {
                self.alerted.insert(folder.to_path_buf());
                alerts.push(Alert::RansomwareBurst {
                    folder: folder.to_path_buf(),
                    count: samples.len(),
                    samples: samples.iter().take(MAX_SAMPLES).map(|path| path.to_path_buf()).collect(),
                });
            }
        }
        // Re-arm a folder once its burst has subsided.
        self.alerted
            .retain(|folder| per_folder.get(folder.as_path()).is_some_and(|samples| samples.len() >= BURST_THRESHOLD));
        alerts
    }
}

/// Lower-case extension of `path`, empty when there is none.
fn extension(path: &Path) -> String {
    path.extension().and_then(|ext| ext.to_str()).unwrap_or_default().to_ascii_lowercase()
}

/// Archive or disk image that can carry an executable payload.
fn is_archive(path: &Path) -> bool {
    matches!(
        extension(path).as_str(),
        "zip" | "rar" | "7z" | "iso" | "cab" | "tar" | "gz" | "tgz" | "xz" | "bz2" | "zst" | "lz" | "lzma" | "arj" | "ace"
    )
}

/// Script a shortcut could launch.
fn is_script(path: &Path) -> bool {
    matches!(
        extension(path).as_str(),
        "js" | "jse" | "vbs" | "vbe" | "wsf" | "wsh" | "ps1" | "psm1" | "bat" | "cmd" | "hta" | "py" | "reg"
    )
}

/// Files worth following when an archive lands.
fn is_dropped_candidate(path: &Path) -> bool {
    matches!(extension(path).as_str(), "exe" | "dll" | "lnk") || is_script(path)
}

/// Is this DLL one Windows itself ships? Purely a path heuristic: signature
/// checks live in the trust module and need the file, which this module never
/// reads.
fn is_system_dll(path: &Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    ["\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\", "\\windows\\servicing\\"]
        .iter()
        .any(|dir| text.contains(dir))
}

/// Extension typically appended by ransomware. Entropy of the content is not
/// visible from an event, so the extension is the proxy used here.
fn is_ransomware_ext(path: &Path) -> bool {
    matches!(
        extension(path).as_str(),
        "locked"
            | "enc"
            | "crypt"
            | "crypted"
            | "encrypted"
            | "locky"
            | "wcry"
            | "wncry"
            | "ryuk"
            | "zepto"
            | "crypto"
            | "cript"
            | "xor"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    #[test]
    fn transient_names_are_skipped() {
        assert!(is_transient("setup.exe.crdownload"));
        assert!(is_transient("movie.mp4.part"));
        assert!(is_transient("notes.tmp"));
        assert!(is_transient(r"C:\Users\ada\Downloads\big.iso.opdownload"));
        assert!(is_transient("file.download"));
        assert!(is_transient("~$report.docx"));
        assert!(is_transient(r"C:\work\~$sheet.xlsx"));
        assert!(is_transient("payload.filepart"));
        assert!(is_transient("UPPER.TMP"));

        assert!(!is_transient("report.docx"));
        assert!(!is_transient("setup.exe"));
        assert!(!is_transient("archive.zip"));
    }

    #[test]
    fn repeated_events_of_one_path_are_coalesced() {
        let t = Instant::now();
        let mut correlator = Correlator::new(Duration::from_secs(60));
        let path = PathBuf::from(r"C:\work\notes.txt");
        let push = |correlator: &mut Correlator, offset: u64| {
            correlator.push(Event::new(path.clone(), EventKind::Modified, t + ms(offset)))
        };

        assert!(push(&mut correlator, 0).is_empty());
        assert_eq!(correlator.remembered(), 1);
        // 400 ms later: coalesced, and the timer restarts.
        assert!(push(&mut correlator, 400).is_empty());
        assert_eq!(correlator.remembered(), 1);
        // 400 ms after that: still inside the restarted 500 ms.
        assert!(push(&mut correlator, 800).is_empty());
        assert_eq!(correlator.remembered(), 1);
        // Exactly 500 ms after the last one: still coalesced.
        assert!(push(&mut correlator, 1300).is_empty());
        assert_eq!(correlator.remembered(), 1);
        // 501 ms: a distinct event.
        assert!(push(&mut correlator, 1801).is_empty());
        assert_eq!(correlator.remembered(), 2);
    }

    #[test]
    fn out_of_order_events_do_not_panic() {
        let t = Instant::now();
        let mut correlator = Correlator::new(Duration::from_secs(2));
        let path = PathBuf::from(r"C:\work\a.txt");
        assert!(correlator.push(Event::new(path.clone(), EventKind::Modified, t + Duration::from_secs(1))).is_empty());
        // An earlier timestamp reads as "no time passed", so it coalesces.
        assert!(correlator.push(Event::new(path, EventKind::Modified, t)).is_empty());
        assert_eq!(correlator.remembered(), 1);
    }

    #[test]
    fn the_correlator_ignores_transient_files() {
        let t = Instant::now();
        let mut correlator = Correlator::new(Duration::from_secs(60));
        // An unfinished download is not an archive yet.
        assert!(correlator.push(Event::new(r"C:\Downloads\setup.zip.crdownload", EventKind::Created, t)).is_empty());
        assert_eq!(correlator.remembered(), 0);
        // The completed rename is, and the drop that follows is caught.
        correlator.push(Event::new(r"C:\Downloads\setup.zip", EventKind::RenamedTo, t + ms(10)));
        correlator.push(Event::new(r"C:\Temp\setup.exe", EventKind::Created, t + ms(20)));
        let alerts = correlator.push(Event::new(r"C:\Temp\hooks.dll", EventKind::Created, t + ms(30)));
        assert_eq!(alerts.len(), 1);
        assert!(matches!(alerts[0], Alert::ArchiveDrop { .. }));
    }

    #[test]
    fn archive_drop_fires_on_exe_and_untrusted_dll() {
        let t = Instant::now();
        let mut correlator = Correlator::new(Duration::from_secs(2));
        let archive = PathBuf::from(r"C:\Users\ada\Downloads\setup.zip");
        let exe = PathBuf::from(r"C:\Users\ada\AppData\Local\Temp\setup.exe");
        let dll = PathBuf::from(r"C:\Users\ada\AppData\Local\Temp\hooks.dll");

        assert!(correlator.push(Event::new(archive.clone(), EventKind::Created, t)).is_empty());
        assert!(correlator.push(Event::new(exe.clone(), EventKind::Created, t + ms(300))).is_empty());
        let alerts = correlator.push(Event::new(dll.clone(), EventKind::Created, t + ms(600)));
        assert_eq!(alerts, vec![Alert::ArchiveDrop { archive, dropped: vec![exe, dll] }]);
    }

    #[test]
    fn archive_drop_respects_the_window_edges() {
        let t = Instant::now();
        let window = Duration::from_secs(2);
        let archive = PathBuf::from(r"C:\Users\ada\Downloads\setup.zip");
        let exe = PathBuf::from(r"C:\Users\ada\AppData\Local\Temp\setup.exe");
        let dll = PathBuf::from(r"C:\Users\ada\AppData\Local\Temp\hooks.dll");

        // Exactly at the edge, both files still correlate.
        let mut inside = Correlator::new(window);
        inside.push(Event::new(archive.clone(), EventKind::Created, t));
        inside.push(Event::new(exe.clone(), EventKind::Created, t + window));
        assert_eq!(inside.push(Event::new(dll.clone(), EventKind::Created, t + window)).len(), 1);

        // One nanosecond later, the archive is stale.
        let mut outside = Correlator::new(window);
        outside.push(Event::new(archive, EventKind::Created, t));
        outside.push(Event::new(exe, EventKind::Created, t + window));
        assert!(outside.push(Event::new(dll, EventKind::Created, t + window + Duration::from_nanos(1))).is_empty());
    }

    #[test]
    fn archive_drop_needs_an_untrusted_dll() {
        let t = Instant::now();
        let archive = PathBuf::from(r"C:\Users\ada\Downloads\setup.zip");
        let exe = PathBuf::from(r"C:\Users\ada\AppData\Local\Temp\setup.exe");
        let pinned = PathBuf::from(r"C:\Windows\System32\kernel32.dll");

        // A system DLL next to an EXE is expected, not a drop.
        let mut trusted = Correlator::new(Duration::from_secs(2));
        trusted.push(Event::new(archive.clone(), EventKind::Created, t));
        trusted.push(Event::new(exe.clone(), EventKind::Created, t + ms(10)));
        assert!(trusted.push(Event::new(pinned, EventKind::Created, t + ms(20))).is_empty());

        // An EXE alone does not fire either.
        let mut lone = Correlator::new(Duration::from_secs(2));
        lone.push(Event::new(archive, EventKind::Created, t));
        assert!(lone.push(Event::new(exe, EventKind::Created, t + ms(10))).is_empty());
    }

    #[test]
    fn archive_drop_fires_on_lnk_and_script() {
        let t = Instant::now();
        let mut correlator = Correlator::new(Duration::from_secs(2));
        let archive = PathBuf::from(r"C:\Users\ada\Downloads\invoice.iso");
        let lnk = PathBuf::from(r"C:\Users\ada\Desktop\invoice.lnk");
        let script = PathBuf::from(r"C:\Users\ada\AppData\Local\Temp\invoice.ps1");

        assert!(correlator.push(Event::new(archive.clone(), EventKind::Created, t)).is_empty());
        assert!(correlator.push(Event::new(lnk.clone(), EventKind::Created, t + ms(100))).is_empty());
        let alerts = correlator.push(Event::new(script.clone(), EventKind::Created, t + ms(200)));
        assert_eq!(alerts, vec![Alert::ArchiveDrop { archive, dropped: vec![lnk, script] }]);
    }

    #[test]
    fn ransomware_burst_is_detected() {
        let t = Instant::now();
        let mut correlator = Correlator::new(Duration::from_secs(60));
        let folder = PathBuf::from(r"C:\Users\ada\Documents");
        let names = [
            "a.docx.locked",
            "b.xlsx.enc",
            "c.pptx.crypt",
            "d.pdf.locked",
            "e.jpg.enc",
            "f.mp4.crypt",
            "g.txt.locked",
        ];
        let mut expected = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let path = folder.join(name);
            expected.push(path.clone());
            assert!(correlator
                .push(Event::new(path, EventKind::RenamedTo, t + ms(i as u64 * 100)))
                .is_empty());
        }
        let last = folder.join("h.zip.locked");
        expected.push(last.clone());
        let alerts = correlator.push(Event::new(last, EventKind::RenamedTo, t + ms(700)));
        assert_eq!(
            alerts,
            vec![Alert::RansomwareBurst { folder: folder.clone(), count: 8, samples: expected }]
        );

        // The same burst does not alert twice.
        assert!(correlator
            .push(Event::new(folder.join("i.doc.enc"), EventKind::RenamedTo, t + ms(800)))
            .is_empty());
    }

    #[test]
    fn ordinary_edits_never_look_like_ransomware() {
        let t = Instant::now();
        // Many writes to one file are one file, not a burst.
        let mut edits = Correlator::new(Duration::from_secs(60));
        let doc = PathBuf::from(r"C:\work\essay.docx");
        for i in 0..30u64 {
            assert!(edits.push(Event::new(doc.clone(), EventKind::Modified, t + ms(i * 600))).is_empty());
        }

        // Even a ransomware extension stays quiet when it is a single file
        // rewritten over and over.
        let mut locked = Correlator::new(Duration::from_secs(60));
        let path = PathBuf::from(r"C:\work\essay.docx.locked");
        locked.push(Event::new(path.clone(), EventKind::RenamedTo, t));
        for i in 1..20u64 {
            assert!(locked.push(Event::new(path.clone(), EventKind::Modified, t + ms(i * 600))).is_empty());
        }

        // Many distinct files with ordinary extensions are just activity.
        let mut inbox = Correlator::new(Duration::from_secs(60));
        for i in 0..20u64 {
            let path = PathBuf::from(format!(r"C:\work\inbox\m{i}.docx"));
            assert!(inbox.push(Event::new(path, EventKind::Created, t + ms(i * 100))).is_empty());
        }
    }

    #[test]
    fn burst_counts_only_the_last_ten_seconds() {
        let t = Instant::now();
        let folder = PathBuf::from(r"C:\vault");
        let event = |i: u64, at: Duration| {
            Event::new(folder.join(format!("f{i}.locked")), EventKind::RenamedTo, t + at)
        };

        // The oldest is exactly 10 s old: still counted, so 8 in the window.
        let mut inside = Correlator::new(Duration::from_secs(60));
        for i in 0..7 {
            inside.push(event(i, Duration::from_secs(i)));
        }
        assert_eq!(inside.push(event(7, Duration::from_secs(10))).len(), 1);

        // One nanosecond more and the oldest drops out: only 7 remain.
        let mut outside = Correlator::new(Duration::from_secs(60));
        for i in 0..7 {
            outside.push(event(i, Duration::from_secs(i)));
        }
        assert!(outside.push(event(7, Duration::from_secs(10) + Duration::from_nanos(1))).is_empty());
    }

    #[test]
    fn window_cap_forgets_the_oldest_events() {
        let t = Instant::now();
        // A one-hour window so age, not the cap, would never drop events.
        let mut correlator = Correlator::new(Duration::from_secs(3600));
        for i in 0..2050u64 {
            let path = PathBuf::from(format!(r"C:\work\file{i}.txt"));
            correlator.push(Event::new(path, EventKind::Modified, t + ms(i)));
        }
        assert_eq!(correlator.remembered(), 2048);
    }

    #[test]
    fn retry_delays_grow_to_one_second() {
        let delays: Vec<Duration> = retry_delays().collect();
        assert_eq!(delays.first(), Some(&Duration::from_millis(50)));
        assert_eq!(delays.last(), Some(&Duration::from_secs(1)));
        assert!(delays.windows(2).all(|pair| pair[0] <= pair[1]));
        let total: Duration = delays.iter().sum();
        assert!(total >= Duration::from_secs(7) && total <= Duration::from_secs(9));
    }

    #[test]
    fn size_stability_needs_two_equal_reads() {
        assert!(size_is_stable(1024, 1024));
        assert!(size_is_stable(0, 0));
        assert!(!size_is_stable(1024, 1025));
        assert!(!size_is_stable(1025, 1024));
    }
}
