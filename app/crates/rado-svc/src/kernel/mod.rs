//! The service's side of the drivers: connect, hand them the settings, answer their
//! questions, record what they report. Without the drivers installed this only checks
//! every few seconds whether they have appeared.

pub mod paths;
pub mod port;
pub mod protocol;
pub mod shadow;
pub mod verdict;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SendError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use rado_core::processes;
use rado_core::scan::{Detection, Scanner};
use rado_core::watch::lower_priority;
use rado_ipc::{Config, DriverBlocklist, KernelStatus, RegistryGuard};
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::host::Host;
use cache::VerdictCache;
#[cfg(test)]
use cache::Key;
use paths::Volumes;
use port::{Device, Port, Signal};
use protocol::{Command, Event, Kind, NetState, Policy};
use shadow::ShadowCache;
use verdict::{never_stopped, Action, Judge, Outcome};

pub mod cache;

#[cfg(test)]
mod bench;

/// Threads answering the file driver. One per core up to a limit, and never fewer than
/// four: a few very large files must not leave every small one waiting behind them.
/// They take questions straight from the driver, with no queue here in between, so a
/// question that cannot be served in time still times out in the driver as set.
fn workers_wanted() -> usize {
    thread::available_parallelism().map_or(4, |n| n.get()).clamp(4, 8)
}
/// Reports waiting to be recorded and acted on. A worker that finds this full waits,
/// so none is dropped.
const REPORTS: usize = 1024;
const REPORTER: &str = "rado-reports";
type Reports = SyncSender<(Kind, Vec<Action>)>;
/// Questions nobody is left waiting for, judged on their own quieter threads so that the
/// ones answering the driver stay free. A full backlog is judged where it arrives.
const BACKLOG: usize = 4096;
const BACKGROUND_THREADS: usize = 2;
const RETRY_MS: u32 = 5_000;
const REPEAT_AFTER: Duration = Duration::from_secs(60);
/// How long the drivers must run before a new boot is trusted to load them again.
const STABLE_AFTER: Duration = Duration::from_secs(10 * 60);
const TRIAL_MARKER: &str = "driver-trial.lock";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

struct Shared {
    host: Weak<Host>,
    data_dir: PathBuf,
    stop: Signal,
    port: Mutex<Option<Arc<Port>>>,
    net: Mutex<Option<Arc<Device>>>,
    scanner: RwLock<Arc<Scanner>>,
    /// Clean answers the driver may not have to ask about again, and the generation of
    /// rules and settings they were given under.
    verdicts: VerdictCache,
    generation: AtomicU64,
    generation_stamp: Mutex<u64>,
    blocklist: RwLock<Arc<HashSet<String>>>,
    shadow: ShadowCache,
    connections_blocked: AtomicU64,
    recent: Mutex<HashMap<String, Instant>>,
    note: Mutex<Option<String>>,
}

pub struct Bridge {
    shared: Arc<Shared>,
    supervisor: Mutex<Option<JoinHandle<()>>>,
}

/// SHA-256 values, one per line, optionally followed by `;name`. `#` starts a comment.
fn load_blocklist(data_dir: &Path) -> HashSet<String> {
    fs::read_to_string(data_dir.join("driver-blocklist.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let hash = line.split(';').next()?.trim().to_lowercase();
            (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hash)
        })
        .collect()
}

/// Names to refuse, as the network driver wants them: lower case, each ended by a NUL.
fn domain_blob(text: &str) -> Vec<u8> {
    let mut blob = Vec::new();
    let names = text.lines().map(|l| l.split('#').next().unwrap_or("").trim().trim_end_matches('.').to_ascii_lowercase());
    let valid = names.filter(|n| {
        n.contains('.')
            && n.len() < protocol::HOST_CHARS
            && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    });
    for name in valid.take(protocol::MAX_DOMAINS) {
        if blob.len() + name.len() + 1 > protocol::MAX_DOMAIN_BYTES {
            break;
        }
        blob.extend_from_slice(name.as_bytes());
        blob.push(0);
    }
    blob
}

/// What the file driver is told to do. `active` is whether real-time protection is on.
fn policy(config: &Config, active: bool) -> Policy {
    let kernel = &config.kernel;
    let on = active && kernel.enabled;
    Policy {
        version: protocol::VERSION,
        timeout_ms: kernel.verdict_timeout_ms,
        block_executables_on_timeout: u32::from(on && kernel.block_on_timeout),
        scan_on_execute: u32::from(on && kernel.scan_on_execute),
        notify_on_modify: u32::from(on && config.realtime.watch_files),
        shadow_protected: u32::from(on && kernel.protect_documents),
        process_guard: u32::from(on && config.realtime.guard_processes && kernel.process_guard),
        driver_blocklist: if !on {
            0
        } else {
            match kernel.driver_blocklist {
                DriverBlocklist::Off => 0,
                DriverBlocklist::Audit => 1,
                DriverBlocklist::Block => 2,
            }
        },
        registry_guard: if !on {
            0
        } else {
            match kernel.registry_guard {
                RegistryGuard::Off => 0,
                RegistryGuard::Monitor => 1,
                RegistryGuard::Block => 2,
            }
        },
        // Pausing protection does not open RADO itself to being killed.
        self_protect: u32::from(kernel.enabled && kernel.self_protection),
        clean_cache: u32::from(kernel.clean_cache),
        reserved: 0,
    }
}

fn protected_folders(config: &Config) -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> = rado_core::profiles::homes()
        .iter()
        .flat_map(|home| ["Desktop", "Documents", "Pictures"].map(|name| home.join(name)))
        .filter(|folder| folder.is_dir())
        .collect();
    folders.extend(config.kernel.protected_folders.iter().map(PathBuf::from));
    folders
}

/// Guards against a crash loop: a driver that stops Windows would otherwise be loaded
/// again at every start. A marker is on disk while the drivers are unproven; finding one we
/// did not write means the PC went down without the service stopping, and nothing is loaded.
struct Trial {
    marker: PathBuf,
    since: Option<Instant>,
    proven: bool,
}

impl Trial {
    fn new(data_dir: &Path) -> Self {
        Self { marker: data_dir.join(TRIAL_MARKER), since: None, proven: false }
    }

    fn blocked(&self) -> bool {
        self.since.is_none() && !self.proven && self.marker.exists()
    }

    /// Call before touching a driver. The marker must be on disk before the driver runs.
    fn begin(&mut self) -> io::Result<()> {
        if self.since.is_none() && !self.proven {
            let mut file = fs::File::create(&self.marker)?;
            file.write_all(b"RADO is trying its drivers. If this file outlives a restart, they are not loaded.\r\n")?;
            file.sync_all()?;
            self.since = Some(Instant::now());
        }
        Ok(())
    }

    fn settle(&mut self, stable_after: Duration) {
        if self.since.is_some_and(|at| at.elapsed() >= stable_after) {
            self.proven = true;
            self.end();
        }
    }

    /// An orderly end: the next start may load the drivers.
    fn end(&mut self) {
        if self.since.take().is_some() {
            let _ = fs::remove_file(&self.marker);
        }
    }
}

fn driver_installed(name: &str) -> bool {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .is_ok_and(|manager| manager.open_service(name, ServiceAccess::QUERY_STATUS).is_ok())
}

/// Loads a driver that is installed but not running. Quietly does nothing if it is not.
fn start_driver(name: &str) {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else { return };
    let Ok(driver) = manager.open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS) else { return };
    if driver.query_status().is_ok_and(|s| s.current_state == ServiceState::Stopped) {
        let _ = driver.start::<&str>(&[]);
    }
}

impl Bridge {
    /// Ready, but not yet looking for drivers: see [`Self::run`].
    pub fn new(host: Weak<Host>, data_dir: &Path, scanner: Arc<Scanner>) -> Option<Self> {
        let shared = Arc::new(Shared {
            host,
            data_dir: data_dir.to_owned(),
            stop: Signal::new(true).ok()?,
            port: Mutex::default(),
            net: Mutex::default(),
            scanner: RwLock::new(scanner),
            verdicts: VerdictCache::default(),
            generation: AtomicU64::new(1),
            generation_stamp: Mutex::new(0),
            blocklist: RwLock::default(),
            shadow: ShadowCache::new(data_dir),
            connections_blocked: AtomicU64::new(0),
            recent: Mutex::default(),
            note: Mutex::default(),
        });
        Some(Self { shared, supervisor: Mutex::default() })
    }

    /// Starts looking for the drivers. The host must be able to reach this bridge first.
    pub fn run(&self) {
        let shared = self.shared.clone();
        *lock(&self.supervisor) = Some(thread::spawn(move || supervise(&shared)));
    }

    pub fn stop(&self) {
        self.shared.stop.set();
        if let Some(supervisor) = lock(&self.supervisor).take() {
            // The supervisor or the reporter may itself drop the last host: neither can
            // wait for the supervisor, which waits for the reporter.
            if supervisor.thread().id() != thread::current().id() && thread::current().name() != Some(REPORTER) {
                let _ = supervisor.join();
            }
        }
    }

    /// Whether the file driver is connected and judging processes.
    pub fn guards_processes(&self, config: &Config) -> bool {
        lock(&self.shared.port).is_some() && policy(config, true).process_guard != 0
    }

    /// Sends the drivers everything they need to match the settings.
    pub fn refresh(&self, config: &Config, active: bool, scanner: Arc<Scanner>) {
        // A new engine or changed settings make old verdicts useless; reapplying the same
        // ones (a pause, a resume) must not throw away a cache that is still right.
        let stamp = {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            Arc::as_ptr(&scanner).hash(&mut hasher);
            format!("{:?}", config.exclusions).hash(&mut hasher);
            format!("{:?}", config.kernel).hash(&mut hasher);
            hasher.finish()
        };
        // The engine first, the generation after: a worker that sees the new number is
        // then sure to see the new engine, and never files an old answer under it.
        *self.shared.scanner.write().unwrap_or_else(|e| e.into_inner()) = scanner;
        {
            let mut known = lock(&self.shared.generation_stamp);
            if *known != stamp {
                *known = stamp;
                self.shared.generation.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.shared.push(config, active);
    }

    /// For the folder watcher: a file version the drivers (or the watcher) just found clean
    /// is not read a second time.
    pub fn check_once(&self, path: &Path, scanner: &Arc<Scanner>) -> Option<Detection> {
        let generation = self.shared.generation.load(Ordering::SeqCst);
        // Only what this very engine judged may be reused.
        let current = Arc::ptr_eq(&self.shared.scanner.read().unwrap_or_else(|e| e.into_inner()), scanner);
        if current {
            self.shared.verdicts.check(scanner, path, generation)
        } else {
            scanner.check_file(path)
        }
    }

    pub fn status(&self, config: &Config) -> KernelStatus {
        let port = lock(&self.shared.port).clone();
        let stats = port.as_ref().and_then(|p| p.stats().ok()).unwrap_or_default();
        let network = lock(&self.shared.net).is_some();
        KernelStatus {
            file_driver: port.is_some(),
            network_driver: network,
            isolated: network && config.kernel.network_isolation,
            files_checked: stats.files_checked,
            blocked: stats.blocked,
            cache_hits: stats.cache_hits,
            timeouts: stats.timeouts,
            documents_saved: stats.snapshots,
            connections_blocked: self.shared.connections_blocked.load(Ordering::Relaxed),
            note: lock(&self.shared.note).clone(),
        }
    }

    /// Hourly upkeep of the document copies.
    pub fn prune(&self, config: &Config) {
        let max = u64::from(config.kernel.shadow_max_gb) << 30;
        let keep = Duration::from_secs(u64::from(config.kernel.shadow_keep_days) * 86_400);
        let _ = self.shared.shadow.prune(max, keep);
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Shared {
    fn push(&self, config: &Config, active: bool) {
        *self.blocklist.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(load_blocklist(&self.data_dir));
        if let Some(port) = lock(&self.port).clone() {
            if let Err(e) = push_files(&port, config, active) {
                *lock(&self.note) = Some(format!("the file driver refused the settings: {e}"));
            }
        }
        if let Some(net) = lock(&self.net).clone() {
            if let Err(e) = self.push_network(&net, config, active) {
                *lock(&self.note) = Some(format!("the network driver refused the settings: {e}"));
            }
        }
    }

    fn push_network(&self, net: &Device, config: &Config, active: bool) -> std::io::Result<()> {
        let kernel = &config.kernel;
        let state = NetState {
            version: protocol::VERSION,
            // Isolation is its own switch: it holds with real-time protection paused.
            isolated: u32::from(kernel.enabled && kernel.network_isolation),
            flags: 0,
            reserved: 0,
        };
        // SAFETY: four plain numbers, read as bytes.
        let bytes = unsafe {
            std::slice::from_raw_parts(std::ptr::from_ref(&state).cast::<u8>(), std::mem::size_of::<NetState>())
        };
        net.set(protocol::IOCTL_SET_STATE, bytes)?;
        let domains = if active && kernel.enabled && kernel.network_filter {
            domain_blob(&fs::read_to_string(self.data_dir.join("blocked-domains.txt")).unwrap_or_default())
        } else {
            Vec::new()
        };
        net.set(protocol::IOCTL_SET_DOMAINS, &domains)
    }

    /// Whether this was not already recorded a moment ago.
    fn fresh(&self, key: String) -> bool {
        let mut recent = lock(&self.recent);
        if recent.len() > 512 {
            recent.retain(|_, at| at.elapsed() < REPEAT_AFTER);
        }
        match recent.insert(key, Instant::now()) {
            Some(before) => before.elapsed() >= REPEAT_AFTER,
            None => true,
        }
    }

    fn perform(&self, host: &Host, cause: Kind, actions: Vec<Action>) {
        for action in actions {
            if repeat_key(cause, &action).is_none_or(|key| self.fresh(key)) {
                host.kernel_action(action);
            }
        }
    }
}

/// What makes two actions the same report, so that a busy program does not flood the
/// history. `None` is never a repeat.
fn repeat_key(cause: Kind, action: &Action) -> Option<String> {
    match action {
        Action::Record { kind, subject, detail } => Some(format!("{kind}|{subject}|{detail}")),
        // By cause as well: a file that was still open when first judged cannot be moved
        // then, and the report that follows when it is closed must get through.
        Action::Caught(found) => Some(format!("caught|{cause:?}|{}", found.path.display())),
        Action::Launch { .. } => None,
    }
}

fn push_files(port: &Port, config: &Config, active: bool) -> std::io::Result<()> {
    let mut command = Command::new(protocol::COMMAND_SET_POLICY);
    command.policy = policy(config, active);
    port.send(&command)?;
    port.send(&Command::new(protocol::COMMAND_CLEAR_FOLDERS))?;
    let volumes = Volumes::current();
    let folders = protected_folders(config)
        .into_iter()
        .filter_map(|f| volumes.to_device(&f.to_string_lossy()))
        .filter_map(|device| Command::new(protocol::COMMAND_ADD_FOLDER).with_path(&device))
        .take(protocol::MAX_FOLDERS);
    for folder in folders {
        port.send(&folder)?;
    }
    // Anything remembered as clean is judged again: rules or exclusions may have changed.
    port.send(&Command::new(protocol::COMMAND_FLUSH_CACHE))
}

/// Records and acts on what the workers found, so that none of it (the history, a file
/// moved to quarantine) delays the next answer. Ends once every worker has.
fn report(shared: &Shared, inbox: Receiver<(Kind, Vec<Action>)>) {
    for (cause, actions) in inbox {
        let Some(host) = shared.host.upgrade() else { return };
        shared.perform(&host, cause, actions);
    }
}

#[derive(Clone)]
struct Later {
    sender: SyncSender<Event>,
    /// What is already waiting: a file written ten times in a row is judged once.
    queued: Arc<Mutex<HashSet<(Kind, String)>>>,
}

impl Later {
    fn new(size: usize) -> (Self, Receiver<Event>) {
        let (sender, receiver) = sync_channel(size);
        (Self { sender, queued: Arc::default() }, receiver)
    }

    /// Gives the event back when there is no room: it must then be judged at once.
    fn push(&self, event: Event) -> Result<(), Event> {
        let key = (event.kind, event.path.clone());
        if !lock(&self.queued).insert(key.clone()) {
            return Ok(());
        }
        self.sender.try_send(event).map_err(|refused| {
            lock(&self.queued).remove(&key);
            match refused {
                TrySendError::Full(event) | TrySendError::Disconnected(event) => event,
            }
        })
    }

}

/// Runs `with` on everything a decision needs, as it is right now.
fn judging<T>(shared: &Shared, host: &Host, volumes: &Volumes, with: impl FnOnce(&Judge) -> T) -> T {
    // Before the settings and the engine are read: see `Bridge::refresh`.
    let generation = shared.generation.load(Ordering::SeqCst);
    let config = host.config();
    let scanner = shared.scanner.read().unwrap_or_else(|e| e.into_inner()).clone();
    let blocklist = shared.blocklist.read().unwrap_or_else(|e| e.into_inner()).clone();
    with(&Judge {
        config: &config,
        scanner: &scanner,
        blocklist: &blocklist,
        volumes,
        shadow: &shared.shadow,
        cache: &shared.verdicts,
        generation,
        image_of: &processes::image_path,
        trusted: &rado_core::is_trusted,
    })
}

fn send_actions(shared: &Shared, host: &Host, reports: &Reports, cause: Kind, actions: Vec<Action>) {
    if actions.is_empty() {
        return;
    }
    // Only if the reporter is gone: then do it here rather than lose it.
    if let Err(SendError((cause, actions))) = reports.send((cause, actions)) {
        shared.perform(host, cause, actions);
    }
}

/// Judges what was put off, until every thread that could add to it has ended.
fn serve_later(shared: &Shared, queued: &Mutex<HashSet<(Kind, String)>>, backlog: &Mutex<Receiver<Event>>, reports: &Reports) {
    lower_priority();
    let mut volumes = Volumes::current();
    let mut mapped = Instant::now();
    loop {
        let Ok(event) = lock(backlog).recv() else { return };
        // A later change to this file queues it again.
        lock(queued).remove(&(event.kind, event.path.clone()));
        if shared.stop.wait(0) {
            return;
        }
        let Some(host) = shared.host.upgrade() else { return };
        if mapped.elapsed() > Duration::from_secs(10) {
            volumes = Volumes::current();
            mapped = Instant::now();
        }
        let outcome = judging(shared, &host, &volumes, |judge| judge.decide(&event));
        send_actions(shared, &host, reports, event.kind, outcome.actions);
    }
}

/// Answers the file driver until the port is closed or the bridge stops.
fn serve_files(shared: &Shared, port: &Port, reports: &Reports, later: &Later) {
    let mut volumes = Volumes::current();
    let mut mapped = Instant::now();
    loop {
        let (message, raw) = match port.receive() {
            Ok(Some(next)) => next,
            Ok(None) => return,
            Err(e) => {
                // Only this port: the supervisor may have connected a new one already.
                let mut current = lock(&shared.port);
                if current.as_ref().is_some_and(|p| std::ptr::eq(Arc::as_ptr(p), port)) {
                    *lock(&shared.note) = Some(format!("lost the file driver: {e}"));
                    current.take();
                    port.stop.set();
                }
                return;
            }
        };
        let Some(host) = shared.host.upgrade() else { return };
        // A drive may have been plugged in since.
        if mapped.elapsed() > Duration::from_secs(10) {
            volumes = Volumes::current();
            mapped = Instant::now();
        }
        let asked = raw.flags & protocol::FLAG_REPLY_EXPECTED != 0;
        let Some(event) = raw.read() else {
            if asked {
                let _ = port.reply(message, protocol::Reply { version: protocol::VERSION, ..Default::default() });
            }
            continue;
        };
        // No program is ever stopped over an installed file, and nothing waits for a
        // report: both are answered now and judged afterwards.
        let now = judging(shared, &host, &volumes, |judge| {
            let path = PathBuf::from(volumes.to_dos(&event.path));
            if asked && never_stopped(&event, &path) {
                return judge.known_clean(&path).then(|| Outcome { cache_clean: true, ..Default::default() });
            }
            let put_off = !asked && event.kind == Kind::FileModified;
            (!put_off).then(|| judge.decide(&event))
        });
        // Answer before doing anything slow: a program is waiting.
        if asked {
            let reply = protocol::Reply {
                version: protocol::VERSION,
                verdict: if now.as_ref().is_some_and(|o| o.block) { protocol::VERDICT_BLOCK } else { protocol::VERDICT_ALLOW },
                cache_clean: u32::from(now.as_ref().is_some_and(|o| o.cache_clean)),
                reserved: 0,
            };
            let _ = port.reply(message, reply);
        }
        let kind = event.kind;
        let outcome = match now {
            Some(outcome) => outcome,
            None => match later.push(event) {
                Ok(()) => continue,
                Err(event) => judging(shared, &host, &volumes, |judge| judge.decide(&event)),
            },
        };
        send_actions(shared, &host, reports, kind, outcome.actions);
    }
}

/// Records what the network driver stopped.
fn serve_network(shared: &Shared, net: &Device) {
    loop {
        let event = match net.next_event() {
            Ok(Some(Some(event))) => event,
            Ok(Some(None)) => continue,
            Ok(None) => return,
            Err(e) => {
                let mut current = lock(&shared.net);
                if current.as_ref().is_some_and(|d| std::ptr::eq(Arc::as_ptr(d), net)) {
                    *lock(&shared.note) = Some(format!("lost the network driver: {e}"));
                    current.take();
                }
                return;
            }
        };
        if !event.blocked {
            continue;
        }
        shared.connections_blocked.fetch_add(1, Ordering::Relaxed);
        let Some(host) = shared.host.upgrade() else { return };
        let app = if event.app.is_empty() { "a program".to_owned() } else { Volumes::current().to_dos(&event.app) };
        let target = if event.host.is_empty() { event.address.to_string() } else { event.host.clone() };
        let direction = if event.inbound { "from" } else { "to" };
        let detail = format!("connection {direction} {target}, port {}", event.port);
        if shared.fresh(format!("net|{app}|{detail}")) {
            host.kernel_action(Action::Record { kind: "blocked", subject: app, detail });
        }
    }
}

/// When the two lists the user may edit were last changed.
fn list_stamps(data_dir: &Path) -> [Option<SystemTime>; 2] {
    ["driver-blocklist.txt", "blocked-domains.txt"]
        .map(|name| fs::metadata(data_dir.join(name)).and_then(|m| m.modified()).ok())
}

fn supervise(shared: &Arc<Shared>) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let (reports, inbox) = sync_channel(REPORTS);
    let reporter = {
        let shared = shared.clone();
        thread::Builder::new().name(REPORTER.into()).spawn(move || report(&shared, inbox))
    };
    let (later, backlog) = Later::new(BACKLOG);
    let backlog = Arc::new(Mutex::new(backlog));
    let background: Vec<JoinHandle<()>> = (0..BACKGROUND_THREADS)
        .map(|_| {
            let (shared, later, backlog, reports) = (shared.clone(), later.clone(), backlog.clone(), reports.clone());
            thread::spawn(move || {
                // Its own sender is dropped: the queue closes once the others are gone.
                let Later { sender, queued } = later;
                drop(sender);
                serve_later(&shared, &queued, &backlog, &reports)
            })
        })
        .collect();
    let mut had = (false, false);
    let mut lists = list_stamps(&shared.data_dir);
    let mut trial = Trial::new(&shared.data_dir);
    loop {
        if let Some(host) = shared.host.upgrade() {
            let config = host.config();
            let wanted = config.kernel.enabled;
            let installed = wanted && (driver_installed("rado_fs") || driver_installed("rado_wfp"));
            if wanted && trial.blocked() {
                *lock(&shared.note) = Some(format!(
                    "the drivers were not loaded: this PC stopped unexpectedly while trying them. Delete {} to try again",
                    trial.marker.display()
                ));
                disconnect(shared);
            } else if installed && trial.begin().is_err() {
                *lock(&shared.note) = Some("the drivers were not loaded: the safety marker could not be written".into());
            } else if wanted {
                if lock(&shared.port).is_none() {
                    start_driver("rado_fs");
                    match Port::connect() {
                        Ok(port) => {
                            let port = Arc::new(port);
                            *lock(&shared.port) = Some(port.clone());
                            for _ in 0..workers_wanted() {
                                let (shared, port, reports, later) = (shared.clone(), port.clone(), reports.clone(), later.clone());
                                workers.push(thread::spawn(move || serve_files(&shared, &port, &reports, &later)));
                            }
                        }
                        Err(e) => *lock(&shared.note) = Some(format!("the file driver is not connected: {e}")),
                    }
                }
                if lock(&shared.net).is_none() {
                    start_driver("rado_wfp");
                    if let Ok(net) = Device::open() {
                        let net = Arc::new(net);
                        *lock(&shared.net) = Some(net.clone());
                        let shared = shared.clone();
                        workers.push(thread::spawn(move || serve_network(&shared, &net)));
                    }
                }
            } else {
                disconnect(shared);
            }
            // A driver arriving or leaving changes who watches processes, and what the
            // drivers have been told.
            let have = (lock(&shared.port).is_some(), lock(&shared.net).is_some());
            let edited = list_stamps(&shared.data_dir);
            if have != had || (edited != lists && (have.0 || have.1)) {
                had = have;
                lists = edited;
                if have.0 || have.1 {
                    *lock(&shared.note) = None;
                }
                host.rebuild_protection();
            }
        }
        trial.settle(STABLE_AFTER);
        shared.verdicts.prune();
        if shared.stop.wait(RETRY_MS) {
            break;
        }
        workers.retain(|w| !w.is_finished());
    }
    disconnect(shared);
    for worker in workers {
        let _ = worker.join();
    }
    // With the workers gone, this was the last way in.
    drop(later);
    for thread in background {
        let _ = thread.join();
    }
    // With the last sender gone the reporter finishes what is queued and ends.
    drop(reports);
    if let Ok(reporter) = reporter {
        let _ = reporter.join();
    }
    trial.end();
}

/// Tells the workers to stop; the handles close when the last of them lets go.
fn disconnect(shared: &Shared) {
    if let Some(port) = lock(&shared.port).take() {
        port.stop.set();
    }
    if let Some(net) = lock(&shared.net).take() {
        net.stop.set();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pausing_stops_every_check_but_self_protection() {
        let config = Config::default();
        let on = policy(&config, true);
        assert!(on.scan_on_execute == 1 && on.process_guard == 1 && on.registry_guard == 1 && on.self_protect == 1);
        // Fail-open unless the user asks otherwise.
        assert_eq!(on.block_executables_on_timeout, 0);
        let off = policy(&config, false);
        assert_eq!(
            (off.scan_on_execute, off.process_guard, off.registry_guard, off.driver_blocklist, off.shadow_protected),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(off.self_protect, 1);
    }

    #[test]
    fn a_marker_left_by_a_crash_blocks_the_next_start() {
        let folder = std::env::temp_dir().join(format!("rado-trial-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();

        let mut first = Trial::new(&folder);
        assert!(!first.blocked());
        first.begin().unwrap();
        // Our own marker does not stop us.
        assert!(!first.blocked() && folder.join(TRIAL_MARKER).exists());
        // The PC goes down here: nobody ends the trial.
        drop(first);
        let mut second = Trial::new(&folder);
        assert!(second.blocked());
        second.end();
        assert!(folder.join(TRIAL_MARKER).exists(), "a blocked start must not clear the evidence");

        // Deleted by hand: tried again, proven, and no marker is left.
        fs::remove_file(folder.join(TRIAL_MARKER)).unwrap();
        assert!(!second.blocked());
        second.begin().unwrap();
        second.settle(Duration::ZERO);
        assert!(!second.blocked() && !folder.join(TRIAL_MARKER).exists());
        second.begin().unwrap();
        assert!(!folder.join(TRIAL_MARKER).exists(), "proven drivers are not on trial again");
        let _ = fs::remove_dir_all(folder);
    }

    #[test]
    fn the_report_on_close_is_not_a_repeat_of_the_one_on_execute() {
        let found = || {
            Action::Caught(rado_core::scan::Detection {
                path: PathBuf::from(r"C:\x\bad.exe"),
                name: "Test".into(),
                level: rado_core::script::Level::Severe,
                engines: Vec::new(),
                reasons: Vec::new(),
                protected: false,
            })
        };
        let executed = repeat_key(Kind::FileExecute, &found());
        assert_eq!(executed, repeat_key(Kind::FileExecute, &found()));
        assert_ne!(executed, repeat_key(Kind::FileModified, &found()));
    }

    #[test]
    fn a_file_waiting_to_be_judged_is_queued_once_and_a_full_queue_gives_it_back() {
        let event = |path: &str| Event {
            kind: Kind::FileModified,
            flags: 0,
            process_id: 1,
            parent_process_id: 0,
            target_process_id: 0,
            path: path.into(),
            extra: String::new(),
        };
        let (later, backlog) = Later::new(1);
        assert!(later.push(event("a")).is_ok());
        assert!(later.push(event("a")).is_ok(), "already waiting");
        assert_eq!(later.push(event("b")).unwrap_err().path, "b");
        assert_eq!(backlog.try_recv().unwrap().path, "a");
        assert!(backlog.try_recv().is_err());
        // Taken up, so a new change queues it again.
        lock(&later.queued).clear();
        assert!(later.push(event("a")).is_ok());
        assert_eq!(backlog.try_recv().unwrap().path, "a");
    }

    #[test]
    fn a_version_already_found_clean_is_not_judged_again() {
        // Not under the temporary folder: a RADO already running on this PC watches that one.
        let folder = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join(format!("rado-once-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let scanner = Scanner::new(&folder.join("data")).without_antivirus();
        let cache = VerdictCache::default();

        let notes = folder.join("notes.bat");
        fs::write(&notes, "@echo hello\r\n").unwrap();
        assert!(cache.check(&scanner, &notes, 1).is_none());
        // Remembered, where the volume numbers file versions.
        if Key::of(&notes).is_some() {
            assert_eq!(cache.len(), 1);
            assert!(cache.check(&scanner, &notes, 1).is_none());
        }
        // Changed: judged again, and found.
        let eicar = format!("{}{}", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        let bad = folder.join("eicar.com");
        fs::write(&bad, &eicar).unwrap();
        fs::write(&notes, &eicar).unwrap();
        assert!(cache.check(&scanner, &bad, 1).is_some());
        assert!(cache.check(&scanner, &notes, 1).is_some());
        let _ = fs::remove_dir_all(folder);
    }

    #[test]
    fn only_real_names_reach_the_network_driver() {
        let blob = domain_blob("# list\nBad.Example.\n evil.test # why\nnot a name\nlocalhost\n*.wild.net\n");
        assert_eq!(blob, b"bad.example\0evil.test\0");
        assert!(domain_blob("").is_empty());
    }

    #[test]
    fn the_blocklist_reads_hashes_and_ignores_the_rest() {
        let folder = std::env::temp_dir().join(format!("rado-blocklist-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let hash = "AB".repeat(32);
        fs::write(folder.join("driver-blocklist.txt"), format!("# drivers\n{hash};Weak.Driver\nshort\n")).unwrap();
        assert_eq!(load_blocklist(&folder), HashSet::from([hash.to_lowercase()]));
        let _ = fs::remove_dir_all(folder);
    }
}
