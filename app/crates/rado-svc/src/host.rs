//! The engine host: every request the app can make, plus what happens on its own
//! (real-time protection, scheduled scans, upkeep). The service runs one; the app runs one
//! itself when the service is not installed.

use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use rado_core::definitions::Definitions;
use rado_core::feeds;
use rado_core::guard::Guard;
use rado_core::scan::{self, Limits, Scanner};
use rado_core::watch::Watch;
use rado_core::{guard, script, system, watch};
use rado_ipc::{
    parse_time, AutoQuarantine, Config, DefinitionsStatus, Detection, Engine, ErrorCode, Event, IpcError, KernelStatus,
    Level, Mode, Privilege, Protection, Reason, Reply, Report, Request, RuleSet, ScanProgress, ScanTarget, Sensitivity, Status,
    UpdateEvery, Weekday, PROTOCOL_VERSION,
};

use crate::db::Db;
use crate::kernel::verdict::{excluded, Action};
use crate::kernel::Bridge;
use crate::vault::{self, random_hex, Vault};
use crate::win::{self, Caller};
use crate::{config, now, schedule};

const TICKET_LIFE: Duration = Duration::from_secs(120);
const MAX_PASTED: usize = 1_000_000;
const PASTED: [&str; 8] = ["bat", "ps1", "vbs", "js", "html", "py", "sh", "reg"];
/// Left-out rules named in one history line.
const DROPPED_SHOWN: usize = 20;

#[derive(Default)]
struct Live {
    watch: Option<Watch>,
    guard: Option<Guard>,
    // Pauses are deliberately not saved: after a restart protection is back.
    paused_until: Option<u64>,
    paused_until_restart: bool,
}

impl Live {
    fn paused(&self) -> bool {
        self.paused_until_restart || self.paused_until.is_some_and(|end| end > now())
    }
}

/// Enough to notice that a file was replaced.
fn file_stamp(path: &Path) -> String {
    std::fs::metadata(path)
        .and_then(|m| Ok((m.len(), m.modified()?)))
        .map(|(len, at)| format!("{len}:{}", at.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos()))
        .unwrap_or_default()
}

struct Running {
    cancel: Arc<AtomicBool>,
    progress: ScanProgress,
}

struct Ticket {
    token: String,
    request: Request,
    expires: Instant,
}

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    User,
    Scheduled,
}

pub struct Host {
    /// For the watchers, which need a way back that does not keep the host alive.
    me: Weak<Host>,
    dir: PathBuf,
    mode: Mode,
    config: RwLock<Config>,
    config_stamp: Mutex<Option<SystemTime>>,
    /// The one compiled engine, rebuilt only when the settings or rule files it was
    /// built from actually change. Watcher, driver bridge and scans share it.
    engine: Mutex<Option<(String, Arc<Scanner>)>>,
    /// One update at a time: a rule file set aside as unreadable must not be put back
    /// over what another update has just written.
    updating: Mutex<()>,
    db: Db,
    vault: Vault,
    live: Mutex<Live>,
    scan: Mutex<Option<Running>>,
    scan_ids: AtomicU64,
    subscribers: Mutex<Vec<SyncSender<Event>>>,
    tickets: Mutex<Vec<Ticket>>,
    pin_failures: Mutex<Vec<Instant>>,
    signatures: u64,
    stopping: AtomicBool,
    /// The drivers' side. Only the service has one: they answer to SYSTEM alone.
    kernel: OnceLock<Bridge>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn failed(error: impl std::fmt::Display) -> IpcError {
    IpcError::new(ErrorCode::Failed, error.to_string())
}

fn level(level: script::Level) -> Level {
    match level {
        script::Level::Clean => Level::Clean,
        script::Level::Watch => Level::Watch,
        script::Level::Likely => Level::Likely,
        script::Level::Severe => Level::Severe,
    }
}

fn engine(engine: scan::Engine) -> Engine {
    match engine {
        scan::Engine::Behaviour => Engine::Behaviour,
        scan::Engine::Heuristic => Engine::Heuristic,
        scan::Engine::Rules => Engine::Rules,
        scan::Engine::Yara => Engine::Yara,
        scan::Engine::Antivirus => Engine::Antivirus,
        scan::Engine::Signature => Engine::Signature,
    }
}

fn detection(found: &scan::Detection) -> Detection {
    Detection {
        path: found.path.to_string_lossy().into_owned(),
        name: found.name.clone(),
        level: level(found.level),
        engines: found.engines.iter().copied().map(engine).collect(),
        reasons: found.reasons.iter().map(|r| Reason { points: r.points, fr: r.fr.clone(), en: r.en.clone() }).collect(),
        protected: found.protected,
    }
}

fn limits(config: &Config) -> Limits {
    Limits {
        max_file: u64::from(config.scan.max_file_mb) << 20,
        archive_depth: config.scan.max_archive_depth,
        archive_entries: config.scan.max_archive_entries as usize,
        archive_unpacked: u64::from(config.scan.max_unpacked_mb) << 20,
        report_from: match config.scan.sensitivity {
            Sensitivity::Low => script::Level::Severe,
            Sensitivity::Balanced => script::Level::Likely,
            Sensitivity::Aggressive => script::Level::Watch,
        },
    }
}

fn target_name(target: &ScanTarget) -> &str {
    match target {
        ScanTarget::Quick => "Quick scan",
        ScanTarget::Full => "Full scan",
        ScanTarget::Path { path } => path,
    }
}

fn local_time(seconds: u64) -> NaiveDateTime {
    DateTime::from_timestamp(seconds as i64, 0).unwrap_or_default().with_timezone(&Local).naive_local()
}

fn epoch(local: NaiveDateTime) -> u64 {
    Local.from_local_datetime(&local).earliest().map_or(0, |t| t.timestamp().max(0) as u64)
}

pub(crate) fn pin_matches(stored: &str, pin: &str) -> bool {
    PasswordHash::new(stored).is_ok_and(|hash| Argon2::default().verify_password(pin.as_bytes(), &hash).is_ok())
}

impl Host {
    /// Opens the data folder, brings over what the old app stored, starts protection if the
    /// user had it on, and starts the background upkeep.
    pub fn open(dir: &Path, mode: Mode) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("data folder: {e}"))?;
        let (config, config_error) = config::load(dir);
        let db = Db::open(&dir.join("rado.db")).map_err(|e| format!("database: {e}"))?;
        let vault = Vault::open(dir, mode == Mode::Service).map_err(|e| format!("quarantine vault: {e}"))?;
        let host = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            dir: dir.to_owned(),
            mode,
            config_stamp: Mutex::new(stamp(dir)),
            config: RwLock::new(config),
            engine: Mutex::default(),
            updating: Mutex::default(),
            db,
            vault,
            live: Mutex::default(),
            scan: Mutex::default(),
            scan_ids: AtomicU64::new(1),
            subscribers: Mutex::default(),
            tickets: Mutex::default(),
            pin_failures: Mutex::default(),
            signatures: Scanner::new(dir).signature_count() as u64,
            stopping: AtomicBool::new(false),
            kernel: OnceLock::new(),
        });
        if let Some(error) = config_error {
            host.db.record("settings", "config.toml could not be used, defaults apply", &error);
        }
        host.import_legacy();
        host.apply_protection();
        if mode == Mode::Service {
            let scanner = host.scanner(&host.config());
            if let Some(bridge) = Bridge::new(Arc::downgrade(&host), dir, scanner) {
                host.kernel.get_or_init(|| bridge).run();
            }
        }
        let weak = Arc::downgrade(&host);
        thread::spawn(move || upkeep(weak));
        Ok(host)
    }

    pub fn config(&self) -> Config {
        self.config.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Events from now on. A listener that stops reading is dropped.
    pub fn subscribe(&self) -> Receiver<Event> {
        let (send, receive) = sync_channel(1024);
        lock(&self.subscribers).push(send);
        receive
    }

    fn emit(&self, event: Event) {
        let progress = matches!(event, Event::ScanProgress(_));
        lock(&self.subscribers).retain(|s| match s.try_send(event.clone()) {
            Ok(()) => true,
            // Missing a progress tick is harmless; missing anything else is not.
            Err(TrySendError::Full(_)) => progress,
            Err(TrySendError::Disconnected(_)) => false,
        });
    }

    /// Stops protection and any scan. No process is left frozen.
    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        // Before any lock is taken: the bridge's thread may be waiting for one.
        if let Some(kernel) = self.kernel.get() {
            kernel.stop();
        }
        if let Some(running) = &*lock(&self.scan) {
            running.cancel.store(true, Ordering::SeqCst);
        }
        let mut live = lock(&self.live);
        live.watch = None;
        live.guard = None;
        lock(&self.subscribers).clear();
        self.db.flush();
    }

    // ------------------------------------------------------------- requests

    fn privilege(&self, request: &Request) -> Privilege {
        if let Request::ConfigSet { config } = request {
            let mut current = self.config();
            current.general = config.general.clone();
            return if *config == current { Privilege::User } else { Privilege::Admin };
        }
        request.privilege()
    }

    fn authorize(&self, caller: &Caller, request: &Request, auth: Option<&str>) -> Result<(), IpcError> {
        if self.privilege(request) != Privilege::Admin {
            return Ok(());
        }
        if !caller.admin {
            return Err(IpcError::new(ErrorCode::NeedsAdmin, "This needs an administrator"));
        }
        let Some(stored) = self.db.meta("tamper_pin") else { return Ok(()) };
        let Some(auth) = auth else { return Err(IpcError::new(ErrorCode::NeedsPin, "Enter the tamper PIN")) };
        {
            let mut tickets = lock(&self.tickets);
            tickets.retain(|t| t.expires > Instant::now());
            if let Some(at) = tickets.iter().position(|t| t.token == auth && t.request == *request) {
                tickets.remove(at);
                return Ok(());
            }
        }
        self.check_pin(&stored, auth)
    }

    fn check_pin(&self, stored: &str, pin: &str) -> Result<(), IpcError> {
        let mut failures = lock(&self.pin_failures);
        failures.retain(|at| at.elapsed() < Duration::from_secs(60));
        if failures.len() >= 5 {
            return Err(IpcError::new(ErrorCode::Busy, "Too many wrong PINs: wait a minute"));
        }
        if pin_matches(stored, pin) {
            return Ok(());
        }
        failures.push(Instant::now());
        Err(IpcError::new(ErrorCode::WrongPin, "Wrong PIN"))
    }

    pub fn handle(self: &Arc<Self>, caller: &Caller, request: Request, auth: Option<&str>) -> Result<Reply, IpcError> {
        self.authorize(caller, &request, auth)?;
        match request {
            Request::Status => Ok(Reply::Status(self.status())),
            Request::ConfigGet => Ok(Reply::Config(self.config())),
            Request::ConfigSet { config } => self.set_config(config).map(Reply::Config),
            Request::ScanStart { target } => {
                self.start_scan(caller, target, Origin::User).map(|scan_id| Reply::ScanStarted { scan_id })
            }
            Request::ScanCancel => {
                if let Some(running) = &*lock(&self.scan) {
                    running.cancel.store(true, Ordering::SeqCst);
                }
                Ok(Reply::Done)
            }
            Request::CheckText { source, kind } => self.check_text(&source, &kind).map(Reply::Detection),
            Request::QuarantineList => self.db.quarantine().map(Reply::Quarantine).map_err(failed),
            Request::QuarantineAdd { path, threat } => self.quarantine(caller, &path, &threat).map(Reply::Quarantined),
            Request::QuarantineRestore { id, exclude } => {
                self.restore(caller, &id, exclude).map(|path| Reply::Restored { path })
            }
            Request::QuarantineDelete { id } => {
                let origin = self.db.quarantine_item(&id).map_err(failed)?.map(|(e, _)| e.origin).unwrap_or_default();
                self.vault.discard(&self.db, &id)?;
                self.db.record("deleted", &origin, "removed from quarantine");
                Ok(Reply::Done)
            }
            Request::History { query } => self.db.history(&query).map(Reply::History).map_err(failed),
            Request::HistoryExport { format } => {
                self.db.export(format).map(|content| Reply::Export { content }).map_err(failed)
            }
            Request::HistoryClear => {
                self.db.clear_history().map_err(failed)?;
                self.db.record("settings", "History cleared", "");
                Ok(Reply::Done)
            }
            Request::ProtectionEnable => self.set_protection(true),
            Request::ProtectionDisable => self.set_protection(false),
            Request::ProtectionPause { minutes } => self.pause(minutes),
            Request::ProtectionResume => {
                {
                    let mut live = lock(&self.live);
                    live.paused_until = None;
                    live.paused_until_restart = false;
                }
                self.db.record("protection", "Real-time protection resumed", "");
                self.apply_protection();
                Ok(Reply::Done)
            }
            Request::DefinitionsStatus => Ok(Reply::Definitions(self.definitions_status())),
            Request::DefinitionsUpdate => self.update_definitions().map(|()| Reply::Definitions(self.definitions_status())),
            Request::KernelStatus => Ok(Reply::Kernel(self.kernel_status())),
            Request::TamperPinSet { pin } => self.set_pin(pin),
            Request::FeedKeySet { key } => self.set_feed_key(key),
            Request::Authorize { pin, request } => {
                let stored = self.db.meta("tamper_pin").ok_or_else(|| failed("No tamper PIN is set"))?;
                self.check_pin(&stored, &pin)?;
                let token = random_hex(16);
                let mut tickets = lock(&self.tickets);
                tickets.retain(|t| t.expires > Instant::now());
                tickets.push(Ticket { token: token.clone(), request: *request, expires: Instant::now() + TICKET_LIFE });
                Ok(Reply::Token { token })
            }
            // Handled by the transport, which owns the connection.
            Request::Subscribe => Ok(Reply::Done),
        }
    }

    fn kernel_status(&self) -> KernelStatus {
        match self.kernel.get() {
            Some(kernel) => kernel.status(&self.config()),
            None => KernelStatus { note: Some("The drivers need the background service".into()), ..Default::default() },
        }
    }

    fn kernel_guards_processes(&self, config: &Config) -> bool {
        self.kernel.get().is_some_and(|k| k.guards_processes(config))
    }

    fn protection_state(&self, config: &Config, live: &Live) -> Protection {
        let in_kernel = config.realtime.enabled && !live.paused() && self.kernel_guards_processes(config);
        Protection {
            enabled: config.realtime.enabled,
            active: live.watch.is_some() || live.guard.is_some() || in_kernel,
            paused_until: live.paused_until.filter(|&end| end > now()),
            paused_until_restart: live.paused_until_restart,
        }
    }

    pub fn status(&self) -> Status {
        let config = self.config();
        let protection = self.protection_state(&config, &lock(&self.live));
        let last = |key: &str| self.db.meta(key).and_then(|v| v.parse().ok());
        Status {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").into(),
            mode: self.mode,
            data_dir: self.dir.to_string_lossy().into_owned(),
            protection,
            scan: lock(&self.scan).as_ref().map(|r| r.progress.clone()),
            last_quick_scan: last("last_quick_scan"),
            last_full_scan: last("last_full_scan"),
            next_scheduled_scan: next_scheduled(&config),
            signatures: self.signatures,
            quarantined: self.db.quarantine_totals().0,
            tamper_pin_set: self.db.meta("tamper_pin").is_some(),
        }
    }

    // ------------------------------------------------------------- settings

    fn store_config(&self, new: Config) -> Result<Config, IpcError> {
        new.check().map_err(|e| IpcError::new(ErrorCode::BadRequest, e))?;
        let old = self.config();
        config::save(&self.dir, &new).map_err(failed)?;
        *lock(&self.config_stamp) = stamp(&self.dir);
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = new.clone();
        // Rebuild protection only when something it uses changed.
        if old.realtime != new.realtime || old.scan != new.scan || old.exclusions != new.exclusions || old.kernel != new.kernel
        {
            self.apply_protection();
        }
        self.emit(Event::ConfigChanged);
        Ok(new)
    }

    fn set_config(&self, new: Config) -> Result<Config, IpcError> {
        let only_looks = {
            let mut current = self.config();
            current.general = new.general.clone();
            current == new
        };
        let saved = self.store_config(new)?;
        if !only_looks {
            self.db.record("settings", "Configuration changed", "");
        }
        Ok(saved)
    }

    fn set_pin(&self, pin: Option<String>) -> Result<Reply, IpcError> {
        if self.mode != Mode::Service {
            return Err(failed("The tamper PIN needs the background service"));
        }
        let hash = match pin {
            Some(pin) if !(4..=64).contains(&pin.chars().count()) => {
                return Err(IpcError::new(ErrorCode::BadRequest, "The PIN must have 4 to 64 characters"));
            }
            Some(pin) => {
                let salt = SaltString::generate(&mut OsRng);
                Some(Argon2::default().hash_password(pin.as_bytes(), &salt).map_err(failed)?.to_string())
            }
            None => None,
        };
        self.db.set_meta("tamper_pin", hash.as_deref()).map_err(failed)?;
        self.db.record("settings", if hash.is_some() { "Tamper PIN set" } else { "Tamper PIN removed" }, "");
        Ok(Reply::Done)
    }

    // ------------------------------------------------------------- protection

    fn set_protection(&self, enabled: bool) -> Result<Reply, IpcError> {
        {
            let mut live = lock(&self.live);
            live.paused_until = None;
            live.paused_until_restart = false;
        }
        let mut config = self.config();
        if config.realtime.enabled == enabled {
            self.apply_protection();
        } else {
            config.realtime.enabled = enabled;
            self.store_config(config)?;
        }
        self.db.record("protection", if enabled { "Real-time protection on" } else { "Real-time protection off" }, "");
        Ok(Reply::Done)
    }

    fn pause(&self, minutes: Option<u32>) -> Result<Reply, IpcError> {
        if !self.config().realtime.enabled {
            return Err(failed("Real-time protection is already off"));
        }
        {
            let mut live = lock(&self.live);
            live.paused_until = minutes.map(|m| now() + u64::from(m.clamp(1, 24 * 60)) * 60);
            live.paused_until_restart = minutes.is_none();
        }
        let length = minutes.map_or("until restart".into(), |m| format!("for {m} minutes"));
        self.db.record("protection", "Real-time protection paused", &length);
        self.apply_protection();
        Ok(Reply::Done)
    }

    pub(crate) fn rebuild_protection(&self) {
        self.apply_protection();
    }

    /// What the engine's answers depend on: the scan settings, the exclusions, and the
    /// files it loads. Nothing else calls for a new engine.
    fn engine_key(&self, config: &Config) -> String {
        let stamp = |name: &str| file_stamp(&self.dir.join(name));
        format!(
            "{:?}|{:?}|{}|{}|{}",
            config.scan,
            config.exclusions,
            stamp("definitions.yrc"),
            stamp("signatures.txt"),
            stamp(rado_core::feeds::INDEX)
        )
    }

    /// The shared engine. It is compiled once and handed to every user; a settings or
    /// rule-file change makes a new one, and everything else keeps the old.
    fn scanner(&self, config: &Config) -> Arc<Scanner> {
        let key = self.engine_key(config);
        let mut slot = lock(&self.engine);
        if let Some((known, scanner)) = slot.as_ref() {
            if *known == key {
                return Arc::clone(scanner);
            }
        }
        let scanner = Arc::new(self.build_scanner(config));
        *slot = Some((key, Arc::clone(&scanner)));
        scanner
    }

    fn build_scanner(&self, config: &Config) -> Scanner {
        let mut skip: Vec<PathBuf> = config.exclusions.folders.iter().map(PathBuf::from).collect();
        skip.push(self.dir.clone());
        // RADO carries the text it looks for. Only administrators can write here.
        skip.push(crate::install_dir());
        Scanner::new(&self.dir)
            .with_definitions(Definitions::load(&self.dir).map(Arc::new))
            .with_limits(limits(config))
            .excluding(&skip)
    }

    /// Starts, stops or rebuilds real-time protection to match the settings.
    fn apply_protection(&self) {
        let config = self.config();
        // One engine for the watcher, the guard and the drivers: it used to be built twice.
        let scanner = self.scanner(&config);
        let (state, active) = {
            let mut live = lock(&self.live);
            live.watch = None;
            live.guard = None;
            if config.realtime.enabled && !live.paused() && !self.stopping.load(Ordering::SeqCst) {
                if config.realtime.watch_files {
                    let mut folders = watch::folders();
                    folders.extend(config.realtime.extra_folders.iter().map(PathBuf::from).filter(|p| p.is_dir()));
                    let host = self.me.clone();
                    let (judge, engine) = (self.me.clone(), Arc::clone(&scanner));
                    let check = move |path: &std::path::Path| match judge.upgrade().as_ref().and_then(|h| h.kernel.get()) {
                        Some(kernel) => kernel.check_once(path, &engine),
                        None => engine.check_file(path),
                    };
                    let started = watch::start_with(&folders, check, move |found| {
                        if let Some(host) = host.upgrade() {
                            host.caught(&found);
                        }
                    });
                    match started {
                        Ok(watch) => live.watch = Some(watch),
                        Err(e) => self.db.record("protection", "File watching could not start", &e.to_string()),
                    }
                }
                // The driver judges a process before it runs; watching from outside as well
                // would only judge it twice.
                if config.realtime.guard_processes && !self.kernel_guards_processes(&config) {
                    let host = self.me.clone();
                    live.guard = Some(guard::start(Arc::clone(&scanner), move |launch| {
                        if let Some(host) = host.upgrade() {
                            host.launched(launch.blocked, launch.command, &launch.detection);
                        }
                    }));
                }
            }
            let active = config.realtime.enabled && !live.paused() && !self.stopping.load(Ordering::SeqCst);
            (self.protection_state(&config, &live), active)
        };
        // Outside the lock: talking to a driver can take a while.
        if let Some(kernel) = self.kernel.get() {
            kernel.refresh(&config, active, scanner);
        }
        self.emit(Event::Protection(state));
    }

    /// A launch that was stopped or reported.
    fn launched(&self, blocked: bool, command: String, found: &scan::Detection) {
        let found = detection(found);
        let kind = if blocked { "blocked" } else { "warned" };
        self.db.record(kind, &command, &found.name);
        self.emit(Event::Launch { blocked, command, detection: found });
    }

    /// What a driver's report leads to.
    pub(crate) fn kernel_action(&self, action: Action) {
        match action {
            // The watcher may have dealt with it already.
            Action::Caught(found) => {
                if found.path.exists() {
                    self.caught(&found);
                }
            }
            Action::Launch { blocked, command, detection } => self.launched(blocked, command, &detection),
            Action::Record { kind, subject, detail } => self.db.record(kind, &subject, &detail),
        }
    }

    /// A file the real-time watcher caught.
    fn caught(&self, found: &scan::Detection) {
        let config = self.config();
        if excluded(&config, &found.path) {
            return;
        }
        let mut finding = detection(found);
        self.db.record("detected", &finding.path, &finding.name);
        let wanted = match config.quarantine.auto {
            AutoQuarantine::Off => false,
            AutoQuarantine::Severe => finding.level == Level::Severe,
            AutoQuarantine::Likely => finding.level >= Level::Likely,
        };
        // A suspicious command line names a program that may be innocent: report it only.
        let mut quarantined = false;
        if wanted && !finding.protected && finding.name != "Suspicious.Command" {
            let limit = u64::from(config.quarantine.max_vault_mb) << 20;
            match self.vault.add(&self.db, &Caller::local(), &found.path, &finding.name, finding.level, limit) {
                Ok(entry) => {
                    quarantined = true;
                    finding.path = entry.origin;
                    self.db.record("quarantined", &finding.path, &finding.name);
                }
                Err(e) => self.db.record("warned", &finding.path, &format!("not quarantined: {e}")),
            }
        }
        self.emit(Event::Detection { quarantined, detection: finding });
    }

    // ------------------------------------------------------------- scans

    fn start_scan(self: &Arc<Self>, caller: &Caller, target: ScanTarget, origin: Origin) -> Result<u64, IpcError> {
        if let ScanTarget::Path { path } = &target {
            if !caller.run_as(|| Path::new(path).exists()).map_err(failed)? {
                return Err(IpcError::new(ErrorCode::NotFound, "That file or folder no longer exists"));
            }
        }
        let mut slot = lock(&self.scan);
        if slot.is_some() {
            return Err(IpcError::new(ErrorCode::Busy, "A scan is already running"));
        }
        let id = self.scan_ids.fetch_add(1, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        let current = target_name(&target).to_owned();
        *slot = Some(Running { cancel: cancel.clone(), progress: ScanProgress { scan_id: id, scanned: 0, current } });
        drop(slot);

        let (host, caller) = (self.clone(), caller.clone());
        thread::spawn(move || {
            let started = now();
            let outcome = catch_unwind(AssertUnwindSafe(|| host.run_scan(id, &caller, &target, origin, &cancel)))
                .unwrap_or_else(|_| Err("the scan stopped unexpectedly".into()));
            host.finish_scan(id, &target, origin, started, outcome);
        });
        Ok(id)
    }

    fn run_scan(
        &self,
        id: u64,
        caller: &Caller,
        target: &ScanTarget,
        origin: Origin,
        cancel: &AtomicBool,
    ) -> Result<Report, String> {
        let config = self.config();
        let scanner = self.scanner(&config);
        let pool = caller.pool(origin == Origin::Scheduled && config.scan.low_priority)?;
        let timer = Instant::now();
        let sent = Mutex::new(None::<Instant>);
        let show = |current: &str, scanned: usize| {
            {
                let mut sent = lock(&sent);
                if sent.is_some_and(|at| at.elapsed() < Duration::from_millis(80)) {
                    return;
                }
                *sent = Some(Instant::now());
            }
            let progress = ScanProgress { scan_id: id, scanned: scanned as u64, current: current.to_owned() };
            if let Some(running) = &mut *lock(&self.scan) {
                running.progress = progress.clone();
            }
            self.emit(Event::ScanProgress(progress));
        };

        // Everything below runs on the pool, so with the caller's rights.
        Ok(pool.install(|| {
            let path_of = |p: &Path| p.to_string_lossy().into_owned();
            let (checked, mut found, report) = match target {
                ScanTarget::Path { path } => {
                    let root = [PathBuf::from(path)];
                    let report = scanner.scan(&root, cancel, |file, n| show(&path_of(file), n));
                    (0, Vec::new(), report)
                }
                machine => {
                    let (checked, found) = system::check(&scanner, cancel, show);
                    let each = |file: &Path, n: usize| show(&path_of(file), checked + n);
                    let report = if *machine == ScanTarget::Quick {
                        scanner.scan_where(&system::quick_roots(), cancel, system::quick_filter(), each)
                    } else {
                        scanner.scan(&system::fixed_drives(), cancel, each)
                    };
                    (checked, found, report)
                }
            };
            // The same file can be running and lying in a scanned folder: keep the strongest.
            found.extend(report.detections);
            found.sort_by(|a, b| (b.level as u8).cmp(&(a.level as u8)).then_with(|| a.path.cmp(&b.path)));
            let mut seen = HashSet::new();
            found.retain(|d| seen.insert((d.path.clone(), d.name.starts_with("Memory."))) && !excluded(&config, &d.path));
            Report {
                scanned: (report.scanned + checked) as u64,
                elapsed_ms: timer.elapsed().as_millis() as u64,
                stopped: cancel.load(Ordering::SeqCst),
                detections: found.iter().map(detection).collect(),
            }
        }))
    }

    fn finish_scan(&self, id: u64, target: &ScanTarget, origin: Origin, started: u64, outcome: Result<Report, String>) {
        let name = target_name(target);
        let event = match outcome {
            Ok(report) => {
                let by = if origin == Origin::User { "user" } else { "scheduled" };
                if let Err(e) = self.db.add_scan(name, by, started, &report) {
                    self.db.record("scan", name, &format!("the report could not be saved: {e}"));
                }
                for found in &report.detections {
                    self.db.record("detected", &found.path, &found.name);
                }
                let summary = format!("{} files, {} threats", report.scanned, report.detections.len());
                self.db.record("scan", name, &summary);
                if !report.stopped {
                    let key = match target {
                        ScanTarget::Quick => Some("last_quick_scan"),
                        ScanTarget::Full => Some("last_full_scan"),
                        ScanTarget::Path { .. } => None,
                    };
                    if let Some(key) = key {
                        let _ = self.db.set_meta(key, Some(&now().to_string()));
                    }
                }
                // Nobody asked for this scan, so nothing is moved: only reported.
                if origin == Origin::Scheduled {
                    for found in &report.detections {
                        self.emit(Event::Detection { quarantined: false, detection: found.clone() });
                    }
                }
                Event::ScanFinished { scan_id: id, report }
            }
            Err(message) => {
                self.db.record("scan", name, &message);
                Event::ScanFailed { scan_id: id, message }
            }
        };
        // Free the slot first: a listener may start the next scan at once.
        *lock(&self.scan) = None;
        self.emit(event);
    }

    fn check_text(&self, source: &str, kind: &str) -> Result<Option<Detection>, IpcError> {
        if !PASTED.contains(&kind) {
            return Err(IpcError::new(ErrorCode::BadRequest, "Unknown kind of script"));
        }
        if source.len() > MAX_PASTED {
            return Err(IpcError::new(ErrorCode::BadRequest, "That text is too long"));
        }
        let scanner = self.scanner(&self.config());
        Ok(scanner.check_data(&format!("pasted.{kind}"), source.as_bytes()).map(|d| detection(&d)))
    }

    // ------------------------------------------------------------- quarantine

    fn quarantine(&self, caller: &Caller, path: &str, threat: &str) -> Result<rado_ipc::QuarantineEntry, IpcError> {
        let config = self.config();
        let scanner = self.scanner(&config);
        let judged = caller.run_as(|| scanner.check_file(Path::new(path))).map_err(failed)?;
        let strength = judged.map_or(Level::Likely, |d| level(d.level));
        let limit = u64::from(config.quarantine.max_vault_mb) << 20;
        let entry = self.vault.add(&self.db, caller, Path::new(path), threat, strength, limit)?;
        self.db.record("quarantined", &entry.origin, threat);
        Ok(entry)
    }

    fn restore(&self, caller: &Caller, id: &str, exclude: bool) -> Result<String, IpcError> {
        let (entry, content) = self.vault.open_item(&self.db, id)?;
        // Trust it before it reappears, or the watcher would take it straight back.
        if exclude {
            let mut config = self.config();
            if !config.exclusions.hashes.contains(&entry.sha256) {
                config.exclusions.hashes.push(entry.sha256.clone());
                self.store_config(config)?;
            }
        }
        caller.run_as(|| vault::write_back(Path::new(&entry.origin), &content)).map_err(failed)??;
        self.vault.discard(&self.db, id)?;
        self.db.record("restored", &entry.origin, if exclude { "and trusted from now on" } else { "" });
        Ok(entry.origin)
    }

    // ------------------------------------------------------------- upkeep

    /// When the rules in use were last confirmed current: when they were written, or
    /// later if a source has answered since. `None` without usable downloaded rules.
    fn rules_date(engine: &Scanner, feeds: &[feeds::FeedStatus]) -> Option<u64> {
        let loaded = engine.definitions()?.updated;
        Some(feeds.iter().filter_map(|feed| feed.updated).fold(loaded, u64::max))
    }

    /// A rule file that is there but cannot be loaded (damaged, or compiled by an older
    /// engine): the PC has no community rules although it should.
    fn rules_broken(&self, engine: &Scanner) -> bool {
        engine.definitions().is_none() && self.dir.join(rado_core::definitions::FILE).is_file()
    }

    /// Counted from the engine in use: loading the compiled rules again takes seconds.
    fn definitions_status(&self) -> DefinitionsStatus {
        let config = self.config();
        let engine = self.scanner(&config);
        let options = self.feed_options(&config);
        let abuse_key_set = options.auth_key.is_some();
        let feeds = feeds::status_with(&self.dir, &options);
        let updated = Self::rules_date(&engine, &feeds);
        let loaded = engine.definitions().map_or(0, |d| d.count as u64);
        let (hashes, certs) = engine.blocklist_counts();
        let feeds = feeds
            .into_iter()
            .map(|feed| rado_ipc::FeedStatus {
                id: feed.id,
                name: feed.name,
                enabled: feed.enabled,
                updated: feed.updated,
                items: feed.items,
                skipped: feed.skipped,
                state: feed.state,
                error: feed.error,
            })
            .collect();
        DefinitionsStatus { loaded, updated, hashes: hashes as u64, certs: certs as u64, feeds, abuse_key_set }
    }

    /// The updater's options, straight from the settings. The abuse.ch key is a secret
    /// kept like the VirusTotal one: a file in the data folder, or an environment variable.
    fn feed_options(&self, config: &Config) -> feeds::Options {
        let auth_key = std::env::var("ABUSECH_AUTH_KEY")
            .ok()
            .or_else(|| std::fs::read_to_string(self.dir.join("abusech.key")).ok())
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty());
        feeds::Options {
            profile: match config.updates.rule_set {
                RuleSet::Core => feeds::Profile::Core,
                RuleSet::Extended => feeds::Profile::Extended,
                RuleSet::Full => feeds::Profile::Full,
            },
            enabled: config.updates.feeds.clone(),
            custom_yara: config.updates.custom_yara_urls.clone(),
            custom_hash: config.updates.custom_hash_urls.clone(),
            auth_key,
        }
    }

    fn set_feed_key(&self, key: Option<String>) -> Result<Reply, IpcError> {
        let path = self.dir.join("abusech.key");
        let saved = match key.as_deref().map(str::trim) {
            Some(key) => {
                // The shape of a key: it ends up in an address or a request header.
                let usable = (8..=256).contains(&key.len())
                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !usable {
                    return Err(IpcError::new(ErrorCode::BadRequest, "That is not an abuse.ch Auth-Key"));
                }
                std::fs::write(&path, key).map_err(failed)?;
                true
            }
            None => {
                match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed(e)),
                    _ => false,
                }
            }
        };
        self.db.record("settings", if saved { "abuse.ch key saved" } else { "abuse.ch key removed" }, "");
        Ok(Reply::Done)
    }

    fn update_definitions(&self) -> Result<(), IpcError> {
        let _one = lock(&self.updating);
        let config = self.config();
        let options = self.feed_options(&config);
        // The updater rebuilds when the rule file is missing, not when it cannot be read.
        let file = self.dir.join(rado_core::definitions::FILE);
        let aside = file.with_extension("unreadable");
        let broken = self.rules_broken(&self.scanner(&config)) && std::fs::rename(&file, &aside).is_ok();
        let outcome = match feeds::update(&self.dir, &options) {
            Ok(outcome) => outcome,
            Err(e) => {
                // Back in place, so that it is still seen as broken and tried again.
                if broken {
                    let _ = std::fs::rename(&aside, &file);
                }
                return Err(failed(e));
            }
        };
        if broken {
            let _ = std::fs::remove_file(&aside);
        }
        let mut detail = format!(
            "{} rules, {} hashes, {} certificates, {} skipped",
            outcome.rules, outcome.hashes, outcome.certs, outcome.skipped
        );
        if !outcome.dropped.is_empty() {
            let shown: Vec<&str> = outcome.dropped.iter().take(DROPPED_SHOWN).map(String::as_str).collect();
            detail.push_str(&format!("; left out: {}", shown.join("; ")));
            if outcome.dropped.len() > DROPPED_SHOWN {
                detail.push_str(&format!("; and {} more", outcome.dropped.len() - DROPPED_SHOWN));
            }
        }
        self.db.record("update", "Threat intelligence", &detail);
        self.apply_protection();
        Ok(())
    }

    /// Once: history and quarantine from before the database. The old files are left alone.
    fn import_legacy(&self) {
        if self.db.meta("legacy_imported").is_some() {
            return;
        }
        if let Ok(text) = std::fs::read_to_string(self.dir.join("history.jsonl")) {
            for event in text.lines().filter_map(|l| serde_json::from_str::<rado_core::settings::Event>(l).ok()) {
                self.db.record_at(event.at, &event.kind, &event.subject, &event.detail);
            }
        }
        if self.dir.join("quarantine.json").is_file() {
            let items = rado_core::quarantine::Quarantine::open(&self.dir).ok().and_then(|q| q.list().ok()).unwrap_or_default();
            for item in items {
                let stored = self.dir.join("quarantine").join(format!("{}.quar", item.id));
                let moved = std::fs::read(&stored).map_err(failed).and_then(|content| {
                    self.vault.store(&self.db, &item.origin, &content, &item.threat, Level::Likely, item.quarantined_at, u64::MAX)
                });
                if let Err(e) = moved {
                    self.db.record("warned", &item.origin.to_string_lossy(), &format!("old quarantine item not imported: {e}"));
                }
            }
        }
        let _ = self.db.set_meta("legacy_imported", Some("1"));
    }

    /// Picks up edits made to config.toml by hand or by an administrator's script.
    fn reload_config(&self) {
        let current = stamp(&self.dir);
        {
            let mut known = lock(&self.config_stamp);
            if *known == current {
                return;
            }
            *known = current;
        }
        let (new, error) = config::load(&self.dir);
        if let Some(error) = error {
            self.db.record("settings", "config.toml was edited but cannot be used", &error);
            return;
        }
        if new != self.config() {
            *self.config.write().unwrap_or_else(|e| e.into_inner()) = new;
            self.db.record("settings", "config.toml reloaded", "");
            self.apply_protection();
            self.emit(Event::ConfigChanged);
        }
    }

    fn run_due_scans(self: &Arc<Self>) {
        let config = self.config();
        let current = local_time(now());
        let plans = [
            ("quick", config.schedule.quick.enabled, &config.schedule.quick.at, None, ScanTarget::Quick, "last_quick_scan"),
            (
                "full",
                config.schedule.full.enabled,
                &config.schedule.full.at,
                Some(config.schedule.full.day),
                ScanTarget::Full,
                "last_full_scan",
            ),
        ];
        for (name, enabled, at, day, target, last_key) in plans {
            let armed_key = format!("armed_{name}_scan");
            if !enabled {
                let _ = self.db.set_meta(&armed_key, None);
                continue;
            }
            let Some(armed) = self.db.meta(&armed_key).and_then(|v| v.parse::<u64>().ok()) else {
                // First sight of this schedule: wait for its next moment.
                let _ = self.db.set_meta(&armed_key, Some(&now().to_string()));
                continue;
            };
            let last = self.db.meta(last_key).and_then(|v| v.parse().ok()).unwrap_or(0);
            let Some(at) = parse_time(at) else { continue };
            if !schedule::is_due(local_time(armed.max(last)), current, at, day) {
                continue;
            }
            if config.scan.pause_on_low_battery && win::battery_is_low() {
                continue;
            }
            // Busy: it stays due and is tried again shortly.
            if self.start_scan(&Caller::local(), target, Origin::Scheduled).is_ok() {
                // A stopped scan must not start over every few seconds.
                let _ = self.db.set_meta(&armed_key, Some(&now().to_string()));
            }
        }
    }

    fn housekeeping(self: &Arc<Self>) {
        let config = self.config();
        let _ = self.db.prune(config.logging.retention_days, config.logging.max_rows);
        if let Some(kernel) = self.kernel.get() {
            kernel.prune(&config);
        }
        if config.quarantine.purge_after_days > 0 {
            let oldest = now().saturating_sub(u64::from(config.quarantine.purge_after_days) * 86_400);
            for item in self.db.quarantine().unwrap_or_default() {
                if item.quarantined_at < oldest && self.vault.discard(&self.db, &item.id).is_ok() {
                    self.db.record("deleted", &item.origin, "quarantine time limit reached");
                }
            }
        }
        let every = match config.updates.community_rules {
            UpdateEvery::Daily => Some(86_400),
            UpdateEvery::Weekly => Some(7 * 86_400),
            UpdateEvery::Manual => None,
        };
        // Rules that are missing or no longer load are fetched at once.
        let due = every.is_some_and(|age| {
            let engine = self.scanner(&config);
            let updated = Self::rules_date(&engine, &feeds::status_with(&self.dir, &self.feed_options(&config)));
            updated.is_none_or(|updated| now().saturating_sub(updated) > age)
        });
        if due {
            let host = self.clone();
            thread::spawn(move || {
                rado_core::watch::lower_priority();
                if let Err(e) = host.update_definitions() {
                    host.db.record("update", "YARA Forge", &e.message);
                }
            });
        }
    }
}

fn stamp(dir: &Path) -> Option<SystemTime> {
    std::fs::metadata(config::path(dir)).ok()?.modified().ok()
}

fn next_scheduled(config: &Config) -> Option<u64> {
    let current = local_time(now());
    let upcoming = |enabled: bool, at: &str, day: Option<Weekday>| {
        enabled.then(|| parse_time(at)).flatten().map(|at| epoch(schedule::next(current, at, day)))
    };
    [
        upcoming(config.schedule.quick.enabled, &config.schedule.quick.at, None),
        upcoming(config.schedule.full.enabled, &config.schedule.full.at, Some(config.schedule.full.day)),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// Once a couple of seconds, for as long as the host lives.
fn upkeep(host: Weak<Host>) {
    let mut ticks = 0u64;
    loop {
        thread::sleep(Duration::from_secs(2));
        let Some(host) = host.upgrade() else { return };
        if host.stopping.load(Ordering::SeqCst) {
            return;
        }
        ticks += 1;
        let expired = {
            let mut live = lock(&host.live);
            let expired = live.paused_until.is_some_and(|end| end <= now());
            if expired {
                live.paused_until = None;
            }
            expired
        };
        if expired {
            host.db.record("protection", "Real-time protection resumed", "the pause ended");
            host.apply_protection();
        }
        host.reload_config();
        // A minute after starting, then every half minute.
        if ticks.is_multiple_of(15) && ticks >= 30 {
            host.run_due_scans();
        }
        // A minute after starting, then hourly.
        if ticks % 1800 == 30 {
            host.housekeeping();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rado_ipc::HistoryQuery;

    #[test]
    fn every_source_in_the_catalogue_is_on_by_default() {
        let listed: Vec<&str> = feeds::CATALOGUE.iter().map(|f| f.id).collect();
        assert_eq!(rado_ipc::Updates::default().feeds, listed);
    }

    /// A host on a private folder, with nothing running that could touch the real PC.
    fn host(name: &str) -> (Arc<Host>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rado-host-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (Host::open(&dir, Mode::Service).unwrap(), dir)
    }

    fn guest() -> Caller {
        let mut caller = Caller::local();
        caller.admin = false;
        caller
    }

    fn code(result: Result<Reply, IpcError>) -> ErrorCode {
        result.expect_err("should have been refused").code
    }

    #[test]
    fn an_unprivileged_caller_cannot_lower_protection() {
        let (host, dir) = host("privilege");
        let guest = guest();
        for request in [
            Request::ProtectionDisable,
            Request::ProtectionPause { minutes: Some(15) },
            Request::HistoryClear,
            Request::TamperPinSet { pin: Some("1234".into()) },
            Request::QuarantineDelete { id: "x".into() },
        ] {
            assert_eq!(code(host.handle(&guest, request, None)), ErrorCode::NeedsAdmin);
        }
        // Looks may be changed by anyone; anything that matters may not.
        let mut looks = host.config();
        looks.general.moving_background = false;
        assert!(host.handle(&guest, Request::ConfigSet { config: looks }, None).is_ok());
        let mut weaker = host.config();
        weaker.exclusions.extensions.push("exe".into());
        assert_eq!(code(host.handle(&guest, Request::ConfigSet { config: weaker }, None)), ErrorCode::NeedsAdmin);
        host.shutdown();
        // The database must be closed before Windows will let its folder go.
        drop(host);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_an_administrator_saves_the_feed_key_and_it_is_never_sent_back() {
        let (host, dir) = host("feed-key");
        let admin = Caller::local();
        let key = "0123456789abcdef0123456789abcdef";
        let set = |key: Option<&str>| Request::FeedKeySet { key: key.map(str::to_owned) };
        assert_eq!(code(host.handle(&guest(), set(Some(key)), None)), ErrorCode::NeedsAdmin);
        assert_eq!(code(host.handle(&guest(), set(None), None)), ErrorCode::NeedsAdmin);
        assert!(!dir.join("abusech.key").exists());
        assert_eq!(code(host.handle(&admin, set(Some("not a key")), None)), ErrorCode::BadRequest);

        host.handle(&admin, set(Some(key)), None).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("abusech.key")).unwrap(), key);
        let reply = host.handle(&guest(), Request::DefinitionsStatus, None).unwrap();
        let Reply::Definitions(status) = &reply else { panic!() };
        assert!(status.abuse_key_set);
        assert!(!serde_json::to_string(&reply).unwrap().contains(key));
        assert!(host.db.history(&HistoryQuery::default()).unwrap().iter().all(|e| !e.detail.contains(key)));

        host.handle(&admin, set(None), None).unwrap();
        assert!(!dir.join("abusech.key").exists());
        // Removing what is not there is not an error.
        host.handle(&admin, set(None), None).unwrap();
        host.shutdown();
        drop(host);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_rule_file_that_cannot_be_loaded_is_noticed() {
        let (host, dir) = host("broken-rules");
        let broken = |host: &Host| host.rules_broken(&host.scanner(&host.config()));
        assert!(!broken(&host), "no rules were ever asked for");
        std::fs::write(dir.join(rado_core::definitions::FILE), "not compiled rules").unwrap();
        assert!(broken(&host));
        let status = host.definitions_status();
        assert_eq!((status.loaded, status.updated), (0, None));
        host.shutdown();
        drop(host);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_tamper_pin_binds_a_token_to_one_request() {
        let (host, dir) = host("pin");
        let admin = Caller::local();
        host.handle(&admin, Request::TamperPinSet { pin: Some("2468".into()) }, None).unwrap();

        let wanted = Request::HistoryClear;
        assert_eq!(code(host.handle(&admin, wanted.clone(), None)), ErrorCode::NeedsPin);
        assert_eq!(code(host.handle(&admin, wanted.clone(), Some("0000"))), ErrorCode::WrongPin);

        let authorize = Request::Authorize { pin: "2468".into(), request: Box::new(wanted.clone()) };
        let Reply::Token { token } = host.handle(&guest(), authorize, None).unwrap() else { panic!() };
        // Not for another request, and not a second time.
        assert_eq!(code(host.handle(&admin, Request::ProtectionDisable, Some(&token))), ErrorCode::WrongPin);
        // A token is useless without administrator rights.
        assert_eq!(code(host.handle(&guest(), wanted.clone(), Some(&token))), ErrorCode::NeedsAdmin);
        assert!(host.handle(&admin, wanted.clone(), Some(&token)).is_ok());
        assert_eq!(code(host.handle(&admin, wanted, Some(&token))), ErrorCode::WrongPin);
        host.shutdown();
        // The database must be closed before Windows will let its folder go.
        drop(host);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_scan_reports_and_the_quarantine_round_trips() {
        let (host, dir) = host("scan");
        let admin = Caller::local();
        // Not under the temporary folder: a RADO already running on this PC watches that one.
        let samples = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join(format!("rado-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&samples);
        std::fs::create_dir_all(&samples).unwrap();
        // The industry's harmless antivirus test file, written in two halves.
        let eicar = format!("{}{}", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        let victim = samples.join("eicar.com");
        std::fs::write(&victim, &eicar).unwrap();

        let events = host.subscribe();
        let target = ScanTarget::Path { path: samples.to_string_lossy().into_owned() };
        let Reply::ScanStarted { scan_id } = host.handle(&admin, Request::ScanStart { target }, None).unwrap() else {
            panic!()
        };
        let report = loop {
            match events.recv_timeout(Duration::from_secs(30)).expect("the scan never finished") {
                Event::ScanFinished { scan_id: id, report } if id == scan_id => break report,
                _ => {}
            }
        };
        assert_eq!(report.detections.len(), 1, "{report:?}");
        let found = &report.detections[0];

        let add = Request::QuarantineAdd { path: found.path.clone(), threat: found.name.clone() };
        let Reply::Quarantined(entry) = host.handle(&admin, add, None).unwrap() else { panic!() };
        assert!(!victim.exists());
        let restore = Request::QuarantineRestore { id: entry.id, exclude: true };
        host.handle(&admin, restore, None).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), eicar);
        // Restoring trusted exactly this content.
        assert_eq!(host.config().exclusions.hashes, vec![entry.sha256]);

        let query = HistoryQuery { kind: Some("restored".into()), ..Default::default() };
        let Reply::History(rows) = host.handle(&admin, Request::History { query }, None).unwrap() else { panic!() };
        assert_eq!(rows.len(), 1);
        host.shutdown();
        // The database must be closed before Windows will let its folder go.
        drop(host);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(samples);
    }

    #[test]
    fn the_old_quarantine_and_history_are_brought_over() {
        let dir = std::env::temp_dir().join(format!("rado-host-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.with_extension("victim");
        std::fs::write(&victim, "old payload").unwrap();
        let old = rado_core::quarantine::Quarantine::open(&dir).unwrap();
        old.add(&victim, "Old.Threat").unwrap();
        rado_core::settings::record(&dir, "scan", "3 files", "0 threats");

        let host = Host::open(&dir, Mode::Service).unwrap();
        let items = host.db.quarantine().unwrap();
        assert_eq!((items.len(), items[0].threat.as_str()), (1, "Old.Threat"));
        assert_eq!(host.vault.open_item(&host.db, &items[0].id).unwrap().1, b"old payload");
        assert!(host.db.history(&HistoryQuery::default()).unwrap().iter().any(|e| e.subject == "3 files"));
        // The old copy is still there.
        assert_eq!(old.list().unwrap().len(), 1);
        host.shutdown();
        // The database must be closed before Windows will let its folder go.
        drop(host);
        let _ = std::fs::remove_dir_all(dir);
    }
}
