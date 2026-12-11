//! What to answer the drivers. Nothing here talks to the kernel, so all of it is tested
//! without a driver: events go in, a verdict and a list of things to do come out.

use std::collections::HashSet;
use std::fs::File;
use std::path::{Path, PathBuf};

use rado_core::protected::is_installed;
use rado_core::scan::{self, Scanner};
use rado_core::script::Level;
use rado_core::{cmdline, guard};
use rado_ipc::{BlockLevel, Config, DriverBlocklist, RegistryGuard};

use super::cache::{Key, VerdictCache};
use super::paths::Volumes;
use super::protocol::{Event, Kind, FLAG_FROM_KERNEL, FLAG_REGISTRY_CREATE, FLAG_REGISTRY_DELETE};
use super::shadow::ShadowCache;

/// Everything a decision needs to know.
pub struct Judge<'a> {
    pub config: &'a Config,
    pub scanner: &'a Scanner,
    /// SHA-256 of drivers known to be exploitable, lower case.
    pub blocklist: &'a HashSet<String>,
    pub volumes: &'a Volumes,
    pub shadow: &'a ShadowCache,
    /// Clean file versions already judged under this generation.
    pub cache: &'a VerdictCache,
    pub generation: u64,
    /// The program a process is running.
    pub image_of: &'a (dyn Fn(u32) -> Option<PathBuf> + Sync),
    /// Whether Windows trusts a program's signature.
    pub trusted: &'a (dyn Fn(&Path) -> bool + Sync),
}

#[derive(Debug)]
pub enum Action {
    /// A file judged bad: record it, tell the user, quarantine if the settings say so.
    Caught(scan::Detection),
    Launch { blocked: bool, command: String, detection: scan::Detection },
    Record { kind: &'static str, subject: String, detail: String },
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub block: bool,
    /// The driver may remember this file as clean until it changes.
    pub cache_clean: bool,
    pub actions: Vec<Action>,
}

fn record(kind: &'static str, subject: impl Into<String>, detail: impl Into<String>) -> Action {
    Action::Record { kind, subject: subject.into(), detail: detail.into() }
}

/// Whether the user said to trust this finding, by extension or by hash.
pub(crate) fn excluded(config: &Config, path: &Path) -> bool {
    let extension = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    if config.exclusions.extensions.iter().any(|e| e.trim_start_matches('.').to_lowercase() == extension) {
        return true;
    }
    !config.exclusions.hashes.is_empty()
        && scan::sha256_hex(path).is_ok_and(|hash| config.exclusions.hashes.iter().any(|h| h.eq_ignore_ascii_case(&hash)))
}

/// Whether a program opening this file may be let through before it is judged: Windows'
/// own files and installed programs are only ever reported, never stopped, so the answer
/// to the driver cannot depend on what is found. Drivers are not among them.
pub(crate) fn never_stopped(event: &Event, path: &Path) -> bool {
    event.kind == Kind::FileExecute && event.flags & FLAG_FROM_KERNEL == 0 && is_installed(path)
}

impl Judge<'_> {
    /// Whether this exact version of a file is already known to be clean.
    pub(crate) fn known_clean(&self, path: &Path) -> bool {
        Key::of(path).is_some_and(|key| self.cache.is_clean(&key, self.generation))
    }

    fn strong_enough(&self, level: Level) -> bool {
        match self.config.kernel.block_level {
            BlockLevel::Severe => level == Level::Severe,
            BlockLevel::Likely => level as u8 >= Level::Likely as u8,
        }
    }

    fn check(&self, path: &Path) -> Option<scan::Detection> {
        // The same program is opened many times (every launch, every write): a file
        // version already judged clean under these rules does not need judging again.
        let found = self.cache.check(self.scanner, path, self.generation)?;
        (!excluded(self.config, &found.path)).then_some(found)
    }

    fn listed_driver(&self, path: &Path) -> bool {
        self.config.kernel.driver_blocklist != DriverBlocklist::Off
            && !self.blocklist.is_empty()
            && scan::sha256_hex(path).is_ok_and(|hash| self.blocklist.contains(&hash.to_lowercase()))
    }

    pub fn decide(&self, event: &Event) -> Outcome {
        let path = PathBuf::from(self.volumes.to_dos(&event.path));
        match event.kind {
            Kind::FileExecute => self.execute(event, &path),
            Kind::FileModified => Outcome { actions: self.check(&path).map(Action::Caught).into_iter().collect(), ..Default::default() },
            Kind::FilePreModify => self.save(&path),
            Kind::ProcessCreate => self.launch(event, &path),
            Kind::RemoteThread => self.thread(event, &path),
            Kind::DriverLoad => {
                let mut outcome = Outcome::default();
                if self.listed_driver(&path) {
                    outcome.actions.push(record("warned", path.to_string_lossy(), "a driver known to be exploitable was loaded"));
                }
                outcome
            }
            Kind::RegistryWrite => self.registry(event),
            Kind::HandleStripped => {
                let who = (self.image_of)(event.process_id).map_or_else(|| format!("process {}", event.process_id), |p| p.to_string_lossy().into_owned());
                Outcome { actions: vec![record("blocked", who, "tried to stop or tamper with RADO")], ..Default::default() }
            }
        }
    }

    fn execute(&self, event: &Event, path: &Path) -> Outcome {
        let mut outcome = Outcome::default();
        let driver = event.flags & FLAG_FROM_KERNEL != 0;
        if driver && self.listed_driver(path) {
            outcome.block = self.config.kernel.driver_blocklist == DriverBlocklist::Block;
            let kind = if outcome.block { "blocked" } else { "warned" };
            outcome.actions.push(record(kind, path.to_string_lossy(), "a driver known to be exploitable"));
            if outcome.block {
                return outcome;
            }
        }
        match self.check(path) {
            // A file we could not even open was not judged: ask again next time.
            None => outcome.cache_clean = outcome.actions.is_empty() && File::open(path).is_ok(),
            Some(found) => {
                // Windows' own files are reported, never stopped.
                outcome.block = self.strong_enough(found.level) && !found.protected;
                if outcome.block {
                    outcome.actions.push(record("blocked", path.to_string_lossy(), found.name.clone()));
                }
                outcome.actions.push(Action::Caught(found));
            }
        }
        outcome
    }

    fn save(&self, path: &Path) -> Outcome {
        let mut outcome = Outcome::default();
        if self.config.kernel.protect_documents {
            let max = u64::from(self.config.kernel.shadow_max_gb) << 30;
            if let Err(e) = self.shadow.save(path, max) {
                outcome.actions.push(record("warned", path.to_string_lossy(), format!("no copy could be saved: {e}")));
            }
        }
        outcome
    }

    fn launch(&self, event: &Event, image: &Path) -> Outcome {
        let mut outcome = Outcome::default();
        let command = event.extra.clone();
        // The script it was given is the best evidence.
        if let Some(found) = guard::script_in(&command).and_then(|script| self.check(&script)) {
            outcome.block = self.strong_enough(found.level);
            outcome.actions.push(Action::Launch { blocked: outcome.block, command, detection: found });
            return outcome;
        }
        let Some(verdict) = cmdline::judge(&command) else { return outcome };
        // A command line alone is stopped only when there is no innocent reading.
        outcome.block = verdict.level == Level::Severe;
        let detection = scan::Detection {
            path: image.to_owned(),
            name: "Suspicious.Command".into(),
            level: verdict.level,
            engines: vec![scan::Engine::Behaviour],
            reasons: verdict.reasons,
            protected: false,
        };
        outcome.actions.push(Action::Launch { blocked: outcome.block, command, detection });
        outcome
    }

    fn thread(&self, event: &Event, source: &Path) -> Outcome {
        let mut outcome = Outcome::default();
        // Debuggers, accessibility tools and security products do this too: only strangers
        // are worth a line in the history.
        if !event.path.is_empty() && !(self.trusted)(source) {
            let target = (self.image_of)(event.target_process_id)
                .map_or_else(|| format!("process {}", event.target_process_id), |p| p.to_string_lossy().into_owned());
            outcome.actions.push(record("warned", source.to_string_lossy(), format!("started a thread inside {target}")));
        }
        outcome
    }

    fn registry(&self, event: &Event) -> Outcome {
        let mut outcome = Outcome::default();
        let guard = self.config.kernel.registry_guard;
        if guard == RegistryGuard::Off {
            return outcome;
        }
        let delete = event.flags & FLAG_REGISTRY_DELETE != 0;
        let data = event.extra.split_once('=').map_or("", |(_, data)| data);
        let bad_data = !data.is_empty()
            && (cmdline::judge(data).is_some() || guard::script_in(data).is_some_and(|s| self.check(&s).is_some()));
        let writer = (self.image_of)(event.process_id);
        let trusted = writer.as_deref().map(|w| (self.trusted)(w));
        // A writer that cannot be identified is reported, but not refused.
        outcome.block = guard == RegistryGuard::Block && (trusted == Some(false) || bad_data);
        if !outcome.block && trusted != Some(false) && !bad_data {
            return outcome;
        }
        let who = writer.map_or_else(|| format!("process {}", event.process_id), |w| w.to_string_lossy().into_owned());
        let what = if delete {
            "deleted".to_owned()
        } else if event.flags & FLAG_REGISTRY_CREATE != 0 {
            "created".to_owned()
        } else {
            format!("set {}", event.extra.chars().take(300).collect::<String>())
        };
        let kind = if outcome.block { "blocked" } else { "warned" };
        outcome.actions.push(record(kind, event.path.clone(), format!("{who} {what}")));
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Setup {
        folder: PathBuf,
        config: Config,
        scanner: Scanner,
        blocklist: HashSet<String>,
        volumes: Volumes,
        shadow: ShadowCache,
        cache: VerdictCache,
    }

    impl Setup {
        fn new(name: &str) -> Self {
            // Not under the temporary folder: a RADO already running on this PC watches that one.
            let folder = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
                .join(format!("rado-verdict-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            fs::create_dir_all(&folder).unwrap();
            Self {
                scanner: Scanner::new(&folder.join("data")).without_antivirus(),
                config: Config::default(),
                blocklist: HashSet::new(),
                volumes: Volumes::fake(&[]),
                shadow: ShadowCache::new(&folder),
                cache: VerdictCache::default(),
                folder,
            }
        }

        fn file(&self, name: &str, content: &str) -> String {
            let path = self.folder.join(name);
            fs::write(&path, content).unwrap();
            path.to_string_lossy().into_owned()
        }

        /// Decides with a made-up writer program that is, or is not, trusted.
        fn decide(&self, event: &Event, trusted: bool) -> Outcome {
            let image = |_| Some(PathBuf::from(r"C:\tools\writer.exe"));
            let trust = move |_: &Path| trusted;
            Judge {
                config: &self.config,
                scanner: &self.scanner,
                blocklist: &self.blocklist,
                volumes: &self.volumes,
                shadow: &self.shadow,
                cache: &self.cache,
                generation: 1,
                image_of: &image,
                trusted: &trust,
            }
            .decide(event)
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.folder);
        }
    }

    fn event(kind: Kind, path: &str, extra: &str) -> Event {
        Event {
            kind,
            flags: 0,
            process_id: 100,
            parent_process_id: 1,
            target_process_id: 200,
            path: path.into(),
            extra: extra.into(),
        }
    }

    // The industry's harmless antivirus test file, in two halves.
    fn eicar() -> String {
        format!("{}{}", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    }

    #[test]
    fn a_bad_file_is_stopped_and_a_clean_one_is_remembered() {
        let setup = Setup::new("execute");
        let bad = setup.decide(&event(Kind::FileExecute, &setup.file("eicar.com", &eicar()), ""), false);
        assert!(bad.block && !bad.cache_clean);
        assert!(bad.actions.iter().any(|a| matches!(a, Action::Caught(_))));

        let good = setup.decide(&event(Kind::FileExecute, &setup.file("notes.bat", "@echo hello\r\n"), ""), false);
        assert!(!good.block && good.cache_clean && good.actions.is_empty(), "{good:?}");

        // A file that is not there was not judged.
        let gone = setup.decide(&event(Kind::FileExecute, r"C:\nowhere\x.exe", ""), false);
        assert!(!gone.block && !gone.cache_clean);
    }

    #[test]
    fn only_installed_files_are_let_through_before_they_are_judged() {
        let setup = Setup::new("later");
        let windows = std::env::var("SystemRoot").unwrap();
        let system = PathBuf::from(&windows).join(r"System32\kernel32.dll");
        let load = event(Kind::FileExecute, &system.to_string_lossy(), "");
        assert!(never_stopped(&load, &system));
        let mut driver = event(Kind::FileExecute, &system.to_string_lossy(), "");
        driver.flags = FLAG_FROM_KERNEL;
        assert!(!never_stopped(&driver, &system));
        assert!(!never_stopped(&event(Kind::FileModified, &system.to_string_lossy(), ""), &system));

        let mine = PathBuf::from(setup.file("tool.exe", "MZ"));
        assert!(!never_stopped(&load, &mine));
        // ProgramData is protected from being moved, but anyone can write to it.
        let shared = PathBuf::from(std::env::var_os("ProgramData").unwrap());
        assert!(!never_stopped(&load, &shared));
        assert!(!never_stopped(&load, Path::new(r"C:\Windows\no-such-file.dll")));
    }

    #[test]
    fn exclusions_apply_to_the_kernel_too() {
        let mut setup = Setup::new("excluded");
        let path = setup.file("eicar.com", &eicar());
        setup.config.exclusions.extensions = vec!["com".into()];
        let outcome = setup.decide(&event(Kind::FileExecute, &path, ""), false);
        assert!(!outcome.block && outcome.actions.is_empty());
    }

    #[test]
    fn a_listed_driver_is_refused_only_in_block_mode() {
        let mut setup = Setup::new("driver");
        let path = setup.file("weak.sys", "not really a driver");
        setup.blocklist.insert(scan::sha256_hex(Path::new(&path)).unwrap().to_lowercase());
        let mut load = event(Kind::FileExecute, &path, "");
        load.flags = FLAG_FROM_KERNEL;

        let audit = setup.decide(&load, false);
        assert!(!audit.block && !audit.cache_clean && !audit.actions.is_empty());
        setup.config.kernel.driver_blocklist = DriverBlocklist::Block;
        assert!(setup.decide(&load, false).block);
        setup.config.kernel.driver_blocklist = DriverBlocklist::Off;
        assert!(!setup.decide(&load, false).block);
    }

    #[test]
    fn a_dangerous_command_is_refused_and_an_ordinary_one_is_not() {
        let setup = Setup::new("process");
        // Only ever read as text.
        let command = "cmd.exe /c vssadmin delete shadows /all /quiet";
        let bad = setup.decide(&event(Kind::ProcessCreate, r"C:\Windows\System32\cmd.exe", command), false);
        assert!(bad.block);
        assert!(matches!(&bad.actions[..], [Action::Launch { blocked: true, .. }]));

        let good = setup.decide(&event(Kind::ProcessCreate, r"C:\Windows\System32\cmd.exe", "cmd.exe /c dir"), false);
        assert!(!good.block && good.actions.is_empty());
    }

    #[test]
    fn the_registry_guard_refuses_strangers_only_in_block_mode() {
        let mut setup = Setup::new("registry");
        let write = event(Kind::RegistryWrite, r"\REGISTRY\MACHINE\SOFTWARE\X\Run", r"updater=C:\tools\app.exe");

        let monitored = setup.decide(&write, false);
        assert!(!monitored.block && monitored.actions.len() == 1);
        assert!(setup.decide(&write, true).actions.is_empty());

        setup.config.kernel.registry_guard = RegistryGuard::Block;
        assert!(setup.decide(&write, false).block);
        assert!(!setup.decide(&write, true).block);
        // A signed tool writing a dangerous command is refused all the same.
        let hostile = event(Kind::RegistryWrite, &write.path, "x=cmd /c vssadmin delete shadows /all");
        assert!(setup.decide(&hostile, true).block);

        setup.config.kernel.registry_guard = RegistryGuard::Off;
        assert!(!setup.decide(&hostile, false).block);
    }

    #[test]
    fn a_protected_document_is_saved_before_it_changes() {
        let setup = Setup::new("save");
        let path = setup.file("tax.xlsx", "figures");
        let outcome = setup.decide(&event(Kind::FilePreModify, &path, ""), false);
        assert!(!outcome.block && outcome.actions.is_empty());
        let saved = fs::read_dir(setup.folder.join("ShadowCache")).unwrap().flatten().any(|e| e.path().extension().is_some_and(|x| x == "bak"));
        assert!(saved);
    }
}
