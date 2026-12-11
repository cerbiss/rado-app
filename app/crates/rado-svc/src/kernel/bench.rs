//! A burst of launches like a build makes, through the real judge, without a driver.
//! Everything judged is harmless and already on this PC: copies of Windows' own programs
//! (signed through a catalogue), the build scripts and macro libraries cargo made
//! (unsigned), and short scripts written here. Nothing is run.
//!
//!   cargo test -p rado-svc burst -- --ignored --nocapture
//!
//! A test build is not a release build: compare these numbers only with each other.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rado_core::scan::Scanner;
use rado_ipc::Config;

use super::cache::VerdictCache;
use super::paths::Volumes;
use super::protocol::{Event, Kind};
use super::shadow::ShadowCache;
use super::verdict::{Action, Judge};
use super::{lock, workers_wanted};

const REQUESTS: usize = 1500;
/// How long the drivers wait by default before letting the program go.
const TIMEOUT: Duration = Duration::from_millis(3000);

/// Files of one kind in `folder`, smallest names first, at most `count` spread over all.
fn some_files(folder: &Path, wanted: impl Fn(&Path) -> bool, count: usize) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(folder)
        .map(|entries| entries.flatten().map(|e| e.path()).filter(|p| p.is_file() && wanted(p)).collect())
        .unwrap_or_default();
    found.sort();
    let step = found.len().div_ceil(count).max(1);
    found.into_iter().step_by(step).collect()
}

fn has_extension(path: &Path, extension: &str) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case(extension))
}

struct Corpus {
    folder: PathBuf,
    signed: Vec<PathBuf>,
    unsigned: Vec<PathBuf>,
    scripts: Vec<PathBuf>,
}

impl Drop for Corpus {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

impl Corpus {
    /// Fresh copies, so that nothing is already remembered about them. Not under the
    /// temporary folder: a RADO already running on this PC watches that one.
    fn new(name: &str) -> Self {
        let folder = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
            .join(format!("rado-burst-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let copy = |files: Vec<PathBuf>, kind: &str| -> Vec<PathBuf> {
            let mut copies = Vec::new();
            for (i, file) in files.iter().enumerate() {
                let to = folder.join(format!("{kind}{i}-{}", file.file_name().unwrap().to_string_lossy()));
                if fs::copy(file, &to).is_ok() {
                    copies.push(to);
                }
            }
            copies
        };

        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let small = |p: &Path| has_extension(p, "exe") && p.metadata().is_ok_and(|m| m.len() < 4 << 20);
        let signed = copy(some_files(&system, small, 120), "s");

        let target = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap().join("target").join("debug");
        let mut scripts_built: Vec<PathBuf> = Vec::new();
        for build in some_files_in_folders(&target.join("build")) {
            scripts_built.extend(some_files(&build, |p| has_extension(p, "exe"), 1));
        }
        scripts_built.truncate(60);
        scripts_built.extend(some_files(&target.join("deps"), |p| has_extension(p, "dll"), 20));
        let unsigned = copy(scripts_built, "u");

        let scripts = (0..60)
            .map(|i| {
                let (extension, text) = match i % 5 {
                    0 => ("ps1", format!("# step {i}\nGet-ChildItem -Path . -Filter *.rs | Measure-Object\nWrite-Output 'done {i}'\n")),
                    1 => ("bat", format!("@echo off\r\necho building part {i}\r\nif not exist out mkdir out\r\n")),
                    2 => ("cmd", format!("@echo off\r\nset PART={i}\r\necho %PART% > nul\r\n")),
                    3 => ("js", format!("const parts = [1, 2, 3].map(n => n * {i});\nmodule.exports = {{ parts }};\n")),
                    _ => ("vbs", format!("Dim total\r\ntotal = {i} + 1\r\nWScript.Echo \"total \" & total\r\n")),
                };
                let path = folder.join(format!("step{i}.{extension}"));
                fs::write(&path, text).unwrap();
                path
            })
            .collect();
        Self { folder, signed, unsigned, scripts }
    }

    /// The same requests every time: a few programs come back again and again, as a
    /// compiler and a linker do.
    fn requests(&self) -> Vec<Event> {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let event = |kind, path: &Path, extra: String| Event {
            kind,
            flags: 0,
            process_id: 100,
            parent_process_id: 1,
            target_process_id: 200,
            path: path.to_string_lossy().into_owned(),
            extra,
        };
        (0..REQUESTS)
            .map(|_| {
                let kind = next() % 100;
                let spread = (next() % 1_000_000) as f64 / 1_000_000.0;
                let pick = |files: &[PathBuf]| files[((spread * spread) * files.len() as f64) as usize].clone();
                match kind {
                    0..40 => event(Kind::FileExecute, &pick(&self.signed), String::new()),
                    40..75 => event(Kind::FileExecute, &pick(&self.unsigned), String::new()),
                    _ => {
                        let command = format!("powershell.exe -NoProfile -File \"{}\"", pick(&self.scripts).display());
                        let host = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
                        event(Kind::ProcessCreate, host, command)
                    }
                }
            })
            .collect()
    }
}

fn some_files_in_folders(folder: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(folder)
        .map(|entries| entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect())
        .unwrap_or_default();
    found.sort();
    found
}

struct Engine {
    config: Config,
    scanner: Scanner,
    volumes: Volumes,
    shadow: ShadowCache,
    cache: VerdictCache,
}

impl Engine {
    fn judge(&self, event: &Event) -> Vec<String> {
        let image = |_| None;
        let outcome = Judge {
            config: &self.config,
            scanner: &self.scanner,
            blocklist: &HashSet::new(),
            volumes: &self.volumes,
            shadow: &self.shadow,
            cache: &self.cache,
            generation: 1,
            image_of: &image,
            trusted: &rado_core::is_trusted,
        }
        .decide(event);
        outcome
            .actions
            .iter()
            .filter_map(|action| match action {
                Action::Caught(found) | Action::Launch { detection: found, .. } => {
                    Some(format!("{} {}", found.name, found.path.display()))
                }
                Action::Record { .. } => None,
            })
            .collect()
    }
}

type Question = (usize, Instant);
type Answered = (Duration, Vec<String>);

/// Asks everything with at most `outstanding` unanswered at a time, as that many threads
/// held by the driver would, and prints how long the answers took, queueing included.
fn pass(
    label: &str,
    requests: &[Event],
    outstanding: usize,
    ask: &Sender<Question>,
    answers: &Receiver<Answered>,
) {
    let started = Instant::now();
    let mut sent = 0;
    while sent < outstanding.min(requests.len()) {
        ask.send((sent, Instant::now())).unwrap();
        sent += 1;
    }
    let mut times = Vec::with_capacity(requests.len());
    let mut found = BTreeSet::new();
    while times.len() < requests.len() {
        let (took, detections) = answers.recv().expect("a worker stopped");
        times.push(took);
        found.extend(detections);
        if sent < requests.len() {
            ask.send((sent, Instant::now())).unwrap();
            sent += 1;
        }
    }
    let total = started.elapsed().as_secs_f64();
    times.sort_unstable();
    let at = |share: f64| times[((times.len() - 1) as f64 * share) as usize].as_secs_f64() * 1000.0;
    println!(
        "{label}: {total:.2} s, {:.0} requests/s, p50 {:.1} ms, p95 {:.1} ms, max {:.1} ms, over 3000 ms: {}, detections: {}",
        requests.len() as f64 / total,
        at(0.5),
        at(0.95),
        at(1.0),
        times.iter().filter(|&&t| t > TIMEOUT).count(),
        found.len(),
    );
    for finding in found.iter().take(10) {
        println!("    {finding}");
    }
}

fn run(workers: usize, outstanding: usize) {
    let corpus = Corpus::new(&format!("{workers}-{outstanding}"));
    let data = corpus.folder.join("data");
    let engine = Arc::new(Engine {
        config: Config::default(),
        scanner: Scanner::new(&data),
        volumes: Volumes::fake(&[]),
        shadow: ShadowCache::new(&data),
        cache: VerdictCache::default(),
    });
    // The built-in rules are compiled on first use: not part of any request.
    engine.scanner.check_data("warm-up.ps1", b"Write-Output 'ready'");
    let requests = Arc::new(corpus.requests());

    let (ask, asked) = channel::<Question>();
    let (answer, answers) = channel::<Answered>();
    let asked = Arc::new(Mutex::new(asked));
    let threads: Vec<_> = (0..workers)
        .map(|_| {
            let (engine, requests, asked, answer) = (engine.clone(), requests.clone(), asked.clone(), answer.clone());
            thread::spawn(move || loop {
                // Bound first, so the lock is let go before judging.
                let next = lock(&asked).recv();
                let Ok((i, at)) = next else { return };
                let detections = engine.judge(&requests[i]);
                answer.send((at.elapsed(), detections)).unwrap();
            })
        })
        .collect();
    drop(answer);

    println!(
        "\n{workers} workers, {outstanding} requests outstanding ({} signed, {} unsigned, {} scripts):",
        corpus.signed.len(),
        corpus.unsigned.len(),
        corpus.scripts.len()
    );
    pass("  cold caches", &requests, outstanding, &ask, &answers);
    // Fewer than the files asked about would mean answers are not being kept.
    let asked_about: HashSet<&str> =
        requests.iter().map(|e| if e.extra.is_empty() { e.path.as_str() } else { e.extra.as_str() }).collect();
    println!("  files asked about: {}, remembered as clean: {}", asked_about.len(), engine.cache.len());
    pass("  warm caches", &requests, outstanding, &ask, &answers);
    drop(ask);
    for thread in threads {
        thread.join().unwrap();
    }
}

#[test]
#[ignore = "a measurement, not a check: run with --ignored --nocapture"]
fn burst_of_launches() {
    println!("\nTest profile on this PC: not a release measurement.");
    run(4, 32);
    run(4, REQUESTS);
    run(workers_wanted(), 32);
}
