//! Real-time protection against launches. A new script interpreter is frozen while its
//! script and command line are judged, then either ended or let go.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::Duration;

use regex::Regex;

use crate::scan::{Detection, Engine, Scanner};
use crate::script::Level;
use crate::{cmdline, processes, protected};

const HOSTS: [&str; 14] = [
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "vssadmin.exe", "wmic.exe", "bcdedit.exe", "wevtutil.exe",
];

pub fn is_host(name: &str) -> bool {
    HOSTS.contains(&name)
}

/// The first script file named in a command line, outside Windows' folders.
pub fn script_in(command: &str) -> Option<PathBuf> {
    static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)[a-z]:\\[^"<>|*?:\r\n]*?\.(?:bat|cmd|vbs|vbe|wsf|wsh|hta|ps1|js|jse)(?:"|\s|$)"#).unwrap()
    });
    SCRIPT
        .find_iter(command)
        .map(|m| PathBuf::from(m.as_str().trim_end_matches(['"', ' '])))
        .find(|p| p.is_file() && !protected::is_protected(p))
}

#[derive(Debug, Clone)]
pub struct Launch {
    /// Whether the process was ended; otherwise it was only reported.
    pub blocked: bool,
    pub command: String,
    pub detection: Detection,
}

/// Runs until dropped.
pub struct Guard {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Decides what to do about one newly started interpreter.
fn judge(scanner: &Scanner, pid: u32, name: &str) -> Option<Launch> {
    let command = processes::command_line(pid)?;
    let script = script_in(&command);
    let verdict = cmdline::judge(&command);
    if script.is_none() && verdict.is_none() {
        return None;
    }
    // Held still while we look. It resumes when this goes out of scope.
    let _frozen = processes::freeze(pid);

    // A script file that is judged malicious is stopped.
    if let Some(detection) = script.as_deref().and_then(|s| scanner.check_file(s)) {
        processes::kill_tree(pid);
        return Some(Launch { blocked: true, command, detection });
    }
    // A command line alone is stopped only when there is no innocent reading.
    let found = verdict?;
    let blocked = found.level == Level::Severe;
    if blocked {
        processes::kill_tree(pid);
    }
    let detection = Detection {
        path: script.unwrap_or_else(|| processes::image_path(pid).unwrap_or_else(|| PathBuf::from(name))),
        name: "Suspicious.Command".into(),
        level: found.level,
        engines: vec![Engine::Behaviour],
        reasons: found.reasons,
        protected: false,
    };
    Some(Launch { blocked, command, detection })
}

pub fn start(scanner: Arc<Scanner>, report: impl Fn(Launch) + Send + 'static) -> Guard {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = thread::spawn(move || {
        // What is already running when protection starts is left alone.
        let mut seen: HashSet<u32> = processes::list().iter().map(|p| p.pid).collect();
        let mut now: Vec<processes::Process> = Vec::new();
        let me = std::process::id();
        while !flag.load(Ordering::SeqCst) {
            processes::list_into(&mut now);
            for process in &now {
                if !seen.contains(&process.pid) && process.parent != me && is_host(&process.name) {
                    if let Some(launch) = judge(&scanner, process.pid, &process.name) {
                        report(launch);
                    }
                }
            }
            // The same set is emptied and refilled: no new HashSet twenty times a second.
            seen.clear();
            seen.extend(now.iter().map(|p| p.pid));
            thread::sleep(Duration::from_millis(50));
        }
    });
    Guard { stop, thread: Some(thread) }
}
