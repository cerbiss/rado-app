//! Everything set to start by itself: where infections keep their foothold.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS};
use winreg::RegKey;

#[derive(Debug, Clone)]
pub struct Autorun {
    /// Where it was found, such as `Run key` or `Scheduled task`.
    pub source: &'static str,
    pub name: String,
    pub command: String,
}

const RUN_KEYS: [&str; 4] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];

pub fn startup_folders() -> Vec<PathBuf> {
    crate::profiles::homes()
        .iter()
        .map(|home| home.join(r"AppData\Roaming"))
        .chain(std::env::var_os("ProgramData").map(PathBuf::from))
        .map(|base| base.join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
        .filter(|p| p.is_dir())
        .collect()
}

fn run_keys(found: &mut Vec<Autorun>) {
    let mut roots = vec![(HKEY_CURRENT_USER, String::new()), (HKEY_LOCAL_MACHINE, String::new())];
    // The service is nobody's current user: read every signed-in person's hive instead.
    if crate::profiles::is_system_account() {
        roots.extend(
            RegKey::predef(HKEY_USERS)
                .enum_keys()
                .filter_map(Result::ok)
                .filter(|sid| (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) && !sid.ends_with("_Classes"))
                .map(|sid| (HKEY_USERS, format!("{sid}\\"))),
        );
    }
    for (root, prefix) in roots {
        for path in RUN_KEYS {
            let Ok(key) = RegKey::predef(root).open_subkey(format!("{prefix}{path}")) else { continue };
            for name in key.enum_values().filter_map(Result::ok).map(|(name, _)| name) {
                if let Ok(command) = key.get_value::<String, _>(&name) {
                    found.push(Autorun { source: "Run key", name, command });
                }
            }
        }
    }
}

fn services(found: &mut Vec<Autorun>) {
    let Ok(all) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services") else {
        return;
    };
    for name in all.enum_keys().filter_map(Result::ok) {
        let Ok(service) = all.open_subkey(&name) else { continue };
        // Programs (not drivers) that start with Windows.
        let kind: u32 = service.get_value("Type").unwrap_or(0);
        let start: u32 = service.get_value("Start").unwrap_or(4);
        if kind & 0x30 != 0 && start <= 2 {
            if let Ok(command) = service.get_value::<String, _>("ImagePath") {
                found.push(Autorun { source: "Service", name, command });
            }
        }
    }
}

fn tasks(found: &mut Vec<Autorun>) {
    static COMMAND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?").unwrap());
    let Some(windows) = std::env::var_os("SystemRoot") else { return };
    let root = PathBuf::from(windows).join(r"System32\Tasks");
    // Some task folders need administrator rights; those are skipped.
    for entry in walkdir::WalkDir::new(root).into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file()).take(3000) {
        let Ok(data) = std::fs::read(entry.path()) else { continue };
        let xml = match data.as_slice() {
            [0xFF, 0xFE, rest @ ..] => {
                String::from_utf16_lossy(&rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
            }
            other => String::from_utf8_lossy(other).into_owned(),
        };
        for c in COMMAND.captures_iter(&xml) {
            let arguments = c.get(2).map_or("", |m| m.as_str());
            let command = format!("\"{}\" {}", c[1].trim_matches('"'), arguments)
                .replace("&quot;", "\"")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");
            found.push(Autorun { source: "Scheduled task", name: entry.file_name().to_string_lossy().into_owned(), command });
        }
    }
}

pub fn list() -> Vec<Autorun> {
    let mut found = Vec::new();
    run_keys(&mut found);
    services(&mut found);
    tasks(&mut found);
    found
}

fn expand(text: &str) -> String {
    static VARIABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"%([^%\\]+)%").unwrap());
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let text = VARIABLE.replace_all(text, |c: &regex::Captures| std::env::var(&c[1]).unwrap_or_else(|_| c[0].to_owned()));
    // Service paths may be written relative to the Windows folder.
    let low = text.to_lowercase();
    if let Some(rest) = low.strip_prefix(r"\systemroot\") {
        return format!(r"{windows}\{}", &text[text.len() - rest.len()..]);
    }
    if low.starts_with(r"system32\") {
        return format!(r"{windows}\{text}");
    }
    text.strip_prefix(r"\??\").unwrap_or(&text).to_owned()
}

/// The name of RADO's own startup entry, in the current user's Run key.
const OWN_ENTRY: &str = "RADO";

/// The scheduled task used instead when RADO runs as administrator: Windows does not start
/// such a program from the Run key.
const OWN_TASK: &str = "RADO";

/// Windows' own task tool, by full path: an elevated program must not search for it.
fn schtasks() -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut command = std::process::Command::new(root.join(r"System32\schtasks.exe"));
    command.creation_flags(0x0800_0000); // no console window
    command
}

fn has_task() -> bool {
    schtasks().args(["/Query", "/TN", OWN_TASK]).output().is_ok_and(|o| o.status.success())
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// At sign-in, with administrator rights and no prompt. Written out in full because the
/// defaults would not start it on battery and would end it after three days.
fn task_xml(program: &Path, user: &str) -> String {
    let (program, user) = (xml_escape(&program.to_string_lossy()), xml_escape(user));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions><Exec><Command>{program}</Command><Arguments>--background</Arguments></Exec></Actions>
</Task>"#
    )
}

/// Registers or removes the sign-in task. Needs administrator rights.
pub fn set_start_task(program: Option<&Path>) -> std::io::Result<()> {
    let result = match program {
        Some(program) => {
            let user = format!(
                r"{}\{}",
                std::env::var("USERDOMAIN").unwrap_or_default(),
                std::env::var("USERNAME").unwrap_or_default()
            );
            let xml = task_xml(program, &user);
            let bytes: Vec<u8> = std::iter::once(0xFEFF).chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect();
            // Beside the program: only administrators can write there, so the task cannot
            // be rewritten between this line and the next.
            let file = program.with_file_name("startup-task.xml");
            std::fs::write(&file, bytes)?;
            let made = schtasks().args(["/Create", "/F", "/TN", OWN_TASK, "/XML"]).arg(&file).output();
            let _ = std::fs::remove_file(&file);
            made?
        }
        None if has_task() => schtasks().args(["/Delete", "/F", "/TN", OWN_TASK]).output()?,
        None => return Ok(()),
    };
    if result.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(String::from_utf8_lossy(&result.stderr).trim().to_owned()))
    }
}

/// Whether RADO is set to start with Windows, for this user.
pub fn starts_with_windows() -> bool {
    RegKey::predef(HKEY_CURRENT_USER).open_subkey(RUN_KEYS[0]).is_ok_and(|key| key.get_value::<String, _>(OWN_ENTRY).is_ok())
        || has_task()
}

/// Adds RADO's startup entry for `program`, or removes it. Only the user's switch calls this.
pub fn set_start_with_windows(program: Option<&Path>) -> std::io::Result<()> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEYS[0])?;
    match program {
        Some(path) => key.set_value(OWN_ENTRY, &format!("\"{}\" --background", path.display())),
        None => match key.delete_value(OWN_ENTRY) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        },
    }
}

/// The file a command line starts, if it exists.
pub fn target(command: &str) -> Option<PathBuf> {
    let command = expand(command.trim());
    if let Some(rest) = command.strip_prefix('"') {
        let path = PathBuf::from(rest.split('"').next()?);
        return path.is_file().then_some(path);
    }
    // Unquoted paths may contain spaces: try every cut that ends a word.
    let cuts = command.match_indices(' ').map(|(i, _)| i).chain([command.len()]);
    for cut in cuts {
        let candidate = &command[..cut];
        if Path::new(candidate).is_file() {
            return Some(PathBuf::from(candidate));
        }
        let with_exe = PathBuf::from(format!("{candidate}.exe"));
        if with_exe.is_file() {
            return Some(with_exe);
        }
    }
    None
}
