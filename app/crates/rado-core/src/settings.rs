//! What the user chose, and a short record of what happened.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub protection: bool,
    /// Move threats found by real-time protection aside without asking.
    pub auto_quarantine: bool,
    /// Download new rules by itself.
    pub auto_update: bool,
    pub exclusions: Vec<PathBuf>,
    /// The user switched real-time protection on and left it on: start it again next time.
    /// Only the switch itself sets this, so protection never starts unasked.
    pub keep_protection: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { protection: true, auto_quarantine: false, auto_update: true, exclusions: Vec::new(), keep_protection: false }
    }
}

impl Settings {
    pub fn load(data_dir: &Path) -> Self {
        fs::read(data_dir.join("settings.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        fs::create_dir_all(data_dir)?;
        let temp = data_dir.join("settings.tmp");
        fs::write(&temp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(temp, data_dir.join("settings.json"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Seconds since 1970.
    pub at: u64,
    /// `detected`, `blocked`, `warned`, `quarantined`, `restored`, `scan` or `update`.
    pub kind: String,
    pub subject: String,
    pub detail: String,
}

const KEEP: usize = 300;

pub fn record(data_dir: &Path, kind: &str, subject: &str, detail: &str) -> Event {
    let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let event = Event { at, kind: kind.into(), subject: subject.into(), detail: detail.into() };
    let path = data_dir.join("history.jsonl");
    let _ = fs::create_dir_all(data_dir);
    if let (Ok(mut file), Ok(line)) = (fs::OpenOptions::new().create(true).append(true).open(&path), serde_json::to_string(&event)) {
        let _ = writeln!(file, "{line}");
    }
    // Keep the file from growing for ever.
    if fs::metadata(&path).is_ok_and(|m| m.len() > 200_000) {
        let lines: String = history(data_dir).iter().rev().filter_map(|e| serde_json::to_string(e).ok()).map(|l| l + "\n").collect();
        let _ = fs::write(&path, lines);
    }
    event
}

/// Newest first.
pub fn history(data_dir: &Path) -> Vec<Event> {
    let text = fs::read_to_string(data_dir.join("history.jsonl")).unwrap_or_default();
    text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(KEEP).collect()
}
