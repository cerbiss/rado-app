//! VirusTotal hash reputation: asks whether a SHA-256 hash is already known.
//! Only hashes leave this machine; file contents are never uploaded.

use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const API: &str = "https://www.virustotal.com/api/v3/files";
const KEY_ENV: &str = "RADO_VT_API_KEY";
const KEY_FILE: &str = "virustotal.key";
/// The free tier allows four requests a minute, so space them out.
const INTERVAL: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(10);
/// How many of the names VirusTotal knows are worth keeping.
const NAMES: usize = 5;

/// What VirusTotal reports about one hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub reputation: i64,
    pub names: Vec<String>,
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let read = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The key from the environment, else from `virustotal.key` in the data folder.
fn api_key() -> Result<String, String> {
    let path = crate::data_dir().join(KEY_FILE);
    let key = env::var(KEY_ENV)
        .ok()
        .or_else(|| fs::read_to_string(&path).ok())
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty());
    key.ok_or_else(|| format!("No VirusTotal API key: set {KEY_ENV} or write the key to {}", path.display()))
}

/// When the last request went out. Sleeping while holding the lock also queues
/// concurrent callers, so the interval holds across threads.
static LAST: Mutex<Option<Instant>> = Mutex::new(None);

fn wait_for_slot() {
    let mut last = LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(at) = *last {
        if let Some(wait) = INTERVAL.checked_sub(at.elapsed()) {
            std::thread::sleep(wait);
        }
    }
    *last = Some(Instant::now());
}

/// Reputation of one SHA-256 hash. `Ok(None)` means VirusTotal has never seen it.
pub fn lookup(hash: &str) -> Result<Option<Verdict>, String> {
    let key = api_key()?;
    let hash = hash.trim().to_ascii_lowercase();
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("`{hash}` is not a SHA-256 hash"));
    }

    wait_for_slot();
    let response = ureq::get(format!("{API}/{hash}"))
        .header("x-apikey", key.as_str())
        .config()
        .timeout_global(Some(TIMEOUT))
        .build()
        .call();
    let mut response = match response {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(404)) => return Ok(None),
        Err(ureq::Error::StatusCode(429)) => return Err("rate limited".into()),
        Err(error) => return Err(error.to_string()),
    };

    let body = response.body_mut().read_to_string().map_err(|e| e.to_string())?;
    parse(&body).map(Some)
}

fn parse(body: &str) -> Result<Verdict, String> {
    let json: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let attributes = json
        .get("data")
        .and_then(|data| data.get("attributes"))
        .ok_or("Unexpected VirusTotal response")?;
    let stats = &attributes["last_analysis_stats"];
    let count = |field: &str| stats[field].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;

    let mut names: Vec<String> = attributes["names"]
        .as_array()
        .map(|names| names.iter().filter_map(|name| name.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    if names.is_empty() {
        if let Some(name) = attributes["meaningful_name"].as_str() {
            names.push(name.to_owned());
        }
    }
    names.truncate(NAMES);

    Ok(Verdict {
        malicious: count("malicious"),
        suspicious: count("suspicious"),
        undetected: count("undetected"),
        reputation: attributes["reputation"].as_i64().unwrap_or(0),
        names,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_file_matches_known_bytes() {
        let path = env::temp_dir().join(format!("rado-vt-sha-{}.tmp", std::process::id()));
        fs::write(&path, b"abc").unwrap();
        let hash = sha256_file(&path);
        let _ = fs::remove_file(&path);
        assert_eq!(hash.unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn verdict_is_parsed_from_the_response() {
        let body = r#"{
            "data": {
                "type": "file",
                "attributes": {
                    "last_analysis_stats": {"harmless": 60, "malicious": 38, "suspicious": 2, "undetected": 6},
                    "reputation": -42,
                    "names": ["evil.exe", "bad.dll", "trojan.bin", "four", "five", "six"],
                    "meaningful_name": "evil.exe"
                }
            }
        }"#;
        let verdict = parse(body).unwrap();
        assert_eq!(verdict.malicious, 38);
        assert_eq!(verdict.suspicious, 2);
        assert_eq!(verdict.undetected, 6);
        assert_eq!(verdict.reputation, -42);
        assert_eq!(verdict.names, ["evil.exe", "bad.dll", "trojan.bin", "four", "five"]);
    }

    #[test]
    fn names_fall_back_to_meaningful_name() {
        let body = r#"{"data": {"attributes": {"reputation": 7, "meaningful_name": "thing.exe"}}}"#;
        let verdict = parse(body).unwrap();
        assert_eq!(verdict.names, ["thing.exe"]);
        assert_eq!(verdict.reputation, 7);
        assert_eq!(verdict.malicious, 0);
    }

    #[test]
    fn lookup_without_a_key_is_an_error() {
        // Keep a real key from the environment or the data folder out of the test.
        let old_key = env::var_os(KEY_ENV);
        let old_dir = env::var_os("RADO_DATA_DIR");
        env::remove_var(KEY_ENV);
        env::set_var("RADO_DATA_DIR", env::temp_dir().join(format!("rado-vt-nokey-{}", std::process::id())));
        let error = lookup(&"0".repeat(64)).unwrap_err();
        for (name, value) in [(KEY_ENV, old_key), ("RADO_DATA_DIR", old_dir)] {
            match value {
                Some(value) => env::set_var(name, value),
                None => env::remove_var(name),
            }
        }
        assert!(error.contains("VirusTotal API key"), "{error}");
    }
}
