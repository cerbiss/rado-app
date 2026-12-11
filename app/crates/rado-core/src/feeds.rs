//! Online threat intelligence: where YARA rules and blocklists come from, how they are
//! fetched safely, validated, and swapped in.
//!
//! Nothing here is trusted because it was downloaded. A feed is fetched over HTTPS with
//! timeouts and byte caps, unpacked within entry and total limits, compiled rule by rule
//! (a broken or noisy rule removes only itself), checked against harmless files, and only
//! then written into place. The last good body of every feed is kept on disk, so a feed
//! that is down or has not changed never takes its rules with it. Any failure of the whole
//! update leaves the definitions in use untouched.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{Cursor, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use yara_x::{Rules, Scanner};

use crate::definitions::{self, Compiled, Unit};
use crate::ioc::HashIndex;
use crate::rules::RULES;

/// Where the download bookkeeping lives.
const STATE: &str = "feeds-state.json";
/// The compiled blocklist, beside `definitions.yrc`.
pub const INDEX: &str = "ioc-index.bin";
/// The last good body of each feed.
const CACHE: &str = "feeds-cache";

/// Ceilings that turn an oversized download or a zip bomb into an error. Nothing is ever
/// cut short to fit them.
#[derive(Clone, Copy)]
struct Caps {
    /// One response, as received after any HTTP compression.
    download: u64,
    /// One file inside an archive.
    entry: u64,
    /// All the files read from one archive.
    unpacked: u64,
    /// Everything an archive lists, rule files or not.
    entries: usize,
}

/// Measured in December 2026 on the public rule archives: downloads up to 3.9 MB (YARA
/// Forge full), one file up to 19.7 MB (the same, unpacked), 793 entries (signature-base).
/// The abuse.ch exports need a key and were not measured, hence the room to spare.
const CAPS: Caps = Caps { download: 64 << 20, entry: 128 << 20, unpacked: 256 << 20, entries: 10_000 };

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WHOLE_TIMEOUT: Duration = Duration::from_secs(180);
const REDIRECTS: usize = 5;
/// The largest file the canary will scan with the full rule set (RADO's app is 41 MB).
const CANARY_LIMIT: u64 = 128 << 20;
const CANARY_TIMEOUT: Duration = Duration::from_secs(60);
/// More noisy rules than this is a broken source, not a few mistakes.
const CANARY_DROPS: usize = 200;
const CANARY_ROUNDS: usize = 5;
/// How many notes about left-out rules are kept for each feed.
const NOTES: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Profile {
    Core,
    #[default]
    Extended,
    Full,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Extended => "extended",
            Self::Full => "full",
        }
    }

    fn url(self) -> &'static str {
        match self {
            Self::Core => "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
            Self::Extended => "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-extended.zip",
            Self::Full => "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A zip (or a plain text file) holding `.yar` sources.
    Yara,
    /// Text, CSV or a zip of them, listing SHA-256 fingerprints. A custom list may also
    /// give SHA-1 certificate thumbprints.
    Hashes,
    /// abuse.ch's JSON list of signing-certificate thumbprints.
    Certificates,
}

/// Why a source that needs a key is not fetched without one. Not a failure: it is shown
/// as `needs key`.
const NEEDS_KEY: &str = "needs a free abuse.ch Auth-Key (put it in abusech.key)";

/// One known source. The catalogue is data: what is fetched is the caller's choice.
pub struct Feed {
    pub id: &'static str,
    pub name: &'static str,
    /// `{key}` stands for the abuse.ch key. The URL with the key in it is built just
    /// before the request and is never stored, shown or logged.
    pub url: &'static str,
    /// A form body: the request is then a POST with the key in an `Auth-Key` header.
    pub post: Option<&'static str>,
    pub kind: Kind,
    pub license: &'static str,
    /// Needs the free abuse.ch key, from `abusech.key` or the environment.
    pub needs_auth: bool,
    /// Off unless the user turns it on, for licensing or size reasons.
    pub opt_in: bool,
}

pub const CATALOGUE: &[Feed] = &[
    Feed {
        id: "neo23x0-yara",
        name: "Neo23x0 signature-base",
        url: "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip",
        post: None,
        kind: Kind::Yara,
        license: "See the signature-base repository license",
        needs_auth: false,
        opt_in: false,
    },
    Feed {
        id: "reversinglabs-yara",
        name: "ReversingLabs YARA rules",
        url: "https://github.com/reversinglabs/reversinglabs-yara-rules/archive/refs/heads/develop.zip",
        post: None,
        kind: Kind::Yara,
        license: "See the reversinglabs-yara-rules repository license",
        needs_auth: false,
        opt_in: false,
    },
    Feed {
        id: "elastic-protections",
        name: "Elastic protections artifacts",
        url: "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.zip",
        post: None,
        kind: Kind::Yara,
        license: "Elastic License 2.0: opt in only if you accept it",
        needs_auth: false,
        opt_in: true,
    },
    Feed {
        id: "abusech-malwarebazaar",
        name: "abuse.ch MalwareBazaar SHA-256",
        url: "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        post: None,
        kind: Kind::Hashes,
        license: "abuse.ch terms; a free Auth-Key is required",
        needs_auth: true,
        opt_in: false,
    },
    Feed {
        id: "abusech-threatfox",
        name: "abuse.ch ThreatFox",
        url: "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
        post: None,
        kind: Kind::Hashes,
        license: "abuse.ch terms; a free Auth-Key is required",
        needs_auth: true,
        opt_in: false,
    },
    // The CSV export of this list is only documented behind a login, so its address and
    // columns are unconfirmed. This is the documented API query for the same list
    // (https://bazaar.abuse.ch/api/), whose thumbprints are SHA-256.
    Feed {
        id: "abusech-cscb",
        name: "abuse.ch Code Signing Certificate Blocklist",
        url: "https://mb-api.abuse.ch/api/v1/",
        post: Some("query=get_cscb"),
        kind: Kind::Certificates,
        license: "abuse.ch terms; a free Auth-Key is required",
        needs_auth: true,
        opt_in: false,
    },
];

pub fn feed(id: &str) -> Option<&'static Feed> {
    CATALOGUE.iter().find(|feed| feed.id == id)
}

/// What the caller wants fetched. `enabled` holds feed ids from [`CATALOGUE`]; YARA Forge
/// always follows `profile`, as it did before there was a choice.
#[derive(Clone, Default)]
pub struct Options {
    pub profile: Profile,
    pub enabled: Vec<String>,
    pub custom_yara: Vec<String>,
    pub custom_hash: Vec<String>,
    /// The abuse.ch key, from `abusech.key` or `ABUSECH_AUTH_KEY`.
    pub auth_key: Option<String>,
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("profile", &self.profile)
            .field("enabled", &self.enabled)
            .field("custom_yara", &self.custom_yara.len())
            .field("custom_hash", &self.custom_hash.len())
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[key]"))
            .finish()
    }
}

/// One feed as the app shows it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedStatus {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub updated: Option<u64>,
    pub items: u64,
    pub skipped: u64,
    /// `current`, `updated`, `not modified`, `not downloaded`, `needs key`, `disabled` or
    /// `failed`.
    pub state: String,
    pub error: Option<String>,
}

/// What an update did, and what is in use after it.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub rules: u64,
    pub hashes: u64,
    pub certs: u64,
    pub skipped: u64,
    /// Whether the definitions in use were rebuilt.
    pub changed: bool,
    pub feeds: Vec<FeedStatus>,
    /// Which rules were left out by this update, and why.
    pub dropped: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    name: String,
    enabled: bool,
    /// A hash of the address the cached body came from: a custom URL may itself be secret.
    source: String,
    etag: Option<String>,
    modified: Option<String>,
    /// SHA-256 of the cached body.
    body: Option<String>,
    updated: Option<u64>,
    items: u64,
    skipped: u64,
    error: Option<String>,
    dropped: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    feeds: BTreeMap<String, Stored>,
    /// What the files in use were built from.
    built: String,
    /// When a source last answered.
    checked: u64,
    rules: u64,
    hashes: u64,
    certs: u64,
    skipped: u64,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn load_state(data_dir: &Path) -> State {
    fs::read(data_dir.join(STATE)).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default()
}

/// Writes beside the file and renames over it, so a reader never sees half of it.
fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension("tmp");
    let written = fs::File::create(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    written.map_err(|e| format!("{}: {e}", temp.display()))?;
    swap(&temp, path)
}

fn save_state(data_dir: &Path, state: &State) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    write_file(&data_dir.join(STATE), &text)
}

/// When a source last answered, so rules that did not need changing do not look stale.
pub(crate) fn last_checked(data_dir: &Path) -> u64 {
    load_state(data_dir).checked
}

fn line(id: &str, name: &str, enabled: bool, stored: Option<&Stored>, label: Option<&str>) -> FeedStatus {
    let stored = stored.cloned().unwrap_or_default();
    let error = stored.error.filter(|_| enabled);
    let state = if !enabled {
        "disabled"
    } else if error.as_deref() == Some(NEEDS_KEY) {
        "needs key"
    } else if error.is_some() {
        "failed"
    } else if let Some(label) = label {
        label
    } else if stored.updated.is_some() {
        "current"
    } else {
        "not downloaded"
    };
    FeedStatus {
        id: id.into(),
        name: name.into(),
        enabled,
        updated: stored.updated,
        items: stored.items,
        skipped: stored.skipped,
        state: state.into(),
        error,
    }
}

/// The per-feed status as the last update left it, custom addresses included, for the app
/// to show without one. Which feeds are enabled is what that update was told; see
/// [`status_with`].
pub fn status(data_dir: &Path) -> Vec<FeedStatus> {
    let state = load_state(data_dir);
    let forge = state.feeds.get("yara-forge");
    let mut out = vec![line("yara-forge", "YARA Forge", true, forge, None)];
    for feed in CATALOGUE {
        let stored = state.feeds.get(feed.id);
        out.push(line(feed.id, feed.name, stored.is_some_and(|s| s.enabled), stored, None));
    }
    for (id, stored) in state.feeds.iter().filter(|(id, _)| id.starts_with("custom-")) {
        out.push(line(id, &stored.name, stored.enabled, Some(stored), None));
    }
    out
}

/// The same, with the enabled feeds taken from the settings as they are now.
pub fn status_with(data_dir: &Path, options: &Options) -> Vec<FeedStatus> {
    let state = load_state(data_dir);
    let targets = targets(options);
    let mut out: Vec<FeedStatus> =
        targets.iter().map(|t| line(&t.id, &t.name, true, state.feeds.get(&t.id), None)).collect();
    for feed in CATALOGUE.iter().filter(|feed| !targets.iter().any(|t| t.id == feed.id)) {
        out.push(line(feed.id, feed.name, false, state.feeds.get(feed.id), None));
    }
    out
}

/// Tests talk to a server on this machine, which stands in for the network; released
/// builds have no such exception.
fn loopback(url: &str) -> bool {
    cfg!(test) && url.starts_with("http://127.0.0.1:")
}

fn acceptable(url: &str) -> bool {
    url.starts_with("https://") || loopback(url)
}

/// An address safe to show: no user name, no query, and no long token-like path segment.
fn shown(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let Some((scheme, rest)) = url.split_once("://") else { return "(not a URL)".into() };
    let mut segments = rest.split('/');
    let host = segments.next().unwrap_or_default().rsplit('@').next().unwrap_or_default();
    let mut out = format!("{scheme}://{host}");
    for segment in segments {
        let secret = segment.len() >= 20
            && segment.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && segment.bytes().any(|b| b.is_ascii_digit());
        out.push('/');
        out.push_str(if secret { "..." } else { segment });
    }
    out
}

/// Takes the key out of anything that is about to be kept or shown.
fn redact(text: &str, key: Option<&str>) -> String {
    match key {
        Some(key) if !key.is_empty() => text.replace(key, "[key]"),
        _ => text.to_owned(),
    }
}

/// A key goes into a URL path or a header, so only the characters a key is made of.
fn usable(key: &str) -> bool {
    (8..=256).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Blanks the key inside a downloaded body before it is cached, in case a server quotes
/// the address it was asked for.
fn scrub(body: &mut [u8], key: &str) {
    let key = key.as_bytes();
    let mut at = 0;
    while !key.is_empty() && at + key.len() <= body.len() {
        if body[at..].starts_with(key) {
            body[at..at + key.len()].fill(b'x');
            at += key.len();
        } else {
            at += 1;
        }
    }
}

struct Download {
    bytes: Vec<u8>,
    etag: Option<String>,
    modified: Option<String>,
}

enum Fetched {
    NotModified,
    Body(Download),
}

struct Request<'a> {
    url: &'a str,
    post: Option<&'a str>,
    /// Sent as `Auth-Key`, with a POST only.
    key: Option<&'a str>,
    etag: Option<&'a str>,
    modified: Option<&'a str>,
}

/// Where a redirect leads. Only absolute addresses and absolute paths are followed.
fn redirected(from: &str, to: &str) -> Option<String> {
    if to.contains("://") {
        return Some(to.into());
    }
    if !to.starts_with('/') || to.starts_with("//") {
        return None;
    }
    let host = from.find("://")? + 3;
    let end = from[host..].find('/').map_or(from.len(), |at| host + at);
    Some(format!("{}{to}", &from[..end]))
}

/// One conditional request with strict timeouts and a hard size cap. Redirects are
/// followed here, one at a time, so that none can leave HTTPS.
fn fetch(request: &Request, caps: Caps) -> Result<Fetched, String> {
    let mut url = request.url.to_owned();
    for hop in 0..=REDIRECTS {
        if !acceptable(&url) {
            return Err(if hop == 0 { "only HTTPS feeds are accepted" } else { "refused a redirect away from HTTPS" }.into());
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(!loopback(&url))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(WHOLE_TIMEOUT))
            .build()
            .into();
        let sent = match request.post {
            Some(body) => {
                let mut post = agent.post(&url).header("Content-Type", "application/x-www-form-urlencoded");
                if let Some(key) = request.key {
                    post = post.header("Auth-Key", key);
                }
                post.send(body)
            }
            None => {
                let mut get = agent.get(&url);
                if let Some(etag) = request.etag {
                    get = get.header("If-None-Match", etag);
                }
                if let Some(modified) = request.modified {
                    get = get.header("If-Modified-Since", modified);
                }
                get.call()
            }
        };
        // The error may quote the address.
        let response = sent.map_err(|e| e.to_string().replace(&url, &shown(&url)))?;
        let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        match response.status().as_u16() {
            304 => return Ok(Fetched::NotModified),
            301 | 302 | 303 | 307 | 308 => {
                // A POST carries the key in a header: it goes where it was sent, nowhere else.
                if request.post.is_some() {
                    return Err("the server redirected a request that carries the key".into());
                }
                url = header("location")
                    .and_then(|to| redirected(&url, &to))
                    .ok_or("the server sent a redirect that cannot be followed")?;
            }
            200 => {
                let (etag, modified) = (header("etag"), header("last-modified"));
                let bytes = response.into_body().with_config().limit(caps.download).read_to_vec().map_err(|e| match e {
                    ureq::Error::BodyExceedsLimit(_) => format!("the download is larger than {} bytes", caps.download),
                    other => format!("download: {other}"),
                })?;
                return Ok(Fetched::Body(Download { bytes, etag, modified }));
            }
            status @ (401 | 403) => return Err(format!("HTTP {status} (access refused)")),
            other => return Err(format!("HTTP {other}")),
        }
    }
    Err("too many redirects".into())
}

/// The files with one of these extensions in a zip, within strict limits. A body that is
/// not a zip is the one file itself (custom URLs may serve either).
fn unpack(bytes: &[u8], extensions: &[&str], caps: Caps) -> Result<Vec<(String, Vec<u8>)>, String> {
    if !bytes.starts_with(b"PK\x03\x04") {
        return Ok(vec![(String::new(), bytes.to_vec())]);
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("the archive cannot be read: {e}"))?;
    if zip.len() > caps.entries {
        return Err(format!("the archive has {} entries (limit {})", zip.len(), caps.entries));
    }
    let (mut files, mut total) = (Vec::new(), 0u64);
    for i in 0..zip.len() {
        let file = zip.by_index(i).map_err(|e| format!("the archive cannot be read: {e}"))?;
        let name = file.name().to_owned();
        let wanted = name.rsplit_once('.').is_some_and(|(_, e)| extensions.iter().any(|x| e.eq_ignore_ascii_case(x)));
        if file.is_dir() || !wanted {
            continue;
        }
        // The declared size can lie, so what is actually read is bounded too.
        let declared = file.size();
        let mut data = Vec::new();
        file.take(caps.entry + 1).read_to_end(&mut data).map_err(|e| format!("{name}: {e}"))?;
        if declared > caps.entry || data.len() as u64 > caps.entry {
            return Err(format!("{name} is larger than {} bytes", caps.entry));
        }
        total += data.len() as u64;
        if total > caps.unpacked {
            return Err(format!("the archive unpacks to more than {} bytes", caps.unpacked));
        }
        files.push((name, data));
    }
    Ok(files)
}

/// What one feed's body holds.
enum Content {
    Rules { files: Vec<(String, String)>, unreadable: Vec<String> },
    List(HashIndex),
}

/// Every `thumbprint` in abuse.ch's answer, wherever it sits.
fn thumbprints(value: &serde_json::Value, index: &mut HashIndex) {
    match value {
        serde_json::Value::Array(items) => items.iter().for_each(|item| thumbprints(item, index)),
        serde_json::Value::Object(map) => match map.get("thumbprint").and_then(|t| t.as_str()) {
            Some(thumbprint) => index.add_cert_text(thumbprint),
            None => map.values().for_each(|item| thumbprints(item, index)),
        },
        _ => {}
    }
}

/// Reads a body. One with nothing usable in it (an error page, say) is an error.
fn parse(target: &Target, bytes: &[u8], caps: Caps) -> Result<Content, String> {
    match target.kind {
        Kind::Yara => {
            let (mut files, mut unreadable, mut rules) = (Vec::new(), Vec::new(), 0);
            for (name, data) in unpack(bytes, &["yar", "yara"], caps)? {
                let name = if name.is_empty() { target.id.clone() } else { name };
                match String::from_utf8(data) {
                    Ok(text) => {
                        let text = text.strip_prefix('\u{feff}').map(str::to_owned).unwrap_or(text);
                        rules += definitions::declarations(&text).len();
                        files.push((name, text));
                    }
                    Err(_) => unreadable.push(format!("{name}: not UTF-8 text, left out")),
                }
            }
            if rules == 0 {
                return Err("there are no YARA rules in it".into());
            }
            Ok(Content::Rules { files, unreadable })
        }
        Kind::Hashes => {
            let mut index = HashIndex::default();
            for (_, data) in unpack(bytes, &["csv", "txt", "json"], caps)? {
                let text = String::from_utf8_lossy(&data);
                match target.id.as_str() {
                    "abusech-malwarebazaar" => index.add_sha256_csv(&text, None),
                    // Only the file fingerprints among the indicators.
                    "abusech-threatfox" => index.add_sha256_csv(&text, Some("sha256_hash")),
                    _ => index.add_list_text(&text),
                }
            }
            if index.is_empty() {
                return Err("there are no fingerprints in it".into());
            }
            Ok(Content::List(index))
        }
        Kind::Certificates => {
            let value: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| "the certificate list is not JSON".to_owned())?;
            match value.get("query_status").and_then(|s| s.as_str()) {
                Some("ok") | None => {}
                Some(other) => return Err(format!("abuse.ch answered `{other}`")),
            }
            let mut index = HashIndex::default();
            thumbprints(&value, &mut index);
            if index.is_empty() {
                return Err("there are no certificate thumbprints in it".into());
            }
            Ok(Content::List(index))
        }
    }
}

/// A harmless file the new definitions must say nothing about.
struct Fixture {
    path: String,
    bytes: Vec<u8>,
}

/// RADO itself, some of Windows, and ordinary scripts.
fn harmless_files() -> Vec<Fixture> {
    let script = |path: &str, text: &str| Fixture { path: path.into(), bytes: text.into() };
    let mut fixtures = vec![
        script("ordinary.ps1", "Get-ChildItem C:\\Windows | Select-Object Name\n"),
        script("ordinary.bat", "@echo off\r\ndir /b\r\necho done\r\n"),
        script("ordinary.js", "document.querySelectorAll('a').forEach(a => a.addEventListener('click', e => e.preventDefault()));\n"),
    ];
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        // The other RADO programs installed beside this one.
        let siblings = exe.parent().and_then(|dir| fs::read_dir(dir).ok()).into_iter().flatten().flatten();
        paths.extend(siblings.map(|entry| entry.path()).filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
            name.starts_with("rado") && (name.ends_with(".exe") || name.ends_with(".dll")) && *path != exe
        }));
        paths.push(exe);
    }
    let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
    for name in [
        r"System32\notepad.exe",
        r"System32\cmd.exe",
        r"System32\kernel32.dll",
        r"System32\WindowsPowerShell\v1.0\powershell.exe",
        "explorer.exe",
    ] {
        paths.push(windows.join(name));
    }
    for path in paths {
        if fs::metadata(&path).is_ok_and(|m| m.len() <= CANARY_LIMIT) {
            if let Ok(bytes) = fs::read(&path) {
                fixtures.push(Fixture { path: path.display().to_string(), bytes });
            }
        }
    }
    fixtures
}

/// Which rules match a harmless file: (namespace, rule, file).
fn canary_hits(rules: &Rules, fixtures: &[Fixture]) -> Result<Vec<(String, String, String)>, String> {
    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(CANARY_TIMEOUT);
    let mut hits: Vec<(String, String, String)> = Vec::new();
    for fixture in fixtures {
        definitions::set_globals(&mut scanner, &fixture.path);
        let results = scanner
            .scan(&fixture.bytes)
            .map_err(|e| format!("the harmless file {} could not be scanned: {e}", fixture.path))?;
        for rule in results.matching_rules().filter(|rule| !rule.is_private()) {
            let (namespace, name) = (rule.namespace(), rule.identifier());
            if !hits.iter().any(|(ns, n, _)| ns == namespace && n == name) {
                hits.push((namespace.into(), name.into(), fixture.path.clone()));
            }
        }
    }
    Ok(hits)
}

/// Cuts every declaration of `rule` out of one feed's files.
fn drop_rule(units: &mut [Unit], feed: &str, rule: &str) -> bool {
    let mut found = false;
    for unit in units.iter_mut().filter(|unit| unit.namespace == feed) {
        let spans: Vec<(usize, usize)> =
            definitions::declarations(&unit.source).iter().filter(|d| d.name == rule).map(|d| (d.start, d.end)).collect();
        for (start, end) in spans.into_iter().rev() {
            unit.source.replace_range(start..end, "");
            found = true;
        }
    }
    found
}

/// Compiles, and drops whichever rules flag a harmless file until none does. A rule that
/// cries wolf on these would cry wolf on the user's files.
fn compile_clean(
    mut units: Vec<Unit>,
    fixtures: &[Fixture],
    notes: &mut BTreeMap<String, Vec<String>>,
) -> Result<Compiled, String> {
    let mut removed = 0;
    for _ in 0..CANARY_ROUNDS {
        let compiled =
            definitions::compile_units(&units).map_err(|e| format!("the downloaded rules did not compile: {e}"))?;
        let hits = canary_hits(&compiled.rules, fixtures)?;
        let Some((_, first, file)) = hits.first() else { return Ok(compiled) };
        removed += hits.len();
        let refused = format!("the new rules flag a harmless file ({file}): {first}");
        if removed > CANARY_DROPS {
            return Err(format!("{refused}, and {} more", removed - 1));
        }
        for (namespace, rule, file) in &hits {
            let feed = namespace.split('/').next().unwrap_or_default();
            if !drop_rule(&mut units, feed, rule) {
                return Err(refused);
            }
            let name = file.rsplit(['\\', '/']).next().unwrap_or(file);
            notes.entry(feed.into()).or_default().push(format!("{rule}: flagged the harmless file {name}"));
        }
    }
    Err("the new rules still flag harmless files".into())
}

/// The built-in engines must still work after an update, whether or not a feed added
/// anything: EICAR is still recognised and RADO's own YARA trigger still fires.
fn self_check() -> Result<(), String> {
    let eicar = format!("{}{}", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    let hit = RULES
        .matching_patterns(eicar.as_bytes(), eicar.as_bytes())
        .into_iter()
        .any(|index| RULES.patterns[index].name == "EICAR-Test-File");
    if !hit {
        return Err("the built-in EICAR signature no longer matches".into());
    }
    // Assembled at run time: the trigger must not sit readable inside RADO itself.
    let trigger = ["function Invoke-", "Mimikatz"].concat();
    if definitions::built_in().matches("trigger.ps1", trigger.as_bytes()).is_empty() {
        return Err("the built-in YARA rules no longer recognise their test trigger".into());
    }
    Ok(())
}

/// Renames a staged file over the live one. Rust replaces the destination on Windows, so
/// a reader either sees the old file or the new one, never half of either.
fn swap(staged: &Path, live: &Path) -> Result<(), String> {
    fs::rename(staged, live).map_err(|e| format!("{}: {e}", live.display()))
}

#[derive(Clone)]
struct Target {
    id: String,
    name: String,
    url: String,
    post: Option<&'static str>,
    kind: Kind,
    auth: bool,
}

impl Target {
    fn source(&self) -> String {
        hex(&sha256(format!("{}\n{}", self.url, self.post.unwrap_or_default()).as_bytes()))
    }
}

fn targets(options: &Options) -> Vec<Target> {
    let mut out = vec![Target {
        id: "yara-forge".into(),
        name: format!("YARA Forge {}", options.profile.name()),
        url: options.profile.url().into(),
        post: None,
        kind: Kind::Yara,
        auth: false,
    }];
    for feed in CATALOGUE.iter().filter(|feed| options.enabled.iter().any(|id| id == feed.id)) {
        out.push(Target {
            id: feed.id.into(),
            name: feed.name.into(),
            url: feed.url.into(),
            post: feed.post,
            kind: feed.kind,
            auth: feed.needs_auth,
        });
    }
    let custom = [(&options.custom_yara, "yara", Kind::Yara), (&options.custom_hash, "hash", Kind::Hashes)];
    for (urls, word, kind) in custom {
        for url in urls {
            // Named after the address, so editing the list never mixes up two caches.
            let id = format!("custom-{word}-{}", hex(&sha256(url.as_bytes())[..6]));
            if !out.iter().any(|t| t.id == id) {
                out.push(Target { id, name: shown(url), url: url.clone(), post: None, kind, auth: false });
            }
        }
    }
    out
}

/// Downloads what is enabled, validates it, and swaps it in. When this fails, the files in
/// use stay as they were and only the recorded diagnostics change.
pub fn update(data_dir: &Path, options: &Options) -> Result<Outcome, String> {
    // The app and the scheduled refresh may ask at the same moment.
    static UPDATING: Mutex<()> = Mutex::new(());
    let _one = UPDATING.lock().unwrap_or_else(|e| e.into_inner());
    let key = options.auth_key.as_deref().map(str::trim).filter(|key| !key.is_empty());
    run(data_dir, &targets(options), key, CAPS, harmless_files)
}

fn cache_path(data_dir: &Path, id: &str, body: &str) -> PathBuf {
    data_dir.join(CACHE).join(format!("{id}-{}.body", body.get(..16).unwrap_or(body)))
}

fn cached(data_dir: &Path, id: &str, stored: &Stored) -> Option<Vec<u8>> {
    let body = stored.body.as_deref()?;
    let bytes = fs::read(cache_path(data_dir, id, body)).ok()?;
    (hex(&sha256(&bytes)) == body).then_some(bytes)
}

/// What asking one source came to.
#[derive(Default)]
struct Got {
    label: &'static str,
    error: Option<String>,
    /// A source answered, with a usable body or with "not modified".
    reached: bool,
    /// The newest usable body, downloaded or cached, and its hash.
    bytes: Option<Vec<u8>>,
    sha: Option<String>,
    /// Set when `bytes` came from this download, with its validators.
    fresh: Option<(Option<String>, Option<String>)>,
    content: Option<Content>,
}

fn ask(data_dir: &Path, target: &Target, before: &Stored, key: Option<&str>, caps: Caps) -> Got {
    let mut got = Got { label: "not modified", ..Got::default() };
    let held = cached(data_dir, &target.id, before);
    // Only ask "has it changed?" about a copy that is really there.
    let conditional = held.is_some() && before.source == target.source();
    let answer = match key.filter(|_| target.auth) {
        None if target.auth => Err(NEEDS_KEY.into()),
        Some(key) if !usable(key) => Err("the abuse.ch Auth-Key has characters a key cannot have".into()),
        key => {
            let url = key.map_or_else(|| target.url.clone(), |key| target.url.replace("{key}", key));
            let request = Request {
                url: &url,
                post: target.post,
                key: key.filter(|_| target.post.is_some()),
                etag: before.etag.as_deref().filter(|_| conditional),
                modified: before.modified.as_deref().filter(|_| conditional),
            };
            fetch(&request, caps)
        }
    };
    match answer {
        Ok(Fetched::NotModified) if conditional => got.reached = true,
        Ok(Fetched::NotModified) => got.error = Some("the server said \"not modified\" to a full request".into()),
        Ok(Fetched::Body(mut download)) => {
            if let Some(key) = key.filter(|_| target.auth) {
                scrub(&mut download.bytes, key);
            }
            match parse(target, &download.bytes, caps) {
                Ok(content) => {
                    let sha = hex(&sha256(&download.bytes));
                    got.label = if before.body.as_ref() == Some(&sha) { "not modified" } else { "updated" };
                    got.reached = true;
                    got.content = Some(content);
                    got.sha = Some(sha);
                    got.fresh = Some((download.etag, download.modified));
                    got.bytes = Some(download.bytes);
                }
                Err(e) => got.error = Some(e),
            }
        }
        Err(e) => got.error = Some(e),
    }
    if got.fresh.is_none() {
        if let Some(bytes) = held {
            got.sha = before.body.clone();
            got.bytes = Some(bytes);
        }
    }
    got.error = got.error.map(|e| redact(&e, key));
    got
}

/// Writes the failure into the state, leaving the caches and the files in use alone.
fn record_failure(data_dir: &Path, state: &mut State, targets: &[Target], got: &[Got], reason: &str) {
    for (target, got) in targets.iter().zip(got) {
        let stored = state.feeds.entry(target.id.clone()).or_default();
        stored.name = target.name.clone();
        stored.enabled = true;
        stored.error = got.error.clone().or_else(|| Some(reason.to_owned()));
    }
    let _ = save_state(data_dir, state);
}

fn why(targets: &[Target], got: &[Got], which: impl Fn(&Target, &Got) -> bool) -> String {
    let lines: Vec<String> = targets
        .iter()
        .zip(got)
        .filter(|(target, got)| which(target, got))
        .map(|(target, got)| format!("{}: {}", target.name, got.error.as_deref().unwrap_or("unavailable")))
        .collect();
    lines.join("; ")
}

fn run(
    data_dir: &Path,
    targets: &[Target],
    key: Option<&str>,
    caps: Caps,
    fixtures: impl FnOnce() -> Vec<Fixture>,
) -> Result<Outcome, String> {
    let mut state = load_state(data_dir);
    let mut got: Vec<Got> = targets
        .iter()
        .map(|target| ask(data_dir, target, &state.feeds.get(&target.id).cloned().unwrap_or_default(), key, caps))
        .collect();
    let definitions_file = data_dir.join(definitions::FILE);

    // Nothing downloaded and nothing confirmed unchanged: that is not a finished update.
    if !got.iter().any(|got| got.reached) {
        let reason = format!("no feed could be reached ({})", why(targets, &got, |_, _| true));
        record_failure(data_dir, &mut state, targets, &got, &reason);
        return Err(reason);
    }
    // A source that contributed before, cannot be read now and has no kept copy would
    // take its rules with it.
    let lost = why(targets, &got, |target, got| {
        let contributed = state.feeds.get(&target.id).is_some_and(|s| s.items > 0)
            || (target.id == "yara-forge" && definitions_file.is_file());
        got.bytes.is_none() && contributed
    });
    if !lost.is_empty() {
        let reason = format!("no earlier copy to fall back on, so the current definitions are kept ({lost})");
        record_failure(data_dir, &mut state, targets, &got, &reason);
        return Err(reason);
    }

    // What the files in use should be made of. Unchanged inputs mean nothing to rebuild.
    let built = targets.iter().zip(&got).fold(env!("CARGO_PKG_VERSION").to_owned(), |mut all, (target, got)| {
        let _ = write!(all, "|{}={}", target.id, got.sha.as_deref().unwrap_or("-"));
        all
    });
    let changed = built != state.built
        || (state.rules > 0 && !definitions_file.is_file())
        || HashIndex::load(&data_dir.join(INDEX)).is_none();

    let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut dropped = Vec::new();
    let mut rebuilt = None;
    if changed {
        match build(targets, &mut got, caps, fixtures, &mut notes, &mut dropped) {
            Ok(built) => rebuilt = Some(built),
            Err(e) => {
                let e = redact(&e, key);
                record_failure(data_dir, &mut state, targets, &got, &e);
                return Err(e);
            }
        }
    }

    // Kept copies first, under names that include their hash, so the old state still
    // points at the old files if anything below fails.
    fs::create_dir_all(data_dir.join(CACHE)).map_err(|e| e.to_string())?;
    for (target, got) in targets.iter().zip(got.iter_mut()) {
        if let (Some(_), Some(bytes), Some(sha)) = (&got.fresh, &got.bytes, &got.sha) {
            if let Err(e) = write_file(&cache_path(data_dir, &target.id, sha), bytes) {
                got.fresh = None;
                dropped.push(format!("{}: the download could not be kept: {e}", target.name));
            }
        }
    }

    if let Some(rebuilt) = &rebuilt {
        let staged_index = data_dir.join("ioc-index.staging");
        rebuilt.index.write(&staged_index).map_err(|e| e.to_string())?;
        if let Some(serialized) = &rebuilt.rules {
            write_file(&definitions_file, serialized)?;
        }
        swap(&staged_index, &data_dir.join(INDEX))?;
        let (hashes, certs) = rebuilt.index.counts();
        (state.rules, state.skipped) = (rebuilt.kept, rebuilt.skipped);
        (state.hashes, state.certs) = (hashes as u64, certs as u64);
        state.built = built;
    }

    let checked = now();
    for (target, got) in targets.iter().zip(&got) {
        let stored = state.feeds.entry(target.id.clone()).or_default();
        stored.name = target.name.clone();
        stored.enabled = true;
        stored.error = got.error.clone();
        if let Some((etag, modified)) = &got.fresh {
            stored.source = target.source();
            stored.etag = etag.clone();
            stored.modified = modified.clone();
            stored.body = got.sha.clone();
        }
        if got.reached {
            stored.updated = Some(checked);
        }
        if let Some(rebuilt) = &rebuilt {
            (stored.items, stored.skipped) = rebuilt.per_feed.get(&target.id).copied().unwrap_or_default();
            stored.dropped = notes.remove(&target.id).unwrap_or_default();
            dropped.extend(stored.dropped.iter().map(|note| format!("{}: {note}", target.name)));
            stored.dropped.truncate(NOTES);
        }
    }
    // A feed that was turned off keeps nothing, and a removed custom address is forgotten.
    state.feeds.retain(|id, stored| {
        let kept = targets.iter().any(|t| &t.id == id);
        if !kept {
            *stored = Stored { name: std::mem::take(&mut stored.name), ..Stored::default() };
        }
        kept || feed(id).is_some()
    });
    state.checked = checked;
    save_state(data_dir, &state)?;

    let wanted: Vec<PathBuf> =
        state.feeds.iter().filter_map(|(id, s)| s.body.as_deref().map(|body| cache_path(data_dir, id, body))).collect();
    for file in fs::read_dir(data_dir.join(CACHE)).into_iter().flatten().flatten() {
        if !wanted.contains(&file.path()) {
            let _ = fs::remove_file(file.path());
        }
    }

    Ok(Outcome {
        rules: state.rules,
        hashes: state.hashes,
        certs: state.certs,
        skipped: state.skipped,
        changed,
        feeds: targets
            .iter()
            .zip(&got)
            .map(|(t, got)| line(&t.id, &t.name, true, state.feeds.get(&t.id), Some(got.label)))
            .collect(),
        dropped,
    })
}

/// New definitions, checked and not yet written.
struct Built {
    rules: Option<Vec<u8>>,
    index: HashIndex,
    kept: u64,
    skipped: u64,
    /// Items and left-out rules by feed.
    per_feed: BTreeMap<String, (u64, u64)>,
}

/// Everything that could make an update wrong happens here, before any live file is
/// touched.
fn build(
    targets: &[Target],
    got: &mut [Got],
    caps: Caps,
    fixtures: impl FnOnce() -> Vec<Fixture>,
    notes: &mut BTreeMap<String, Vec<String>>,
    dropped: &mut Vec<String>,
) -> Result<Built, String> {
    self_check()?;
    let mut units = Vec::new();
    let mut index = HashIndex::default();
    let mut per_feed: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut declared: BTreeMap<String, u64> = BTreeMap::new();
    for (target, got) in targets.iter().zip(got) {
        let content = match (got.content.take(), &got.bytes) {
            (Some(content), _) => content,
            (None, Some(bytes)) => {
                parse(target, bytes, caps).map_err(|e| format!("the kept copy of {}: {e}", target.name))?
            }
            (None, None) => continue,
        };
        match content {
            Content::Rules { files, unreadable } => {
                notes.entry(target.id.clone()).or_default().extend(unreadable);
                for (name, source) in files {
                    *declared.entry(target.id.clone()).or_default() += definitions::declarations(&source).len() as u64;
                    units.push(Unit { namespace: target.id.clone(), name, source });
                }
            }
            Content::List(list) => {
                let (hashes, certs) = list.counts();
                per_feed.insert(target.id.clone(), ((hashes + certs) as u64, 0));
                index.merge(&list);
            }
        }
    }
    index.finish();

    let fixtures = fixtures();
    for fixture in &fixtures {
        if index.remove_sha256(&sha256(&fixture.bytes)) {
            dropped.push(format!("a list named the harmless file {}, which was taken out", fixture.path));
        }
    }

    let (mut rules, mut kept, mut skipped) = (None, 0, 0);
    if !units.is_empty() {
        let compiled = compile_clean(units, &fixtures, notes)?;
        for rule in compiled.rules.iter() {
            let feed = rule.namespace().split('/').next().unwrap_or_default().to_owned();
            per_feed.entry(feed).or_default().0 += 1;
        }
        for (feed, declared) in &declared {
            let counts = per_feed.entry(feed.clone()).or_default();
            counts.1 = declared.saturating_sub(counts.0);
            skipped += counts.1;
        }
        kept = compiled.kept as u64;
        if let Some(first) = compiled.errors.first() {
            dropped.push(format!("some rules did not compile, for instance: {first}"));
        }
        rules = Some(compiled.rules.serialize().map_err(|e| format!("the rules could not be stored: {e}"))?);
    }
    Ok(Built { rules, index, kept, skipped, per_feed })
}

#[cfg(test)]
#[path = "feeds_tests.rs"]
mod tests;
