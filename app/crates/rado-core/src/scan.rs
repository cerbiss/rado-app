//! Checking files and folders. Several engines look at each file; their findings are
//! merged into one verdict.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rayon::iter::{ParallelBridge, ParallelIterator};
use serde::Serialize;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::definitions::{self, Definitions};
use crate::ioc::HashIndex;
use crate::protected::is_protected;
use crate::rules::RULES;
use crate::script::{self, Level, Reason};
use crate::{ai, archive, cmdline, deobfuscate, lnk, office, pdf, pe, polyglot, provenance};

const MAX_FILE: u64 = 200 * 1024 * 1024;
const MAX_CONTENT: u64 = 64 * 1024 * 1024;
const MAX_ENGINE: usize = 32 * 1024 * 1024;
const MAX_PATTERN: usize = 8 * 1024 * 1024;

/// Files that get read even though the older rule lists do not name them.
const ALSO_READ: [&str; 28] = [
    "lnk", "zip", "jar", "docx", "docm", "xlsm", "pptm", "chm", "cpl", "inf", "url", "xll", "one", "svg", "asp", "aspx",
    "jsp", "au3", "ahk", "vba", "reg", "iso", "img", "cab", "gz", "tgz", "tar", "pdf",
];
/// Extensions a program has no business wearing.
const HARMLESS: [&str; 12] = ["jpg", "jpeg", "png", "gif", "bmp", "pdf", "txt", "mp3", "mp4", "avi", "doc", "csv"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    // Ordered by how much a name from this engine says.
    Behaviour,
    Heuristic,
    Rules,
    Yara,
    Antivirus,
    Signature,
}

#[derive(Debug, Clone, Serialize)]
pub struct Detection {
    pub path: PathBuf,
    pub name: String,
    pub level: Level,
    pub engines: Vec<Engine>,
    pub reasons: Vec<Reason>,
    /// In a Windows system folder: reported, never moved.
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scanned: usize,
    pub elapsed_ms: u128,
    pub stopped: bool,
    pub detections: Vec<Detection>,
}

/// What a full file check concluded. Only `Clean` may be remembered by a verdict cache:
/// `Skipped` means the file was never really judged, and it may be judged differently
/// after a rename or a settings change.
#[derive(Debug)]
pub enum Checked {
    Clean,
    Malicious(Detection),
    Skipped,
}

struct Signal {
    level: Level,
    engine: Engine,
    name: String,
    reasons: Vec<Reason>,
    /// A named technique, not a guess: local triage may not talk it down.
    firm: bool,
}

#[derive(Default)]
struct Signals(Vec<Signal>);

fn reason(points: u32, fr: &str, en: &str) -> Reason {
    Reason { points, fr: fr.into(), en: en.into() }
}

impl Signals {
    fn add(&mut self, level: Level, engine: Engine, name: &str, reasons: Vec<Reason>) {
        self.0.push(Signal { level, engine, name: name.to_owned(), reasons, firm: false });
    }

    /// Every attack technique the text shows.
    fn techniques(&mut self, ext: &str, text: &str) {
        for t in RULES.techniques.iter().filter(|t| t.applies(ext, text)) {
            let (level, points) = if t.severe { (Level::Severe, 12) } else { (Level::Likely, 6) };
            let why = Reason { points, fr: t.fr.clone(), en: t.en.clone() };
            self.0.push(Signal { level, engine: Engine::Rules, name: t.name.clone(), reasons: vec![why], firm: true });
        }
    }

    fn firm(&self) -> bool {
        self.0.iter().any(|s| s.firm)
    }

    fn verdict(self, path: &Path, report_from: Level) -> Option<Detection> {
        // Weak signals alone are not worth an alarm.
        let level = self.0.iter().map(|s| s.level).max_by_key(|l| *l as u8)?;
        if (level as u8) < report_from as u8 {
            return None;
        }
        let best = self.0.iter().max_by_key(|s| (s.level as u8, s.engine))?;
        let name = best.name.clone();
        let mut engines: Vec<Engine> = self.0.iter().map(|s| s.engine).collect();
        engines.sort_unstable();
        engines.dedup();
        let mut reasons: Vec<Reason> = Vec::new();
        for r in self.0.into_iter().flat_map(|s| s.reasons) {
            if !reasons.iter().any(|seen| seen.fr == r.fr) {
                reasons.push(r);
            }
        }
        reasons.sort_by_key(|r| std::cmp::Reverse(r.points));
        Some(Detection { path: path.to_owned(), name, level, engines, reasons, protected: is_protected(path) })
    }
}

pub fn sha256_hex(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0xf)] as char);
    }
    out
}

fn extension(name: &str) -> String {
    let file = name.rsplit(['\\', '/']).next().unwrap_or(name);
    file.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default()
}

fn in_startup(path: &str) -> bool {
    path.to_lowercase().replace('/', "\\").contains("\\start menu\\programs\\startup\\")
}

fn relevant(ext: &str) -> bool {
    let x = &RULES.extensions;
    x.pattern.contains(ext) || x.hash.contains(ext) || ALSO_READ.contains(&ext)
}

/// Programs, archives and shebang scripts are recognised whatever they are called.
fn telling_start(path: &Path) -> bool {
    let mut start = [0u8; 4];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut start)).is_ok()
        && (start.starts_with(b"MZ") || start.starts_with(b"PK\x03\x04") || start.starts_with(b"#!"))
}

/// The file's bytes, but only when they are worth judging: a relevant type is read in
/// full, anything else only when it opens like a program, archive or shebang script.
/// One open and one read, where the old path opened the file twice.
fn read_wanted(path: &Path, ext: &str, size: u64) -> Option<Vec<u8>> {
    if relevant(ext) {
        return fs::read(path).ok();
    }
    let mut file = fs::File::open(path).ok()?;
    let mut head = [0u8; 4];
    let read = file.read(&mut head).ok()?;
    let magic = read >= 2
        && (head[..read].starts_with(b"MZ") || head[..read].starts_with(b"PK\x03\x04") || head[..read].starts_with(b"#!"));
    if !magic {
        return None;
    }
    let mut data = Vec::with_capacity(size.min(MAX_CONTENT) as usize);
    data.extend_from_slice(&head[..read]);
    file.read_to_end(&mut data).ok()?;
    Some(data)
}

/// Extensions whose content is a document container worth opening statically.
fn is_document_container(ext: &str) -> bool {
    ["doc", "docx", "docm", "dotm", "xls", "xlsx", "xlsm", "xltm", "ppt", "pptx", "pptm", "one", "msi", "msp"].contains(&ext)
}

/// Files that are really a shortcut or a shell instruction file.
fn is_shortcut(ext: &str) -> bool {
    ["lnk", "url", "scf", "library-ms", "searchconnector-ms"].contains(&ext)
}

/// JavaScript runs commands only through the Windows script host or Node, and a web page only
/// by also using VBScript, an HTA, or by putting a command on the clipboard for the visitor to
/// paste. Code that does none of this is a site's or an extension's own, where command rules
/// read nonsense into it.
fn web_only(ext: &str, text: &str) -> bool {
    const HOST: [&str; 7] = [
        "activexobject",
        "wscript",
        "shell.application",
        "child_process",
        "getobject(",
        "process.env.appdata",
        "process.env.localappdata",
    ];
    const PAGE_ONLY: [&str; 3] = ["vbscript", "<hta:", "clipboard"];
    let page = matches!(ext, "html" | "htm");
    (page || matches!(ext, "js" | "jse")) && {
        let low = text.to_ascii_lowercase();
        !HOST.iter().any(|mark| low.contains(mark)) && !(page && PAGE_ONLY.iter().any(|mark| low.contains(mark)))
    }
}

/// A level from the summed points of several reasons.
fn level_for(points: u32) -> Level {
    if points >= 8 {
        Level::Severe
    } else if points >= 4 {
        Level::Likely
    } else {
        Level::Watch
    }
}

/// Tricks played with the file name itself.
fn judge_name(path: &Path, out: &mut Signals) {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let parts: Vec<&str> = name.split('.').collect();
    let x = &RULES.extensions;
    // Windows names its list of recent files "name.ext.lnk": that is no disguise.
    let recent = name.ends_with(".lnk") && path.to_string_lossy().to_lowercase().contains(r"\windows\recent\");
    if !recent && matches!(parts[..], [_, .., doc, exe] if x.document.contains(doc) && x.exec.contains(exe)) {
        let why = reason(8, "Double extension : un programme déguisé en document", "Double extension: a program disguised as a document");
        out.add(Level::Likely, Engine::Heuristic, "Heuristic.DoubleExtension", vec![why]);
    }
    // Right-to-left override makes "exe.pdf" read as "fdp.exe".
    if name.contains('\u{202e}') {
        let why = reason(12, "Nom inversé par un caractère invisible pour cacher le vrai type", "A hidden character reverses the name to disguise the real type");
        out.add(Level::Severe, Engine::Heuristic, "Heuristic.RightToLeftName", vec![why]);
    }
}

/// How far the engine goes, and how sure it must be before it says anything.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_file: u64,
    pub archive_depth: u8,
    pub archive_entries: usize,
    pub archive_unpacked: u64,
    /// The weakest level worth reporting.
    pub report_from: Level,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_file: MAX_FILE, archive_depth: 2, archive_entries: 2000, archive_unpacked: 256 << 20, report_from: Level::Likely }
    }
}

pub struct Scanner {
    limits: Limits,
    signatures: HashMap<String, String>,
    /// Compiled online blocklist: SHA-256 of files, SHA-1 of signer certificates.
    hashes: Option<Arc<HashIndex>>,
    /// Folders to leave out: the quarantine and the user's exclusions.
    skip: Vec<PathBuf>,
    definitions: Option<Arc<Definitions>>,
    /// Ask the Windows antivirus engine too.
    antivirus: bool,
}

impl Scanner {
    /// Built-in signatures plus the user's `signatures.txt` (`sha256;ThreatName` per line).
    pub fn new(data_dir: &Path) -> Self {
        let mut signatures = RULES.signatures.clone();
        if let Ok(text) = fs::read_to_string(data_dir.join("signatures.txt")) {
            for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
                if let Some((hash, name)) = line.split_once(';') {
                    let hash = hash.trim().to_lowercase();
                    if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                        let name = name.trim();
                        signatures.insert(hash, if name.is_empty() { "Unknown.Malware".into() } else { name.into() });
                    }
                }
            }
        }
        let mut skip = vec![data_dir.join("quarantine")];
        // RADO carries the very text it looks for, so it would convict its own program.
        skip.extend(std::env::current_exe().ok());
        // A developer's own builds carry it too. Release builds make no such exception.
        #[cfg(debug_assertions)]
        skip.extend(Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).map(|app| app.join("target")));
        let hashes = HashIndex::load(&data_dir.join(crate::feeds::INDEX)).map(Arc::new);
        Self { limits: Limits::default(), signatures, hashes, skip, definitions: None, antivirus: true }
    }

    pub fn with_definitions(mut self, definitions: Option<Arc<Definitions>>) -> Self {
        self.definitions = definitions;
        self
    }

    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    pub fn excluding(mut self, folders: &[PathBuf]) -> Self {
        self.skip.extend_from_slice(folders);
        self
    }

    /// For measuring RADO's own engines without the Windows one.
    pub fn without_antivirus(mut self) -> Self {
        self.antivirus = false;
        self
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// The downloaded rules this engine was built with, if they could be loaded.
    pub fn definitions(&self) -> Option<&Definitions> {
        self.definitions.as_deref()
    }

    /// How many file fingerprints and certificate thumbprints its blocklist holds.
    pub fn blocklist_counts(&self) -> (usize, usize) {
        self.hashes.as_ref().map(|index| index.counts()).unwrap_or_default()
    }

    fn skipped(&self, path: &Path) -> bool {
        self.skip.iter().any(|s| path.starts_with(s))
    }

    /// Reads one file and says what is wrong with it, if anything.
    pub fn check_file(&self, path: &Path) -> Option<Detection> {
        match self.check_file_checked(path) {
            Checked::Malicious(found) => Some(found),
            Checked::Clean | Checked::Skipped => None,
        }
    }

    /// The full answer, including whether the file was really judged. Callers that
    /// remember verdicts must only remember [`Checked::Clean`]: a skipped file may be
    /// judged differently after a rename or a settings change.
    pub fn check_file_checked(&self, path: &Path) -> Checked {
        if self.skipped(path) {
            return Checked::Skipped;
        }
        let Some(size) = fs::metadata(path).ok().map(|m| m.len()) else { return Checked::Skipped };
        if size == 0 {
            return Checked::Clean;
        }
        if size > self.limits.max_file {
            return Checked::Skipped;
        }
        let label = path.to_string_lossy();
        let ext = extension(&label);
        let mut signals = Signals::default();
        // In Windows' own folders only facts count, not guesses.
        let guess = !is_protected(path);
        if guess {
            judge_name(path, &mut signals);
        }

        // Where the file came from. A download amplifies what is found; alone it is no alarm.
        let origin = if guess { provenance::read(path) } else { None };
        let zone_internet = origin.as_ref().is_some_and(|p| matches!(p.zone, Some(3 | 4)));
        if zone_internet && RULES.extensions.pe.contains(&ext) && !crate::trust_check(path) {
            signals.add(
                Level::Watch,
                Engine::Heuristic,
                "Provenance.MotW",
                vec![reason(2, "Téléchargé depuis Internet (marque du web)", "Downloaded from the Internet (Mark-of-the-Web)")],
            );
        }
        if guess {
            // Hidden data streams attached to a file that should have none.
            let streams = provenance::hidden_payloads(path);
            if !streams.is_empty() {
                signals.add(Level::Likely, Engine::Heuristic, "Provenance.HiddenStream", streams);
            }
        }

        let mut observed = ai::Signals { zone_internet, suspicious_path: ai::in_suspicious_folder(path), ..Default::default() };
        let mut judged = false;

        if size <= MAX_CONTENT {
            if let Some(data) = read_wanted(path, &ext, size) {
                judged = true;
                // One read, one hash, one normalisation, one PE parse for the whole file.
                let digest: [u8; 32] = Sha256::digest(&data).into();
                let norm = script::normalize(&data, &ext);
                let signed = data.starts_with(b"MZ") && crate::trust_check_data(path, digest);
                // The certificate blocklist names signing certificates that are known bad.
                if signed {
                    if let Some(index) = &self.hashes {
                        if index.counts().1 > 0 {
                            if let Some(thumbprint) = crate::trust::signer_thumbprint(path, Some(digest)) {
                                if index.contains_cert(&thumbprint.sha1) || index.contains_cert_sha256(&thumbprint.sha256) {
                                    let why = reason(
                                        12,
                                        "Le certificat de signature figure sur la liste des certificats malveillants",
                                        "The signing certificate is on the malicious certificate blocklist",
                                    );
                                    signals.add(Level::Severe, Engine::Signature, "CSCB.Malicious.Signer", vec![why]);
                                }
                            }
                        }
                    }
                }
                let pe_report = if data.starts_with(b"MZ") { pe::inspect(&data) } else { None };
                if guess && HARMLESS.contains(&ext.as_str()) && data.starts_with(b"MZ") && data.len() > 256 && pe_report.is_some() {
                    let why = reason(12, "Un programme qui se fait passer pour un document ou une image", "A program pretending to be a document or picture");
                    signals.add(Level::Severe, Engine::Heuristic, "Heuristic.DisguisedProgram", vec![why]);
                }
                self.content(
                    &label,
                    &ext,
                    &data,
                    &norm,
                    Some(digest),
                    signed,
                    pe_report.as_ref(),
                    Some(path),
                    guess,
                    0,
                    &mut signals,
                );
                observed = self.observed(&label, &ext, &data, &norm, signed, pe_report.as_ref(), observed);
            }
        } else if RULES.extensions.hash.contains(&ext) {
            judged = true;
            if let Some(name) = sha256_hex(path).ok().and_then(|h| self.signatures.get(&h)) {
                signals.add(Level::Severe, Engine::Signature, name, vec![reason(12, "Empreinte connue", "Known fingerprint")]);
            }
        }

        // A downloaded program that arrived with a suspicious DLL beside it.
        if guess && zone_internet && ext == "exe" {
            for dll in pe::neighbour_dlls(path).into_iter().filter(|d| d.score >= 6) {
                let name = dll.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let why = reason(
                    8,
                    &format!("DLL suspecte placée à côté du programme : {name}"),
                    &format!("Suspicious DLL placed next to the program: {name}"),
                );
                signals.add(Level::Likely, Engine::Heuristic, "Suspicious.PE.SideLoad", vec![why]);
            }
        }

        let firm = signals.firm();
        let mut detection = signals.verdict(path, self.limits.report_from);
        if let Some(found) = &mut detection {
            if !self.final_verdict(found, &observed) && !firm {
                detection = None;
            }
        }
        match detection {
            Some(found) => Checked::Malicious(found),
            None if judged => Checked::Clean,
            None => Checked::Skipped,
        }
    }

    /// Judges text or bytes that are not a file on disk, as a file of that name would be.
    /// Nothing about where it came from is known, so only the content speaks.
    pub fn check_data(&self, name: &str, data: &[u8]) -> Option<Detection> {
        if data.is_empty() || data.len() as u64 > MAX_CONTENT {
            return None;
        }
        let path = Path::new(name);
        let ext = extension(name);
        let mut signals = Signals::default();
        judge_name(path, &mut signals);
        let digest: [u8; 32] = Sha256::digest(data).into();
        let norm = script::normalize(data, &ext);
        let pe_report = if data.starts_with(b"MZ") { pe::inspect(data) } else { None };
        self.content(name, &ext, data, &norm, Some(digest), false, pe_report.as_ref(), None, true, 0, &mut signals);
        let observed = self.observed(name, &ext, data, &norm, false, pe_report.as_ref(), ai::Signals::default());
        let firm = signals.firm();
        signals.verdict(path, self.limits.report_from).and_then(|mut found| (self.final_verdict(&mut found, &observed) || firm).then_some(found))
    }

    /// What the static engines saw, gathered for the local triage layer.
    #[allow(clippy::too_many_arguments)]
    fn observed(
        &self,
        label: &str,
        ext: &str,
        data: &[u8],
        norm: &[u8],
        signed: bool,
        pe_report: Option<&pe::Report>,
        mut signals: ai::Signals,
    ) -> ai::Signals {
        let program = data.starts_with(b"MZ");
        signals.signed_trusted = program && signed;
        signals.unsigned_pe = program && !signed;
        signals.entropy = Some(deobfuscate::entropy(data));
        signals.minified_bundle = matches!(ext, "js" | "jse") && !deobfuscate::looks_random(&String::from_utf8_lossy(data));
        signals.lnk_suspicious = is_shortcut(ext) && !lnk::analyze(label, data).is_empty();
        signals.pe_anomalies = pe_report.map_or(0, |r| r.reasons.len() as u32);
        let dotnet = pe_report.and_then(|r| r.dotnet.as_ref());
        signals.clr_anomalies = dotnet.map_or(0, |d| (d.dll_imports.len() + d.assembly_loads.len() + d.obfuscators.len()) as u32);
        signals.script_score = if RULES.extensions.script.contains(ext) {
            script::explain_normalized(data, norm, ext, in_startup(label)).score
        } else {
            0
        };
        signals
    }

    /// The last word from local triage: it may cool a soft guess, and it explains the rest.
    /// It never overrides a signature, the Windows engine or a severe verdict.
    fn final_verdict(&self, found: &mut Detection, observed: &ai::Signals) -> bool {
        let hard = ai::HardSignals {
            signature_hit: found.engines.contains(&Engine::Signature),
            amsi_hit: found.engines.contains(&Engine::Antivirus),
            severe: found.level == Level::Severe,
        };
        let verdict = ai::apply_guard(&ai::triage(observed), hard);
        let soft = found.engines.iter().all(|e| matches!(e, Engine::Behaviour | Engine::Heuristic | Engine::Rules));
        // A name alone is not something the triage layer can clear: it needs content evidence.
        let content_evidence = observed.script_score > 0 || observed.pe_anomalies > 0 || observed.clr_anomalies > 0;
        // Only a guess, with nothing hard behind it, can be talked down.
        if verdict.verdict == ai::VerdictKind::Benign
            && verdict.confidence >= 0.7
            && soft
            && found.level == Level::Likely
            && !hard.any()
            && observed.entropy.is_some()
            && content_evidence
        {
            return false;
        }
        // On a severe finding triage has no say, so a line saying so would only be noise.
        if verdict.verdict != ai::VerdictKind::Benign && found.level != Level::Severe {
            if let Some(factor) = verdict.factors.first() {
                found.reasons.push(Reason { points: 0, fr: format!("IA locale : {}", factor.fr), en: format!("Local AI: {}", factor.en) });
            }
        }
        true
    }

    /// The engines that work on bytes: fingerprint, community rules, Windows' antivirus.
    fn engines(&self, label: &str, data: &[u8], digest: Option<&[u8; 32]>, out: &mut Signals) {
        let digest = digest.copied().unwrap_or_else(|| Sha256::digest(data).into());
        if let Some(name) = self.signatures.get(&hex(&digest)) {
            out.add(Level::Severe, Engine::Signature, name, vec![reason(12, "Empreinte connue", "Known fingerprint")]);
        }
        // A sorted array, so this is a binary search, not a heap of strings.
        if self.hashes.as_ref().is_some_and(|index| index.contains_sha256(&digest)) {
            out.add(
                Level::Severe,
                Engine::Signature,
                "IOC.KnownMalware",
                vec![reason(12, "Empreinte signalée par une liste de menaces", "Fingerprint listed by a threat feed")],
            );
        }
        if data.len() > MAX_ENGINE {
            return;
        }
        let own = definitions::built_in().matches(label, data).into_iter().map(|hit| (hit, "RADO", "RADO"));
        let community = self.definitions.iter().flat_map(|d| d.matches(label, data).into_iter().take(6));
        for (hit, fr, en) in own.chain(community.map(|hit| (hit, "de la communauté", "Community"))) {
            let why = Reason {
                points: if hit.level == Level::Severe { 12 } else { 7 },
                fr: format!("Règle YARA {fr} : {}", hit.name),
                en: format!("{en} YARA rule: {}", hit.name),
            };
            out.add(hit.level, Engine::Yara, &hit.name, vec![why]);
        }
        if self.antivirus && crate::antivirus::scan(label, data) == Some(true) {
            let why = reason(12, "Détecté par le moteur antivirus de Windows", "Detected by the Windows antivirus engine");
            out.add(Level::Severe, Engine::Antivirus, "Windows.Antivirus.Detection", vec![why]);
        }
    }

    /// The YARA rules over memory: RADO's own and the downloaded ones, strong hits only.
    pub(crate) fn memory_hits(&self, data: &[u8]) -> Vec<definitions::Hit> {
        let own = definitions::built_in().matches("memory", data);
        let community = self.definitions.iter().flat_map(|d| d.matches("memory", data).into_iter().take(6));
        own.into_iter().chain(community).filter(|hit| hit.level as u8 >= Level::Likely as u8).collect()
    }

    /// The rules for scripts and text: known patterns and behaviour.
    fn text_rules(&self, label: &str, ext: &str, data: &[u8], norm: &[u8], out: &mut Signals) {
        // Pages that rebuild a payload in the browser. Not .js files: the bundled code of
        // ordinary sites and browser extensions does the same decoding.
        if matches!(ext, "html" | "htm" | "svg") && data.len() <= MAX_PATTERN {
            let found = polyglot::smuggling(label, &String::from_utf8_lossy(data));
            let points: u32 = found.iter().map(|r| r.points).sum();
            if points > 0 {
                out.add(level_for(points), Engine::Heuristic, "Suspicious.Smuggling", found);
            }
        }
        let x = &RULES.extensions;
        if !x.pattern.contains(ext) || data.len() > MAX_PATTERN {
            return;
        }
        let text = String::from_utf8_lossy(norm);
        let script = x.script.contains(ext);
        // Web code can pester a visitor, but cannot do what the command rules describe.
        let web = web_only(ext, &text);
        let fits = |name: &str| !web || name.contains("Popup") || name.contains("Phishing");
        // One automaton pass over both forms, instead of every pattern over the whole file.
        let hits = RULES.matching_patterns(data, norm);
        let known = hits.iter().map(|&index| &RULES.patterns[index]).find(|pattern| fits(&pattern.name));
        // An encoded command we can open is judged by what is inside, not by being encoded.
        let only_encoded = known.is_some_and(|p| p.name == "Suspicious.PowerShell.Encoded")
            && hits.len() == 1
            && !deobfuscate::unmask(&text).layers.is_empty();
        if only_encoded {
            return;
        }
        if let Some(pattern) = known {
            if script {
                let full = script::explain_normalized(data, norm, ext, in_startup(label));
                out.add(full.level, Engine::Rules, &pattern.name, full.reasons);
            } else if ["txt", "dll", "sys", "ocx", "drv"].contains(&ext) {
                // A word in a text or a library proves little by itself.
                out.add(Level::Watch, Engine::Rules, &pattern.name, Vec::new());
            } else {
                out.add(Level::Likely, Engine::Rules, &pattern.name, vec![reason(6, "Motif malveillant connu", "Known malicious pattern")]);
            }
        } else if script {
            let found = script::behaviour(&text, ext, in_startup(label));
            if found.score >= RULES.threshold && fits(&found.name) {
                out.add(found.level, Engine::Behaviour, &found.name, found.reasons);
            }
        }
    }

    /// Reads what a script or shortcut hides, and what its commands would do.
    fn hidden(&self, label: &str, ext: &str, data: &[u8], norm: &[u8], depth: u8, out: &mut Signals) {
        let text = if ext == "lnk" || ext == "url" {
            // Shortcuts keep their target and arguments as UTF-16.
            format!("{}\n{}", deobfuscate::wide_strings(data), String::from_utf8_lossy(data))
        } else {
            String::from_utf8_lossy(norm).into_owned()
        };

        let unmasked = deobfuscate::unmask(&text);
        if let Some(program) = unmasked.program {
            let why = reason(8, "Un programme est caché dans le texte", "A program is hidden inside the text");
            out.add(Level::Likely, Engine::Heuristic, "Heuristic.EmbeddedProgram", vec![why]);
            self.engines(label, &program, None, out);
        }
        let unwrapped = deobfuscate::unwrap_deep(text.as_bytes(), ext);
        // Hidden text may be what reaches for the script host, so look in there too.
        let decoded = unmasked.layers.iter().map(|l| &l.text).chain(unwrapped.iter().map(|l| &l.text));
        if web_only(ext, &text) && decoded.into_iter().all(|inner| web_only(ext, inner)) {
            return;
        }
        // What the file already shows in the open was not hidden, however it decodes.
        let plain: Vec<String> = out.0.iter().map(|s| s.name.clone()).collect();

        if let Some(found) = cmdline::judge(&text) {
            out.add(found.level, Engine::Behaviour, "Suspicious.Command", found.reasons);
        }
        let mut layers = Signals::default();
        for layer in &unmasked.layers {
            let bytes = layer.text.as_bytes();
            self.engines(label, bytes, None, &mut layers);
            if let Some(found) = cmdline::judge(&layer.text) {
                layers.add(found.level, Engine::Behaviour, "Suspicious.HiddenCommand", found.reasons);
            }
            layers.techniques("ps1", &layer.text);
            if depth == 0 {
                self.text_rules(label, "ps1", bytes, bytes, &mut layers);
            }
        }
        layers.0.retain(|s| !plain.contains(&s.name));
        // Several layers deep: base64, char arrays, gzip, XOR...
        for layer in unwrapped {
            let bytes = layer.text.as_bytes();
            let mut deep = Signals::default();
            self.engines(label, bytes, None, &mut deep);
            if let Some(found) = cmdline::judge(&layer.text) {
                deep.add(found.level, Engine::Behaviour, "Suspicious.HiddenCommand", found.reasons);
            }
            deep.techniques("ps1", &layer.text);
            if depth == 0 {
                self.text_rules(label, "ps1", bytes, bytes, &mut deep);
            }
            deep.0.retain(|s| !plain.contains(&s.name));
            if deep.0.iter().any(|s| s.level as u8 >= Level::Likely as u8) {
                let why = reason(
                    4,
                    &format!("Code caché sur plusieurs couches (décodage : {})", layer.kind),
                    &format!("Code hidden across several layers (decoding: {})", layer.kind),
                );
                deep.add(Level::Severe, Engine::Behaviour, "Suspicious.Obfuscated", vec![why]);
            }
            layers.0.append(&mut deep.0);
        }
        if layers.0.iter().any(|s| s.level as u8 >= Level::Likely as u8) {
            let why = reason(6, "Le code dangereux était caché (encodé ou découpé)", "The dangerous code was hidden (encoded or split)");
            layers.add(Level::Severe, Engine::Behaviour, "Suspicious.Obfuscated", vec![why]);
        }
        out.0.append(&mut layers.0);
    }

    #[allow(clippy::too_many_arguments)]
    fn content(
        &self,
        label: &str,
        ext: &str,
        data: &[u8],
        norm: &[u8],
        digest: Option<[u8; 32]>,
        signed: bool,
        pe_report: Option<&pe::Report>,
        file: Option<&Path>,
        guess: bool,
        depth: u8,
        out: &mut Signals,
    ) {
        self.engines(label, data, digest.as_ref(), out);

        // What the file really is, and what hides past its end.
        if guess {
            if let Some(found) = polyglot::masquerade(label, data) {
                out.add(level_for(found.points), Engine::Heuristic, "Heuristic.Masquerade", vec![found]);
            }
            if let Some(appended) = polyglot::appended(data) {
                if appended.high_entropy || matches!(appended.kind, polyglot::Kind::Pe | polyglot::Kind::Zip | polyglot::Kind::Script) {
                    let why = reason(
                        8,
                        &format!("Des données sont cachées après la fin du fichier (à partir de l'octet {})", appended.offset),
                        &format!("Data is hidden after the end of the file (from byte {})", appended.offset),
                    );
                    out.add(Level::Likely, Engine::Heuristic, "Heuristic.AppendedPayload", vec![why]);
                }
            }
        }

        // Documents and shortcuts are judged by their insides, whatever their name claims.
        // A signed installer is its publisher's responsibility: its insides are normal for MSI.
        let signed_installer = matches!(ext, "msi" | "msp") && file.is_some_and(|f| signed || crate::trust_check(f));
        if is_document_container(ext) && !signed_installer {
            let found = office::analyze(label, data);
            let points: u32 = found.iter().map(|r| r.points).sum();
            if points > 0 {
                out.add(level_for(points), Engine::Heuristic, "Suspicious.Document", found);
            }
        }
        if data.starts_with(b"%PDF") {
            let found = pdf::analyze(data);
            let points: u32 = found.iter().map(|r| r.points).sum();
            if points > 0 {
                out.add(level_for(points), Engine::Heuristic, "Suspicious.PDF", found);
            }
        }
        if is_shortcut(ext) {
            let found = lnk::analyze(label, data);
            let points: u32 = found.iter().map(|r| r.points).sum();
            if points > 0 {
                out.add(level_for(points), Engine::Heuristic, "Suspicious.Shortcut", found);
            }
        }

        if data.starts_with(b"MZ") {
            // A signed program from a known publisher is trusted for the guesses.
            if guess && !signed {
                let norm_text = script::normalize(data, ext);
                let dangerous = RULES.pe_dangerous.iter().any(|r| r.is_match(data) || r.is_match(&norm_text));
                if dangerous && (RULES.pe_execution.is_match(data) || RULES.pe_execution.is_match(&norm_text)) {
                    let why = reason(8, "Contient une commande système destructrice et de quoi la lancer", "Contains a destructive system command and the means to run it");
                    out.add(Level::Likely, Engine::Heuristic, "Suspicious.PE.DangerousCommand", vec![why]);
                }
                let parsed;
                let report = match pe_report {
                    Some(report) => Some(report),
                    None => {
                        parsed = pe::inspect(data);
                        parsed.as_ref()
                    }
                };
                if let Some(report) = report {
                    if report.is_suspicious() {
                        out.add(Level::Likely, Engine::Heuristic, "Suspicious.PE.Behaviour", report.reasons.clone());
                    }
                    // A managed program hiding native calls behind an obfuscator.
                    if let Some(dotnet) = &report.dotnet {
                        if !dotnet.obfuscators.is_empty() && (!dotnet.dll_imports.is_empty() || !dotnet.assembly_loads.is_empty()) {
                            let why = reason(
                                8,
                                "Programme .NET obfusqué qui appelle des fonctions natives sensibles",
                                "Obfuscated .NET program calling sensitive native functions",
                            );
                            out.add(Level::Likely, Engine::Heuristic, "Suspicious.PE.DotNet", vec![why]);
                        }
                    }
                }
            }
        } else if archive::is_container(data) {
            if depth < self.limits.archive_depth {
                let Limits { archive_entries, archive_unpacked, .. } = self.limits;
                archive::unpack(label, data, archive_entries, archive_unpacked, |name, inside| {
                    let mut found = Signals::default();
                    let inner = extension(name);
                    judge_name(Path::new(name), &mut found);
                    if relevant(&inner) || inside.starts_with(b"MZ") || archive::is_container(inside) || name.ends_with("vbaProject.bin") {
                        let inner_digest: [u8; 32] = Sha256::digest(inside).into();
                        let inner_norm = script::normalize(inside, &inner);
                        self.content(name, &inner, inside, &inner_norm, Some(inner_digest), false, None, None, guess, depth + 1, &mut found);
                    }
                    if found.0.iter().any(|s| s.level as u8 >= Level::Likely as u8) {
                        for signal in &mut found.0 {
                            signal.reasons.push(Reason {
                                points: 0,
                                fr: format!("Dans l’archive : {name}"),
                                en: format!("Inside the archive: {name}"),
                            });
                        }
                        out.0.append(&mut found.0);
                    }
                    true
                });
            }
        } else {
            self.text_rules(label, ext, data, norm, out);
            if data.len() <= MAX_PATTERN {
                let text = if ext == "lnk" {
                    // Shortcuts keep their target and arguments as UTF-16.
                    deobfuscate::wide_strings(data)
                } else {
                    String::from_utf8_lossy(norm).into_owned()
                };
                // Pages keep their own technique rules (fake sign-in forms and the like).
                if matches!(ext, "html" | "htm") || !web_only(ext, &text) {
                    out.techniques(ext, &text);
                }
            }
            if (RULES.extensions.script.contains(ext) || ext == "lnk" || ext == "url") && data.len() <= MAX_PATTERN {
                self.hidden(label, ext, data, norm, depth, out);
            }
        }
    }

    /// Scans files and every relevant file under folders, several at a time.
    /// `on_file` is called for each file with the number already scanned.
    pub fn scan(&self, roots: &[PathBuf], cancel: &AtomicBool, on_file: impl Fn(&Path, usize) + Sync) -> Report {
        self.scan_where(roots, cancel, |_| true, on_file)
    }

    /// Like [`Scanner::scan`], reading only the files `wanted` agrees to, and entering only
    /// the folders it agrees to.
    pub fn scan_where(
        &self,
        roots: &[PathBuf],
        cancel: &AtomicBool,
        wanted: impl Fn(&walkdir::DirEntry) -> bool + Sync,
        on_file: impl Fn(&Path, usize) + Sync,
    ) -> Report {
        let start = Instant::now();
        let count = AtomicUsize::new(0);
        let detections = Mutex::new(Vec::new());

        for root in roots {
            // A file picked by hand is always read; in folders only types that can do harm.
            let single = root.is_file();
            let walk = WalkDir::new(root).into_iter().filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                (e.depth() == 0 || wanted(e))
                    && (!e.file_type().is_dir()
                        || (name != "$Recycle.Bin"
                            && name != "System Volume Information"
                            && name != "WinSxS"
                            && !self.skipped(e.path())))
            });
            walk.filter_map(Result::ok)
                .filter(|e| e.file_type().is_file())
                .take_while(|_| !cancel.load(Ordering::Relaxed))
                .par_bridge()
                .for_each(|entry| {
                    let path = entry.path();
                    if !single && !relevant(&extension(&path.to_string_lossy())) && !telling_start(path) {
                        return;
                    }
                    on_file(path, count.fetch_add(1, Ordering::Relaxed));
                    if let Some(found) = self.check_file(path) {
                        detections.lock().unwrap_or_else(|e| e.into_inner()).push(found);
                    }
                });
        }

        let mut detections = detections.into_inner().unwrap_or_else(|e| e.into_inner());
        detections.sort_by(|a, b| (b.level as u8).cmp(&(a.level as u8)).then_with(|| a.path.cmp(&b.path)));
        detections.dedup_by(|a, b| a.path == b.path);
        Report {
            scanned: count.into_inner(),
            elapsed_ms: start.elapsed().as_millis(),
            stopped: cancel.load(Ordering::Relaxed),
            detections,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program on this PC that carries its own signature, if there is one.
    fn signed_program() -> Option<PathBuf> {
        let from = |variable: &str, rest: &str| std::env::var_os(variable).map(|root| PathBuf::from(root).join(rest));
        [
            from("ProgramFiles(x86)", r"Microsoft\Edge\Application\msedge.exe"),
            from("ProgramFiles", r"Git\cmd\git.exe"),
            from("ProgramFiles", r"dotnet\dotnet.exe"),
            from("ProgramFiles", r"nodejs\node.exe"),
            from("SystemRoot", "explorer.exe"),
        ]
        .into_iter()
        .flatten()
        .find(|path| path.is_file() && crate::trust::is_signed(path))
    }

    #[test]
    fn a_listed_signing_certificate_is_caught_by_either_thumbprint() {
        let Some(program) = signed_program() else {
            eprintln!("no program with an embedded signature here: nothing checked");
            return;
        };
        let thumbprint = crate::trust::signer_thumbprint(&program, None).expect("a signer certificate");
        let folder = std::env::temp_dir().join(format!("rado-cscb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let copy = folder.join("setup.exe");
        fs::copy(&program, &copy).unwrap();
        let found = |listed: String| {
            let mut index = HashIndex::default();
            index.add_cert_text(&listed);
            index.finish();
            index.write(&folder.join(crate::feeds::INDEX)).unwrap();
            let scanner = Scanner::new(&folder).without_antivirus();
            scanner.check_file(&copy).is_some_and(|d| d.name == "CSCB.Malicious.Signer")
        };
        assert!(found(hex(&thumbprint.sha1)), "SHA-1");
        assert!(found(hex(&thumbprint.sha256)), "SHA-256");
        assert!(!found("ab".repeat(32)), "someone else's certificate");
        let _ = fs::remove_dir_all(folder);
    }
}
