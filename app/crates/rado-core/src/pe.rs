//! Looks inside a Windows program for the habits of malware. Each habit alone is common
//! in honest software, so only a combination reaching the threshold is reported.
//!
//! [`inspect`] also builds a deeper forensic [`Report`]: section anomalies, an overlay map,
//! an imphash, a fuzzy hash, forwarded exports, .NET metadata and the API capabilities the
//! imports add up to. Everything here is static: no analyzed program is ever loaded or run.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use goblin::pe::section_table::{SectionTable, IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};
use goblin::pe::PE;

use crate::script::Reason;

pub const THRESHOLD: u32 = 8;

const NETWORK: &[&str] = &[
    "InternetOpenA", "InternetOpenW", "WinHttpOpen", "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup",
    "HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest",
];

/// Words the analyzer hunts for. A program that carries the exact text it detects matches
/// its own rules: RADO's rule files are scrambled for this reason (see `build.rs`), and
/// these are too. Splitting them is not enough, as the linker lays the pieces side by side.
macro_rules! hunted {
    ($($name:ident: $($part:literal)+;)*) => {
        $(
            static $name: LazyLock<String> = LazyLock::new(|| {
                const HIDDEN: [u8; concat!($($part),+).len()] = scramble(concat!($($part),+).as_bytes());
                std::hint::black_box(&HIDDEN).iter().map(|&b| char::from(b ^ MASK)).collect()
            });
        )*
    };
}

const MASK: u8 = 0x5A;

/// Evaluated while compiling, so only the scrambled bytes reach the program. ASCII only.
const fn scramble<const N: usize>(word: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = word[i] ^ MASK;
        i += 1;
    }
    out
}

hunted! {
    GET_ASYNC_KEY_STATE: "GetAsync" "KeyState";
    DISCORD_WEBHOOK: "discord.com/api/" "webhooks/";
    DISCORD_APP_WEBHOOK: "discordapp.com/api/" "webhooks/";
    TELEGRAM_BOT: "api.telegram.org/" "bot";
    USER_DATA: "\\user " "data\\";
    LOGIN_DATA: "login " "data";
    LOCAL_STATE: "local " "state";
    WALLET: "wallet" ".dat";
    RANSOM_NOTE: "files have been " "encrypted";
    DECRYPT_YOUR_FILES: "decrypt your " "files";
    BITCOIN: "bit" "coin";
    ONION: ".on" "ion";
    VSSADMIN: "vss" "admin";
    SHADOWCOPY: "shadow" "copy";
    SHADOW_COPY: "shadow " "copy";
    WBADMIN: "wb" "admin";
    BCDEDIT: "bcd" "edit";
    YOUR_FILES: "your " "files";
    DECRYPT: "decry" "pt";
    COOKIES: "cook" "ies";
    SQLITE: "sql" "ite";
    MOZILLA: "\\mozill" "a\\";
    FTP: "f" "tp";
    AMSI_SCAN: "amsiscan" "buffer";
    ETW_WRITE: "etwevent" "write";
    LSASS: "lsa" "ss.exe";
    MINIDUMP: "minidumpwrite" "dump";
    DEBUG_PRIVILEGE: "sedebug" "privilege";
}

fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    data.iter().for_each(|&b| counts[b as usize] += 1);
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / total;
            -p * p.log2()
        })
        .sum()
}

#[derive(Default)]
pub struct Habits {
    pub points: u32,
    pub reasons: Vec<Reason>,
}

impl Habits {
    fn add(&mut self, points: u32, fr: &str, en: &str) {
        self.points += points;
        self.reasons.push(Reason { points, fr: fr.into(), en: en.into() });
    }
}

/// What the imported functions say about a program.
pub fn judge_imports(imports: &HashSet<&str>, habits: &mut Habits) {
    let any = |names: &[&str]| names.iter().any(|n| imports.contains(n));
    let online = any(NETWORK);

    if any(&["VirtualAllocEx"]) && any(&["WriteProcessMemory"]) && any(&["CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext"]) {
        habits.add(5, "Injecte du code dans d’autres programmes", "Injects code into other programs");
    }
    if any(&["NtUnmapViewOfSection", "ZwUnmapViewOfSection"]) && any(&["SetThreadContext", "ResumeThread"]) {
        habits.add(4, "Remplace le contenu d’un autre programme", "Replaces the inside of another program");
    }
    if any(&["SetWindowsHookExA", "SetWindowsHookExW", GET_ASYNC_KEY_STATE.as_str(), "RegisterRawInputDevices"]) && online {
        habits.add(3, "Peut lire le clavier et envoyer des données", "Can read the keyboard and send data out");
    }
    if any(&["CryptUnprotectData"]) && online {
        habits.add(3, "Peut déchiffrer des mots de passe enregistrés et les envoyer", "Can decrypt saved passwords and send them out");
    }
    if any(&["GetClipboardData"]) && any(&["SetClipboardData"]) && online {
        habits.add(2, "Lit et modifie le presse-papiers", "Reads and changes the clipboard");
    }
    if imports.len() < 8 && any(&["GetProcAddress"]) && any(&["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA"]) {
        habits.add(2, "Cache les fonctions qu’il utilise", "Hides which functions it uses");
    }
}

/// Habits that only show when imports and carried names are read together. `text` is the
/// lowercased string content. One of them alone stays under the threshold.
fn judge_clusters(imports: &HashSet<&str>, text: &str, habits: &mut Habits) {
    let any = |names: &[&str]| names.iter().any(|n| imports.contains(n));
    let imported = |word: &str| imports.iter().any(|n| n.eq_ignore_ascii_case(word));
    let has = |needle: &str| text.contains(needle);

    // Both the scanner's and the event tracer's functions looked up by name, in a program
    // that changes memory protection: how they get patched out. Honest users import them.
    if any(&["VirtualProtect", "VirtualProtectEx"])
        && has(AMSI_SCAN.as_str())
        && has(ETW_WRITE.as_str())
        && !imported(AMSI_SCAN.as_str())
        && !imported(ETW_WRITE.as_str())
    {
        habits.add(5, "Peut désactiver l’analyse antivirus et la journalisation (AMSI/ETW)", "Can switch off antivirus scanning and event logging (AMSI/ETW)");
    }
    // A memory dump, taken with debug rights, of the process that holds the passwords.
    if any(&["OpenProcess"]) && (imported(MINIDUMP.as_str()) || has(MINIDUMP.as_str())) && has(LSASS.as_str()) && has(DEBUG_PRIVILEGE.as_str()) {
        habits.add(5, "Peut copier la mémoire qui contient les mots de passe Windows", "Can dump the memory that holds Windows passwords");
    }
}

/// A TLS callback runs before the entry point. Compilers place them in ordinary code; one
/// that points into data or into rewritable memory is hiding where the program starts.
fn odd_tls_callback(data: &[u8], pe: &PE<'_>) -> bool {
    let Some(optional) = &pe.header.optional_header else { return false };
    let Some(directory) = optional.data_directories.get_tls_table() else { return false };
    let base = optional.windows_fields.image_base;
    let width = if pe.is_64 { 8 } else { 4 };
    let pointer = |offset: usize| {
        let bytes = data.get(offset..offset.checked_add(width)?)?;
        Some(bytes.iter().rev().fold(0u64, |value, &b| value << 8 | u64::from(b)))
    };
    let at = |va: u64| u32::try_from(va.checked_sub(base)?).ok();
    // AddressOfCallBacks is the fourth pointer of the directory.
    let list = rva_to_offset(pe, data.len(), directory.virtual_address)
        .and_then(|offset| pointer(offset + 3 * width))
        .and_then(at)
        .and_then(|rva| rva_to_offset(pe, data.len(), rva));
    let Some(list) = list else { return false };
    (0..16)
        .map_while(|i| pointer(list + i * width).filter(|&va| va != 0))
        .filter_map(at)
        .any(|rva| {
            pe.sections.iter().find(|s| rva_in_section(rva, s)).is_none_or(|s| {
                s.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 || s.characteristics & IMAGE_SCN_MEM_WRITE != 0
            })
        })
}

/// What the text carried inside a program says.
pub fn judge_strings(text: &str, habits: &mut Habits) {
    let low = text.to_lowercase();
    let has = |needle: &str| low.contains(needle);
    if has(DISCORD_WEBHOOK.as_str()) || has(DISCORD_APP_WEBHOOK.as_str()) || has(TELEGRAM_BOT.as_str()) {
        habits.add(5, "Envoie des données vers un webhook Discord ou Telegram", "Sends data to a Discord or Telegram bot");
    }
    if (has(USER_DATA.as_str()) && (has(LOGIN_DATA.as_str()) || has(LOCAL_STATE.as_str()))) || has(WALLET.as_str()) {
        habits.add(3, "Cherche les mots de passe du navigateur ou des portefeuilles", "Looks for browser passwords or wallets");
    }
    if (has(RANSOM_NOTE.as_str()) || has(DECRYPT_YOUR_FILES.as_str())) && (has(BITCOIN.as_str()) || has(ONION.as_str())) {
        habits.add(8, "Contient une demande de rançon", "Carries a ransom note");
    }
}

// ---------------------------------------------------------------- hashing

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Per-round MD5 constants: `floor(2^32 * abs(sin(i + 1)))`.
static MD5_K: LazyLock<[u32; 64]> = LazyLock::new(|| {
    let mut table = [0u32; 64];
    for (i, slot) in table.iter_mut().enumerate() {
        *slot = (((i as f64) + 1.0).sin().abs() * 4_294_967_296.0) as u32;
    }
    table
});

/// MD5 (RFC 1321), so our imphash is comparable with pefile's. Only import lists are
/// hashed, never whole files, so the speed of a hand-written MD5 is irrelevant here.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfeu32, 0x1032_5476u32);

    let mut padded = Vec::with_capacity((data.len() + 72) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut words = [0u32; 16];
        for (i, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let mixed = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(words[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(mixed.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    for (i, word) in [a0, b0, c0, d0].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Imphash: the import table reduced to `library.function` pairs, lowercased, comma-joined
/// and MD5-hashed the way pefile does. Ordinal imports use `library.ordN`.
/// Returns `None` for anything that is not a PE or that imports nothing by name.
pub fn imphash(data: &[u8]) -> Option<String> {
    let pe = PE::parse(data).ok()?;
    imphash_of(&pe)
}

fn imphash_of(pe: &PE<'_>) -> Option<String> {
    let mut pairs = Vec::new();
    for import in &pe.imports {
        // pefile keeps only the part before the first dot of the lowercased DLL name.
        let file = import.dll.rsplit(|c: char| c == '\\' || c == '/').next().unwrap_or(import.dll);
        let file = file.to_ascii_lowercase();
        let library = file.split('.').next().unwrap_or(&file);
        let name = import.name.trim();
        if name.is_empty() {
            continue;
        }
        let function = if name.starts_with("ORDINAL") {
            format!("ord{}", import.ordinal)
        } else {
            name.to_ascii_lowercase()
        };
        pairs.push(format!("{library}.{function}"));
        if pairs.len() >= 65_536 {
            break;
        }
    }
    if pairs.is_empty() {
        return None;
    }
    Some(hex(&md5(pairs.join(",").as_bytes())))
}

// ---------------------------------------------------------------- fuzzy hash

const SPAMSUM_LENGTH: usize = 64;
const MIN_BLOCK: u32 = 3;
const MAX_BLOCK: u32 = 3 << 24;
const ROLLING_WINDOW: usize = 7;
const HASH_PRIME: u32 = 0x0100_0193;
const HASH_INIT: u32 = 0x2802_1967;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// ssdeep-style context-triggered piecewise hashing: a rolling hash picks the cut points,
/// a second hash summarises each piece. The signature is `block:pieces:double-pieces`.
pub fn fuzzy(data: &[u8]) -> String {
    let mut block = MIN_BLOCK;
    while (block as u64) * (SPAMSUM_LENGTH as u64) < data.len() as u64 && block < MAX_BLOCK {
        block = block.saturating_mul(2);
    }
    // A few halvings at most: a low-entropy file never fills a piece, and retrying every
    // block size down to 3 would re-read the whole file dozens of times.
    let mut attempts = 0;
    loop {
        let (first, second) = piece_hashes(data, block);
        if block <= MIN_BLOCK || first.len() >= SPAMSUM_LENGTH / 2 || attempts >= 3 {
            return format!("{block}:{first}:{second}");
        }
        block /= 2;
        attempts += 1;
    }
}

fn piece_hashes(data: &[u8], block: u32) -> (String, String) {
    let double = block.saturating_mul(2);
    let mut window = [0u8; ROLLING_WINDOW];
    let mut position = 0usize;
    let (mut h1, mut h2, mut h3) = (0u32, 0u32, 0u32);
    let (mut piece1, mut piece2) = (HASH_INIT, HASH_INIT);
    let mut first = String::new();
    let mut second = String::new();

    for &byte in data {
        h2 = h2.wrapping_sub(h1);
        h2 = h2.wrapping_add(ROLLING_WINDOW as u32 * byte as u32);
        h1 = h1.wrapping_add(byte as u32);
        h1 = h1.wrapping_sub(window[position % ROLLING_WINDOW] as u32);
        window[position % ROLLING_WINDOW] = byte;
        position = position.wrapping_add(1);
        // A shift/xor hash on top of the two sums: the sums alone stay small and
        // would never hit a trigger modulo a large block size.
        h3 = (h3 << 5) ^ byte as u32;
        let trigger = h1.wrapping_add(h2).wrapping_add(h3);

        piece1 = piece1.wrapping_mul(HASH_PRIME) ^ byte as u32;
        piece2 = piece2.wrapping_mul(HASH_PRIME) ^ byte as u32;

        if trigger % block == block - 1 {
            if first.len() < SPAMSUM_LENGTH {
                first.push(B64[(piece1 & 63) as usize] as char);
            }
            piece1 = HASH_INIT;
        }
        if trigger % double == double - 1 {
            if second.len() < SPAMSUM_LENGTH {
                second.push(B64[(piece2 & 63) as usize] as char);
            }
            piece2 = HASH_INIT;
        }
    }
    if piece1 != HASH_INIT && first.len() < SPAMSUM_LENGTH {
        first.push(B64[(piece1 & 63) as usize] as char);
    }
    if piece2 != HASH_INIT && second.len() < SPAMSUM_LENGTH {
        second.push(B64[(piece2 & 63) as usize] as char);
    }
    (first, second)
}

fn parse_signature(signature: &str) -> Option<(u32, &str, &str)> {
    let mut parts = signature.split(':');
    let block: u32 = parts.next()?.trim().parse().ok()?;
    let first = parts.next()?;
    let second = parts.next()?;
    if parts.next().is_some() || block == 0 {
        return None;
    }
    Some((block, first, second))
}

/// How alike two [`fuzzy`] signatures are, 0 (nothing in common) to 100 (identical).
pub fn similarity(a: &str, b: &str) -> u8 {
    let (Some((block_a, first_a, second_a)), Some((block_b, first_b, second_b))) = (parse_signature(a), parse_signature(b)) else {
        return 0;
    };
    let (left, right, block) = if block_a == block_b {
        // Same block size: either hash may carry the common pieces, keep the best.
        let (first_a, first_b, second_a, second_b) = (first_a.as_bytes(), first_b.as_bytes(), second_a.as_bytes(), second_b.as_bytes());
        let best = score_strings(first_a, first_b, block_a).max(score_strings(second_a, second_b, block_a));
        return best;
    } else if block_a == block_b.saturating_mul(2) {
        (second_a, first_b, block_b)
    } else if block_a.saturating_mul(2) == block_b {
        (first_a, second_b, block_a)
    } else {
        return 0;
    };
    score_strings(left.as_bytes(), right.as_bytes(), block)
}

fn score_strings(left: &[u8], right: &[u8], block: u32) -> u8 {
    if left.is_empty() || right.is_empty() || !has_common_substring(left, right, 7) {
        return 0;
    }
    let distance = edit_distance(left, right);
    let mut score = (distance * SPAMSUM_LENGTH) / (left.len() + right.len());
    score = (100 * score) / SPAMSUM_LENGTH;
    let mut score = 100 - score;
    let cap = (block as usize / MIN_BLOCK as usize) * left.len().min(right.len());
    if score > cap {
        score = cap;
    }
    score.min(100) as u8
}

fn has_common_substring(left: &[u8], right: &[u8], length: usize) -> bool {
    if left.len() < length || right.len() < length {
        return false;
    }
    let grams: HashSet<&[u8]> = left.windows(length).collect();
    right.windows(length).any(|window| grams.contains(window))
}

fn edit_distance(left: &[u8], right: &[u8]) -> usize {
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0usize; right.len() + 1];
    for (i, &a) in left.iter().enumerate() {
        current[0] = i + 1;
        for (j, &b) in right.iter().enumerate() {
            let cost = usize::from(a != b);
            current[j + 1] = (previous[j + 1] + 1).min(current[j] + 1).min(previous[j] + cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

// ---------------------------------------------------------------- the forensic report

/// A behaviour the imports and strings add up to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Injection,
    Hollowing,
    DirectSyscall,
    Infostealer,
    Ransomware,
    DllProxy,
    DotNetLoader,
}

impl Capability {
    /// Short stable name, for reports and user interfaces.
    pub fn name(self) -> &'static str {
        match self {
            Capability::Injection => "Injection",
            Capability::Hollowing => "Hollowing",
            Capability::DirectSyscall => "DirectSyscall",
            Capability::Infostealer => "Infostealer",
            Capability::Ransomware => "Ransomware",
            Capability::DllProxy => "DllProxy",
            Capability::DotNetLoader => "DotNetLoader",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

/// What follows the last mapped byte of the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKind {
    /// Ordinary trailing bytes.
    Data,
    /// An appended archive.
    Zip,
    /// An appended DOS/PE program.
    Mz,
    /// Encrypted or compressed trailing bytes.
    HighEntropy,
}

#[derive(Debug, Clone)]
pub struct Overlay {
    /// File offset where the overlay starts.
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
    pub kind: OverlayKind,
}

/// What the COM descriptor and the metadata heaps say about a managed program.
#[derive(Debug, Clone, Default)]
pub struct DotNetInfo {
    pub version: String,
    pub il_only: bool,
    pub native_entrypoint: bool,
    pub strong_named: bool,
    pub streams: Vec<String>,
    /// Dangerous native functions named in the `#Strings` heap (`VirtualAlloc`, ...).
    pub dll_imports: Vec<String>,
    /// Loading tricks found in the heaps (`Assembly.Load`, `FromBase64String`, ...).
    pub assembly_loads: Vec<String>,
    pub obfuscators: Vec<String>,
    /// Entropy of the managed resources blob.
    pub resource_entropy: f64,
    /// Number of embedded resources that look compressed or encrypted.
    pub packed_resources: usize,
}

/// Deep static view of one Windows program. `points` and `reasons` are the [`Habits`]
/// total, so callers can keep thresholding on [`THRESHOLD`].
#[derive(Debug, Default)]
pub struct Report {
    pub points: u32,
    pub reasons: Vec<Reason>,
    pub machine: u16,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub sections: Vec<SectionInfo>,
    pub overlay: Option<Overlay>,
    pub imphash: Option<String>,
    pub fuzzy: String,
    pub imports: usize,
    pub exports: usize,
    pub forwarded_exports: usize,
    pub capabilities: Vec<Capability>,
    pub dotnet: Option<DotNetInfo>,
}

impl Report {
    /// Whether the combined habits reach the detection threshold.
    pub fn is_suspicious(&self) -> bool {
        self.points >= THRESHOLD
    }
}

// ---------------------------------------------------------------- .NET metadata

const COR_IL_ONLY: u32 = 0x0000_0001;
const COR_STRONG_NAME_SIGNED: u32 = 0x0000_0008;
const COR_NATIVE_ENTRYPOINT: u32 = 0x0000_0010;

/// Native functions that a managed program only calls for memory tricks.
const NATIVE_CALLS: &[&str] = &[
    "virtualalloc",
    "virtualallocex",
    "virtualprotect",
    "writeprocessmemory",
    "createremotethread",
    "createremotethreadex",
    "minidumpwritedump",
    "amsiscanbuffer",
    "ntunmapviewofsection",
    "zwunmapviewofsection",
    "ntprotectvirtualmemory",
    "ntcreatethreadex",
    "queueuserapc",
    "setthreadcontext",
    "openprocess",
    "ntwritevirtualmemory",
];

/// Markers left by common managed-code obfuscators.
const OBFUSCATORS: &[(&str, &str)] = &[
    ("confuserex", "ConfuserEx"),
    ("confusedby", "ConfuserEx"),
    ("smartassembly", "SmartAssembly"),
    ("net reactor", ".NET Reactor"),
    ("eziriz", ".NET Reactor"),
    ("dotfuscator", "Dotfuscator"),
    ("eazfuscator", "Eazfuscator"),
    ("agile.net", "Agile.NET"),
    ("obfuscatedby", "Obfuscator"),
];

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = data.get(offset..end)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// An ECMA-335 compressed unsigned integer: its value and how many bytes it took.
fn compressed_uint(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    if first & 0x80 == 0 {
        Some((first as usize, 1))
    } else if first & 0xC0 == 0x80 {
        let second = *data.get(1)?;
        Some(((((first & 0x3F) as usize) << 8) | second as usize, 2))
    } else if first & 0xE0 == 0xC0 {
        let second = *data.get(1)?;
        let third = *data.get(2)?;
        let fourth = *data.get(3)?;
        Some(((((first & 0x1F) as usize) << 24) | ((second as usize) << 16) | ((third as usize) << 8) | fourth as usize, 4))
    } else {
        None
    }
}

/// The `#Strings` heap: NUL-separated UTF-8 names.
fn heap_strings(heap: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < heap.len() && out.len() < 65_536 {
        let end = heap[start..].iter().position(|&b| b == 0).map_or(heap.len(), |p| start + p);
        if end > start {
            let text = String::from_utf8_lossy(&heap[start..end]);
            out.push(text.chars().take(256).collect());
        }
        start = end + 1;
    }
    out
}

/// The `#US` heap: length-prefixed UTF-16 user string literals.
fn us_strings(heap: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut position = 0;
    while position < heap.len() && out.len() < 65_536 {
        let Some((length, used)) = compressed_uint(&heap[position..]) else { break };
        position += used;
        if length == 0 {
            continue;
        }
        let end = position.saturating_add(length).min(heap.len());
        let units: Vec<u16> = heap[position..end].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let text: String = String::from_utf16_lossy(&units).chars().take(256).collect();
        if !text.is_empty() {
            out.push(text);
        }
        position = end;
    }
    out
}

/// Entropy of the managed resources blob and how many embedded resources look packed.
fn resource_stats(data: &[u8], pe: &PE<'_>, rva: u32, size: u32) -> (f64, usize) {
    if rva == 0 || size == 0 {
        return (0.0, 0);
    }
    let Some(offset) = rva_to_offset(pe, data.len(), rva) else { return (0.0, 0) };
    let end = offset.saturating_add(size as usize).min(data.len());
    let Some(blob) = data.get(offset..end) else { return (0.0, 0) };
    let total = entropy(blob);
    let mut packed = 0;
    let mut position = 0;
    let mut entries = 0;
    while position + 4 <= blob.len() && entries < 4096 {
        let length = u32::from_le_bytes([blob[position], blob[position + 1], blob[position + 2], blob[position + 3]]) as usize;
        position += 4;
        if length == 0 || length > blob.len() - position {
            break;
        }
        if length >= 512 && entropy(&blob[position..position + length]) > 7.0 {
            packed += 1;
        }
        position += length;
        entries += 1;
    }
    (total, packed)
}

fn dotnet_info(data: &[u8], pe: &PE<'_>) -> Option<DotNetInfo> {
    let optional = pe.header.optional_header.as_ref()?;
    let clr = optional.data_directories.get_clr_runtime_header()?;
    if clr.virtual_address == 0 {
        return None;
    }

    let cor = rva_to_offset(pe, data.len(), clr.virtual_address)?;
    let cb = u32_at(data, cor)? as usize;
    if cb < 72 {
        return None;
    }
    let metadata = (u32_at(data, cor + 8)?, u32_at(data, cor + 12)?);
    let flags = u32_at(data, cor + 16)?;
    let resources = (u32_at(data, cor + 24)?, u32_at(data, cor + 28)?);

    let metadata_offset = rva_to_offset(pe, data.len(), metadata.0)?;
    let metadata_end = metadata_offset.checked_add(metadata.1 as usize)?.min(data.len());
    let metadata = data.get(metadata_offset..metadata_end)?;
    if u32_at(metadata, 0)? != 0x424A_5342 {
        return None;
    }

    let version_len = u32_at(metadata, 12)? as usize;
    if version_len > 256 {
        return None;
    }
    let version = String::from_utf8_lossy(metadata.get(16..16 + version_len)?).trim_end_matches('\0').to_string();
    let mut position = 16 + version_len;
    let _metadata_flags = u16_at(metadata, position)?;
    let stream_count = u16_at(metadata, position + 2)? as usize;
    position += 4;

    let mut streams = Vec::new();
    let mut strings_heap: &[u8] = &[];
    let mut us_heap: &[u8] = &[];
    for _ in 0..stream_count.min(16) {
        let offset = u32_at(metadata, position)? as usize;
        let size = u32_at(metadata, position + 4)? as usize;
        let name_area = metadata.get(position + 8..)?;
        let name_end = name_area.iter().position(|&b| b == 0).unwrap_or(name_area.len().min(32));
        if name_end > 32 {
            return None;
        }
        let name = String::from_utf8_lossy(&name_area[..name_end]).to_string();
        position = position.checked_add(8 + ((name_end + 1 + 3) & !3))?;
        let start = offset.min(metadata.len());
        let end = offset.checked_add(size)?.min(metadata.len());
        let heap = &metadata[start..end];
        match name.as_str() {
            "#Strings" => strings_heap = heap,
            "#US" => us_heap = heap,
            _ => {}
        }
        streams.push(name);
    }

    let mut all: Vec<String> = heap_strings(strings_heap);
    all.extend(us_strings(us_heap));
    let joined = all.join("\n").to_lowercase();
    let has = |needle: &str| joined.contains(needle);
    let lower: Vec<String> = all.iter().map(|s| s.trim().to_ascii_lowercase()).collect();

    let dll_imports: Vec<String> = NATIVE_CALLS.iter().filter(|call| lower.iter().any(|s| s == *call)).map(|s| (*s).to_string()).collect();

    let base64 = has("frombase64string");
    let compressed = has("gzipstream") || has("deflatestream");
    let mut assembly_loads = Vec::new();
    if has("assembly.load") {
        assembly_loads.push("Assembly.Load".to_string());
    }
    if has("system.reflection") && (base64 || compressed) {
        assembly_loads.push("Reflection.Assembly.Load".to_string());
    }
    if base64 {
        assembly_loads.push("Convert.FromBase64String".to_string());
    }
    if compressed {
        assembly_loads.push("Compression stream".to_string());
    }

    let mut obfuscators: Vec<String> = Vec::new();
    for (needle, label) in OBFUSCATORS {
        if has(needle) && !obfuscators.iter().any(|o| o == label) {
            obfuscators.push((*label).to_string());
        }
    }

    let (resource_entropy, packed_resources) = resource_stats(data, pe, resources.0, resources.1);

    Some(DotNetInfo {
        version,
        il_only: flags & COR_IL_ONLY != 0,
        native_entrypoint: flags & COR_NATIVE_ENTRYPOINT != 0,
        strong_named: flags & COR_STRONG_NAME_SIGNED != 0,
        streams,
        dll_imports,
        assembly_loads,
        obfuscators,
        resource_entropy,
        packed_resources,
    })
}

// ---------------------------------------------------------------- PE helpers

/// Maps an RVA to a file offset, through the headers or the section that owns it.
fn rva_to_offset(pe: &PE<'_>, file_len: usize, rva: u32) -> Option<usize> {
    if let Some(optional) = &pe.header.optional_header {
        if (rva as usize) < optional.windows_fields.size_of_headers as usize {
            return ((rva as usize) < file_len).then_some(rva as usize);
        }
    }
    for section in &pe.sections {
        let span = section.virtual_size.max(section.size_of_raw_data);
        if rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span) {
            let offset = (rva - section.virtual_address) as usize + section.pointer_to_raw_data as usize;
            return (offset < file_len).then_some(offset);
        }
    }
    None
}

fn rva_in_section(rva: u32, section: &SectionTable) -> bool {
    let span = section.virtual_size.max(section.size_of_raw_data);
    rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span)
}

fn analyse_overlay(data: &[u8], pe: &PE<'_>) -> Option<Overlay> {
    let mut end = 0usize;
    for section in &pe.sections {
        end = end.max(section.pointer_to_raw_data as usize).max((section.pointer_to_raw_data as usize).saturating_add(section.size_of_raw_data as usize));
    }
    if let Some(optional) = &pe.header.optional_header {
        end = end.max(optional.windows_fields.size_of_headers as usize);
        if let Some(certificate) = optional.data_directories.get_certificate_table() {
            // For the certificate table the directory "address" is a file offset.
            end = end.max((certificate.virtual_address as usize).saturating_add(certificate.size as usize));
        }
    }
    if end >= data.len() {
        return None;
    }
    let bytes = &data[end..];
    if bytes.len() < 8 {
        return None;
    }
    let measured = entropy(bytes);
    let kind = if bytes.starts_with(b"MZ") {
        OverlayKind::Mz
    } else if bytes.starts_with(b"PK\x03\x04") {
        OverlayKind::Zip
    } else if measured > 7.2 {
        OverlayKind::HighEntropy
    } else {
        OverlayKind::Data
    };
    Some(Overlay { offset: end, size: bytes.len(), entropy: measured, kind })
}

/// Printable ASCII and UTF-16LE runs, newline separated, bounded in size.
fn string_text(data: &[u8]) -> String {
    const MAX_TEXT: usize = 4 * 1024 * 1024;
    const MAX_RUN: usize = 4096;
    let mut out = String::new();
    let mut run = String::new();
    for &byte in data {
        if (0x20..0x7F).contains(&byte) {
            run.push(byte as char);
            if run.len() >= MAX_RUN {
                out.push_str(&run);
                out.push('\n');
                run.clear();
            }
        } else {
            if run.len() >= 4 {
                out.push_str(&run);
                out.push('\n');
            }
            run.clear();
        }
        if out.len() >= MAX_TEXT {
            return out;
        }
    }
    if run.len() >= 4 {
        out.push_str(&run);
        out.push('\n');
    }
    let mut units: Vec<u16> = Vec::new();
    for pair in data.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if (0x20..0x7F).contains(&unit) {
            units.push(unit);
            if units.len() >= MAX_RUN {
                out.push_str(&String::from_utf16_lossy(&units));
                out.push('\n');
                units.clear();
            }
        } else {
            if units.len() >= 4 {
                out.push_str(&String::from_utf16_lossy(&units));
                out.push('\n');
            }
            units.clear();
        }
        if out.len() >= MAX_TEXT {
            return out;
        }
    }
    if units.len() >= 4 {
        out.push_str(&String::from_utf16_lossy(&units));
        out.push('\n');
    }
    out
}

/// API capability graph: what combinations of imports and strings add up to.
fn capability_graph(imports: &HashSet<&str>, text: &str) -> Vec<Capability> {
    let any = |names: &[&str]| names.iter().any(|n| imports.contains(n));
    let has = |needle: &str| text.contains(needle);
    let mut found = Vec::new();

    let allocate = any(&["VirtualAllocEx", "NtAllocateVirtualMemory"]);
    let write = any(&["WriteProcessMemory", "NtWriteVirtualMemory"]);
    let thread = any(&["CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "RtlCreateUserThread"]);
    if any(&["OpenProcess"]) && allocate && write && thread {
        found.push(Capability::Injection);
    }
    if any(&["NtUnmapViewOfSection", "ZwUnmapViewOfSection"]) && any(&["SetThreadContext", "ResumeThread", "QueueUserAPC"]) && allocate {
        found.push(Capability::Hollowing);
    }
    if any(&["NtProtectVirtualMemory", "ZwProtectVirtualMemory"]) && imports.len() <= 16 {
        found.push(Capability::DirectSyscall);
    }
    let browser_artifacts = has(USER_DATA.as_str())
        || has(LOGIN_DATA.as_str())
        || has(COOKIES.as_str())
        || has(WALLET.as_str())
        || has(SQLITE.as_str())
        || has(MOZILLA.as_str())
        || has(FTP.as_str());
    if any(&["CryptUnprotectData"]) && browser_artifacts {
        found.push(Capability::Infostealer);
    }
    let traverse = any(&["FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW", "NtQueryDirectoryFile"]);
    let encrypt = any(&[
        "BCryptEncrypt",
        "CryptEncrypt",
        "BCryptGenerateSymmetricKey",
        "CryptGenKey",
        "CryptAcquireContextA",
        "CryptAcquireContextW",
        "CryptDeriveKey",
    ]);
    let backup_attack = has(VSSADMIN.as_str()) || has(SHADOWCOPY.as_str()) || has(SHADOW_COPY.as_str()) || has(WBADMIN.as_str()) || has(BCDEDIT.as_str());
    let ransom_note = has(YOUR_FILES.as_str()) || has(DECRYPT.as_str()) || has(ONION.as_str()) || has(BITCOIN.as_str());
    if traverse && encrypt && (backup_attack || ransom_note) {
        found.push(Capability::Ransomware);
    }
    found
}

// ---------------------------------------------------------------- inspect

/// Everything static analysis learned about one Windows program: the habits score plus
/// the forensic detail. Returns `None` when the bytes are not a parseable PE.
pub fn inspect(data: &[u8]) -> Option<Report> {
    let pe = PE::parse(data).ok()?;
    let mut habits = Habits::default();

    let imports: HashSet<&str> = pe.imports.iter().map(|i| i.name.as_ref()).collect();
    judge_imports(&imports, &mut habits);
    let tiny_imports = imports.len() < 8
        && pe.header.optional_header.as_ref().and_then(|o| o.data_directories.get_delay_import_descriptor()).is_none();

    let mut sections = Vec::with_capacity(pe.sections.len());
    let (mut packed, mut scrambled) = (false, false);
    let (mut empty_on_disk, mut dense_tiny_imports, mut protector_names, mut odd_names) = (false, false, false, false);
    for section in &pe.sections {
        let name = section.name().unwrap_or_default();
        packed |= ["UPX0", "UPX1", ".aspack", ".petite", "MPRESS1", ".themida", ".vmp0", ".enigma1"].contains(&name);
        let start = section.pointer_to_raw_data as usize;
        let end = start.saturating_add(section.size_of_raw_data as usize).min(data.len());
        let bytes = data.get(start..end).unwrap_or(&[]);
        let measured = if bytes.is_empty() { 0.0 } else { entropy(bytes) };
        let runs = section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
        if runs && end > start + 2048 && measured > 7.2 {
            scrambled = true;
        }
        if runs && section.characteristics & IMAGE_SCN_MEM_WRITE != 0 && section.size_of_raw_data > 0 {
            habits.add(2, "Du code qui peut se réécrire lui-même", "Code that can rewrite itself");
        }
        if section.size_of_raw_data == 0 && section.virtual_size >= 0x2000 {
            empty_on_disk = true;
        }
        if measured > 7.2 && tiny_imports && (runs || section.characteristics & IMAGE_SCN_CNT_CODE != 0) {
            dense_tiny_imports = true;
        }
        if PROTECTOR_SECTIONS.iter().any(|p| p.eq_ignore_ascii_case(name)) {
            protector_names = true;
        }
        if name.is_empty() || !name.bytes().all(|b| (0x20..0x7F).contains(&b)) {
            odd_names = true;
        }
        sections.push(SectionInfo {
            name: name.to_string(),
            virtual_address: section.virtual_address,
            virtual_size: section.virtual_size,
            raw_size: section.size_of_raw_data,
            entropy: measured,
            executable: runs,
            writable: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
        });
    }
    if packed {
        habits.add(3, "Programme compressé par un « packer »", "Compressed with an executable packer");
    }
    if scrambled {
        habits.add(3, "Code chiffré ou compressé", "Encrypted or compressed code");
    }
    if empty_on_disk {
        habits.add(2, "Section vide sur disque mais remplie en mémoire", "Section empty on disk but large in memory");
    }
    if dense_tiny_imports {
        habits.add(2, "Code très dense avec très peu d’importations (chargeur chiffré)", "Dense code with very few imports (encrypted loader)");
    }
    if protector_names {
        habits.add(2, "Section nommée comme un protecteur de programme", "Section named like a program protector");
    }
    if odd_names {
        habits.add(1, "Nom de section anormal", "Abnormal section name");
    }

    let entry = pe.entry;
    if entry != 0 {
        match pe.sections.iter().find(|s| rva_in_section(entry, s)) {
            None => habits.add(2, "Point d’entrée en dehors des sections", "Entry point outside every section"),
            Some(section) if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 => {
                habits.add(3, "Point d’entrée dans une zone de données", "Entry point inside data")
            }
            Some(section) => {
                let first_exec = pe.sections.iter().find(|s| s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0);
                if first_exec.is_some_and(|first| first.virtual_address != section.virtual_address) {
                    habits.add(2, "Point d’entrée hors du premier bloc de code", "Entry point outside the first code section");
                }
            }
        }
    }

    if odd_tls_callback(data, &pe) {
        habits.add(2, "Code lancé avant le point d’entrée, depuis une zone inhabituelle (TLS)", "Code run before the entry point, from an unusual place (TLS)");
    }

    let overlay = analyse_overlay(data, &pe);
    if let Some(found) = &overlay {
        match found.kind {
            OverlayKind::Mz => habits.add(2, "Un autre programme est caché dans les données ajoutées", "Another program is hidden in appended data"),
            OverlayKind::HighEntropy => habits.add(2, "Des données chiffrées sont ajoutées à la fin du fichier", "Encrypted data appended to the file"),
            OverlayKind::Zip | OverlayKind::Data => {}
        }
    }

    let forwarded_exports = pe.exports.iter().filter(|e| e.reexport.is_some()).count();
    if pe.is_lib && data.len() <= 1024 * 1024 {
        if forwarded_exports >= 20 {
            habits.add(3, "DLL de redirection vers d’autres bibliothèques (proxy)", "DLL forwarding to other libraries (proxy)");
        } else if forwarded_exports >= 5 {
            habits.add(2, "DLL de redirection vers d’autres bibliothèques", "DLL forwarding to other libraries");
        }
    }

    let dotnet = dotnet_info(data, &pe);
    if let Some(info) = &dotnet {
        if !info.dll_imports.is_empty() {
            habits.add(3, "Programme .NET qui appelle des fonctions système sensibles", "Managed program calling sensitive system functions");
        }
        if !info.assembly_loads.is_empty() {
            habits.add(2, "Charge du code .NET en mémoire", "Loads .NET code in memory");
        }
        if !info.obfuscators.is_empty() {
            habits.add(2, "Code .NET brouillé par un obfuscateur", "Managed code hidden by an obfuscator");
        }
        if info.packed_resources > 0 {
            habits.add(2, "Ressources .NET chiffrées ou compressées", "Encrypted or compressed managed resources");
        }
        if info.native_entrypoint {
            habits.add(1, "Mélange de code natif et de code .NET", "Mix of native and managed code");
        }
    }
    let is_dotnet = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|o| o.data_directories.get_clr_runtime_header())
        .is_some_and(|d| d.virtual_address != 0);

    let text = string_text(data).to_lowercase();
    let mut capabilities = capability_graph(&imports, &text);
    if forwarded_exports >= 20 && pe.is_lib && !capabilities.contains(&Capability::DllProxy) {
        capabilities.push(Capability::DllProxy);
    }
    if dotnet.as_ref().is_some_and(|d| !d.assembly_loads.is_empty() || d.dll_imports.len() >= 2) && !capabilities.contains(&Capability::DotNetLoader) {
        capabilities.push(Capability::DotNetLoader);
    }
    for capability in &capabilities {
        let already = |habits: &Habits, needle: &str| habits.reasons.iter().any(|r| r.fr.contains(needle));
        match capability {
            Capability::DirectSyscall => habits.add(2, "Appels système directs avec très peu d’importations", "Direct system calls with very few imports"),
            Capability::Infostealer => habits.add(2, "Lit les données des navigateurs (vol d’identifiants)", "Reads browser data (credential theft)"),
            Capability::Ransomware => habits.add(4, "Chiffre des fichiers et vise les copies de sauvegarde", "Encrypts files and targets backups"),
            Capability::Injection if !already(&habits, "Injecte du code") => {
                habits.add(2, "Injecte du code dans un autre programme", "Injects code into another program")
            }
            Capability::Hollowing if !already(&habits, "Remplace le contenu") => {
                habits.add(2, "Remplace le contenu d’un autre programme", "Replaces another program's content")
            }
            _ => {}
        }
    }

    judge_clusters(&imports, &text, &mut habits);

    let narrow = String::from_utf8_lossy(data);
    judge_strings(&narrow, &mut habits);

    let Habits { points, reasons } = habits;
    Some(Report {
        points,
        reasons,
        machine: pe.header.coff_header.machine,
        is_dll: pe.is_lib,
        is_dotnet,
        sections,
        overlay,
        imphash: imphash_of(&pe),
        fuzzy: fuzzy(data),
        imports: pe.imports.len(),
        exports: pe.exports.len(),
        forwarded_exports,
        capabilities,
        dotnet,
    })
}

// ---------------------------------------------------------------- side-by-side DLLs

/// A DLL sitting next to an executable in a folder the user can write to.
#[derive(Debug, Clone)]
pub struct NeighbourDll {
    pub path: PathBuf,
    /// Exports that just forward to another library.
    pub forwarded_exports: usize,
    pub export_count: usize,
    /// Windows trusts the embedded signature.
    pub signed: bool,
    /// Higher means more likely to be hijack bait.
    pub score: u32,
}

const MAX_DLL: u64 = 64 * 1024 * 1024;

/// Whether a folder is somewhere a user (or a download) can drop files.
fn is_user_writable(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    ["\\users\\", "\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\", "\\public\\", "\\programdata\\"]
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Unsigned DLLs beside `exe` that could hijack it: forwarding proxies, or DLLs whose
/// imports already look like malware. Empty when the folder is not user-writable.
pub fn neighbour_dlls(exe: &Path) -> Vec<NeighbourDll> {
    let Some(dir) = exe.parent() else { return Vec::new() };
    if !is_user_writable(dir) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll")) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if !meta.is_file() || meta.len() > MAX_DLL {
            continue;
        }
        let Ok(data) = std::fs::read(&path) else { continue };
        let Ok(pe) = PE::parse(&data) else { continue };
        let signed = crate::trust_check(&path);
        if signed {
            continue;
        }
        let export_count = pe.exports.len();
        let forwarded_exports = pe.exports.iter().filter(|e| e.reexport.is_some()).count();
        let imports: HashSet<&str> = pe.imports.iter().map(|i| i.name.as_ref()).collect();
        let mut habits = Habits::default();
        judge_imports(&imports, &mut habits);
        let mut score = 1; // unsigned
        if forwarded_exports > 0 {
            score += 3;
        }
        if forwarded_exports >= 20 {
            score += 2;
        }
        if habits.points >= THRESHOLD {
            score += 2;
        }
        if score >= 3 {
            found.push(NeighbourDll { path, forwarded_exports, export_count, signed, score });
        }
    }
    found.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    found
}

/// Extra section names used by protectors and loaders that the packer list above misses.
const PROTECTOR_SECTIONS: &[&str] = &[
    ".vmp1", ".vmp2", ".svmp", ".packed", ".upack", ".mpress2", ".enigma2", ".winlice", ".perplex", ".ccg", ".riet", "kkrunchy", ".y0da",
    ".crypt", ".enc", ".locked", ".boom", ".nsp", ".seau", "pec1", "pec2",
];

#[cfg(test)]
mod tests {
    use super::*;

    // ---- fixtures

    const RAW: usize = 0x200;
    const SECTION_RVA: u32 = 0x1000;

    fn put16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn rva(rva: u32) -> usize {
        RAW + (rva - SECTION_RVA) as usize
    }

    /// A minimal but valid PE32 with one `.text` section, so goblin accepts it.
    struct Fixture {
        data: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            let mut data = vec![0u8; 0x800];
            data[0..2].copy_from_slice(b"MZ");
            put32(&mut data, 0x3C, 0x40);
            data[0x40..0x44].copy_from_slice(b"PE\0\0");
            put16(&mut data, 0x44, 0x014C); // i386
            put16(&mut data, 0x46, 1); // one section
            put16(&mut data, 0x54, 0xE0); // optional header size
            put16(&mut data, 0x56, 0x0102); // executable image, 32-bit
            put16(&mut data, 0x58, 0x10B); // PE32 magic
            put32(&mut data, 0x5C, 0x600); // size of code
            put32(&mut data, 0x68, 0x1000); // entry point
            put32(&mut data, 0x6C, 0x1000); // base of code
            put32(&mut data, 0x70, 0x2000); // base of data
            put32(&mut data, 0x74, 0x0040_0000); // image base
            put32(&mut data, 0x78, 0x1000); // section alignment
            put32(&mut data, 0x7C, 0x200); // file alignment
            put16(&mut data, 0x80, 6); // OS version
            put16(&mut data, 0x88, 6); // subsystem version
            put32(&mut data, 0x90, 0x4000); // size of image
            put32(&mut data, 0x94, 0x200); // size of headers
            put16(&mut data, 0x9C, 3); // console
            put32(&mut data, 0xB4, 16); // data directories
            data[0x138..0x13D].copy_from_slice(b".text");
            put32(&mut data, 0x140, 0x600); // virtual size
            put32(&mut data, 0x144, SECTION_RVA); // virtual address
            put32(&mut data, 0x148, 0x600); // raw size
            put32(&mut data, 0x14C, RAW as u32); // raw pointer
            put32(&mut data, 0x15C, 0x6000_0020); // code, execute, read
            Fixture { data }
        }

        fn imports(mut self, names: &[&str]) -> Self {
            put32(&mut self.data, 0xB8 + 8, 0x1100);
            put32(&mut self.data, 0xB8 + 12, 0x100);
            put32(&mut self.data, rva(0x1100), 0x1140); // ILT
            put32(&mut self.data, rva(0x1100) + 12, 0x1180); // DLL name
            put32(&mut self.data, rva(0x1100) + 16, 0x1160); // IAT
            let dll = b"kernel32.dll\0";
            self.data[rva(0x1180)..rva(0x1180) + dll.len()].copy_from_slice(dll);
            for (i, name) in names.iter().enumerate() {
                let hint = 0x1190 + (i as u32) * 0x10;
                put32(&mut self.data, rva(0x1140 + i as u32 * 4), hint);
                put32(&mut self.data, rva(0x1160 + i as u32 * 4), hint);
                let at = rva(hint);
                self.data[at + 2..at + 2 + name.len()].copy_from_slice(name.as_bytes());
            }
            self
        }

        fn ordinal(mut self, ordinal: u16) -> Self {
            put32(&mut self.data, 0xB8 + 8, 0x1100);
            put32(&mut self.data, 0xB8 + 12, 0x100);
            put32(&mut self.data, rva(0x1100), 0x1140);
            put32(&mut self.data, rva(0x1100) + 12, 0x1180);
            put32(&mut self.data, rva(0x1100) + 16, 0x1160);
            let dll = b"kernel32.dll\0";
            self.data[rva(0x1180)..rva(0x1180) + dll.len()].copy_from_slice(dll);
            let entry = 0x8000_0000 | ordinal as u32;
            put32(&mut self.data, rva(0x1140), entry);
            put32(&mut self.data, rva(0x1160), entry);
            self
        }

        fn wx(mut self) -> Self {
            put32(&mut self.data, 0x15C, 0xE000_0020); // code, execute, read, write
            self
        }

        fn entry(mut self, entry: u32) -> Self {
            put32(&mut self.data, 0x68, entry);
            self
        }

        fn export_forwarders(mut self) -> Self {
            put32(&mut self.data, 0xB8, 0x1200); // export directory
            put32(&mut self.data, 0xB8 + 4, 0x100);
            let dir = rva(0x1200);
            put32(&mut self.data, dir + 12, 0x1280); // module name
            put32(&mut self.data, dir + 16, 1); // ordinal base
            put32(&mut self.data, dir + 20, 2); // functions
            put32(&mut self.data, dir + 24, 2); // names
            put32(&mut self.data, dir + 28, 0x1240); // address table
            put32(&mut self.data, dir + 32, 0x1250); // name pointers
            put32(&mut self.data, dir + 36, 0x1260); // ordinals
            put32(&mut self.data, rva(0x1240), 0x12A0); // both inside the export
            put32(&mut self.data, rva(0x1244), 0x12B0); // directory: forwarders
            put32(&mut self.data, rva(0x1250), 0x12C0);
            put32(&mut self.data, rva(0x1254), 0x12C8);
            put16(&mut self.data, rva(0x1260), 0);
            put16(&mut self.data, rva(0x1262), 1);
            for (at_rva, text) in [
                (0x1280u32, &b"proxy.dll\0"[..]),
                (0x12A0, b"NTDLL.RtlAllocateHeap\0"),
                (0x12B0, b"KERNEL32.Sleep\0"),
                (0x12C0, b"ForwardedA\0"),
                (0x12C8, b"ForwardedB\0"),
            ] {
                let at = rva(at_rva);
                self.data[at..at + text.len()].copy_from_slice(text);
            }
            self
        }

        fn clr(mut self) -> Self {
            put32(&mut self.data, 0xB8 + 14 * 8, 0x1400);
            put32(&mut self.data, 0xB8 + 14 * 8 + 4, 0x100);
            let cor = rva(0x1400);
            put32(&mut self.data, cor, 72);
            put16(&mut self.data, cor + 4, 2);
            put16(&mut self.data, cor + 6, 5);
            put32(&mut self.data, cor + 8, 0x1450); // metadata
            put32(&mut self.data, cor + 12, 0x100);
            put32(&mut self.data, cor + 16, COR_IL_ONLY);
            let md = rva(0x1450);
            self.data[md..md + 4].copy_from_slice(b"BSJB");
            put16(&mut self.data, md + 4, 1);
            put16(&mut self.data, md + 6, 1);
            put32(&mut self.data, md + 12, 12);
            self.data[md + 16..md + 28].copy_from_slice(b"v4.0.30319\0\0");
            put16(&mut self.data, md + 28, 0); // flags
            put16(&mut self.data, md + 30, 3); // streams
            let mut position = md + 32;
            for (offset, size, name) in [
                (0x50u32, 8u32, &b"#~\0\0"[..]),
                (0x58, 0x40, b"#Strings\0\0\0\0"),
                (0x98, 0x30, b"#US\0"),
            ] {
                put32(&mut self.data, position, offset);
                put32(&mut self.data, position + 4, size);
                self.data[position + 8..position + 8 + name.len()].copy_from_slice(name);
                position += 8 + name.len();
            }
            let strings = b"VirtualAlloc\0AmsiScanBuffer\0ConfuserEx\0kernel32.dll\0";
            self.data[md + 0x58..md + 0x58 + strings.len()].copy_from_slice(strings);
            let us = md + 0x98;
            let literal = "Assembly.Load";
            self.data[us] = (literal.len() * 2 + 1) as u8;
            for (i, unit) in literal.encode_utf16().enumerate() {
                let bytes = unit.to_le_bytes();
                self.data[us + 1 + i * 2] = bytes[0];
                self.data[us + 2 + i * 2] = bytes[1];
            }
            self
        }

        fn overlay(mut self, bytes: &[u8]) -> Self {
            self.data.extend_from_slice(bytes);
            self
        }

        fn build(self) -> Vec<u8> {
            self.data
        }
    }

    fn noise(seed: u32, len: usize) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    fn test_program() -> Vec<u8> {
        std::fs::read(std::env::current_exe().unwrap()).unwrap()
    }

    // ---- hashing

    #[test]
    fn md5_matches_reference_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&md5(b"message digest")), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(hex(&md5(b"The quick brown fox jumps over the lazy dog")), "9e107d9d372bb6826bd81d3542a419d6");
    }

    #[test]
    fn imphash_follows_the_import_table() {
        let first = Fixture::new().imports(&["LoadLibraryA", "GetProcAddress"]).build();
        let same = Fixture::new().imports(&["LoadLibraryA", "GetProcAddress"]).build();
        let other = Fixture::new().imports(&["VirtualAlloc"]).build();
        assert_eq!(imphash(&first), imphash(&same));
        assert_ne!(imphash(&first), imphash(&other));
        assert_eq!(imphash(&first), Some(hex(&md5(b"kernel32.loadlibrarya,kernel32.getprocaddress"))));

        let ordinal = Fixture::new().ordinal(7).build();
        assert_eq!(imphash(&ordinal), Some(hex(&md5(b"kernel32.ord7"))));

        assert_eq!(imphash(b"MZ not a real program"), None);
        assert_eq!(imphash(&Fixture::new().build()), None);
    }

    // ---- fuzzy

    #[test]
    fn fuzzy_catches_light_edits() {
        let original = noise(0x1234_5678, 8192);
        let signature = fuzzy(&original);
        assert_eq!(signature.split(':').count(), 3);

        let mut edited = original.clone();
        for byte in &mut edited[2000..2048] {
            *byte ^= 0x5A;
        }
        let edited_signature = fuzzy(&edited);
        let close = similarity(&signature, &edited_signature);
        assert!(close >= 50, "{signature} vs {edited_signature} = {close}");

        let unrelated = fuzzy(&noise(0xDEAD_BEEF, 8192));
        let far = similarity(&signature, &unrelated);
        assert!(far <= 30, "{signature} vs {unrelated} = {far}");
        assert!(close > far);

        // A long low-entropy blob never fills a piece; the block-size retries must stay bounded.
        let flat = fuzzy(&vec![0u8; 100_000]);
        assert_eq!(flat.split(':').count(), 3);
    }

    #[test]
    fn similarity_rejects_garbage() {
        assert_eq!(similarity("", ""), 0);
        assert_eq!(similarity("garbage", "3:abc:def"), 0);
        assert_eq!(similarity("3:a:b", "3:c:d"), 0);
        assert_eq!(similarity("0:a:b", "0:a:b"), 0);
        assert_eq!(similarity("3:a:b", "3:a:b:extra"), 0);
        assert_eq!(similarity(&fuzzy(b""), &fuzzy(b"")), 0); // both empty hashes
    }

    // ---- inspect on crafted PEs

    #[test]
    fn real_program_inspects() {
        let data = test_program();
        let report = inspect(&data).expect("the test program is a PE");
        assert!(!report.sections.is_empty());
        assert!(!report.is_dotnet);
        assert_eq!(report.fuzzy.split(':').count(), 3);
        let imphash = imphash(&data).expect("the test program imports functions");
        assert_eq!(imphash.len(), 32);
        assert!(imphash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(report.imphash.as_deref(), Some(imphash.as_str()));
        assert!(similarity(&report.fuzzy, &report.fuzzy) > 50);
        assert!(report.imports > 0);
    }

    #[test]
    fn sections_and_entry_anomalies() {
        let clean = inspect(&Fixture::new().imports(&["LoadLibraryA"]).build()).expect("fixture parses");
        assert!(!clean.sections[0].writable);
        assert!(!clean.reasons.iter().any(|r| r.fr.contains("réécrire")));

        let wx = inspect(&Fixture::new().imports(&["LoadLibraryA"]).wx().build()).expect("fixture parses");
        assert!(wx.sections[0].executable && wx.sections[0].writable);
        assert!(wx.reasons.iter().any(|r| r.fr.contains("réécrire")), "{:?}", wx.reasons);

        let outside = inspect(&Fixture::new().imports(&["LoadLibraryA"]).entry(0x5000).build()).expect("fixture parses");
        assert!(outside.reasons.iter().any(|r| r.fr.contains("hors des sections")), "{:?}", outside.reasons);
    }

    #[test]
    fn amsi_and_credential_clusters() {
        let named = |imports: &[&str], words: &[String]| {
            let mut fixture = Fixture::new().imports(imports);
            let mut at = 0x600;
            for word in words {
                fixture.data[at..at + word.len()].copy_from_slice(word.as_bytes());
                at += word.len() + 1;
            }
            inspect(&fixture.build()).unwrap()
        };
        let says = |report: &Report, needle: &str| report.reasons.iter().any(|r| r.en.contains(needle));

        let patch = [["AmsiScan", "Buffer"].concat(), ["EtwEvent", "Write"].concat()];
        let report = named(&["VirtualProtect"], &patch);
        assert!(says(&report, "AMSI/ETW"), "{:?}", report.reasons);
        assert!(!report.is_suspicious(), "one habit does not convict");
        // A scanner host names one of the two; a program with no way to patch is left alone.
        assert!(!says(&named(&["VirtualProtect"], &patch[..1]), "AMSI/ETW"));
        assert!(!says(&named(&["Sleep"], &patch), "AMSI/ETW"));

        let dump = [["MiniDumpWrite", "Dump"].concat(), ["lsa", "ss.exe"].concat(), ["SeDebug", "Privilege"].concat()];
        let report = named(&["OpenProcess"], &dump);
        assert!(says(&report, "passwords"), "{:?}", report.reasons);
        assert!(!report.is_suspicious());
        // A crash reporter writes dumps without ever looking for that process.
        assert!(!says(&named(&["OpenProcess"], &dump[..1]), "passwords"));
    }

    #[test]
    fn tls_callback_outside_code_is_noted() {
        let build = |writable: bool| {
            let mut fixture = Fixture::new();
            put32(&mut fixture.data, 0xB8 + 9 * 8, 0x1300);
            put32(&mut fixture.data, 0xB8 + 9 * 8 + 4, 0x18);
            put32(&mut fixture.data, rva(0x1300) + 12, 0x0040_1340); // callback list
            put32(&mut fixture.data, rva(0x1340), 0x0040_1000); // one callback, in .text
            if writable {
                fixture = fixture.wx();
            }
            inspect(&fixture.build()).unwrap()
        };
        assert!(build(true).reasons.iter().any(|r| r.en.contains("TLS")));
        assert!(!build(false).reasons.iter().any(|r| r.en.contains("TLS")));
    }

    #[test]
    fn overlay_is_classified() {
        let plain = inspect(&Fixture::new().imports(&["LoadLibraryA"]).build()).expect("fixture parses");
        assert!(plain.overlay.is_none());

        let with_program = Fixture::new().imports(&["LoadLibraryA"]).overlay(b"MZ\x90\x00 hidden program").build();
        let report = inspect(&with_program).expect("fixture parses");
        let overlay = report.overlay.clone().expect("overlay seen");
        assert_eq!(overlay.kind, OverlayKind::Mz);
        assert_eq!(overlay.offset + overlay.size, with_program.len());
        assert!(report.reasons.iter().any(|r| r.fr.contains("caché")), "{:?}", report.reasons);

        let zipped = Fixture::new().imports(&["LoadLibraryA"]).overlay(b"PK\x03\x04 rest of a zip").build();
        assert_eq!(inspect(&zipped).unwrap().overlay.unwrap().kind, OverlayKind::Zip);

        let packed = Fixture::new().imports(&["LoadLibraryA"]).overlay(&noise(7, 4096)).build();
        assert_eq!(inspect(&packed).unwrap().overlay.unwrap().kind, OverlayKind::HighEntropy);
    }

    #[test]
    fn forwarded_exports_are_counted() {
        let report = inspect(&Fixture::new().export_forwarders().build()).expect("fixture parses");
        assert_eq!(report.forwarded_exports, 2);
        assert_eq!(report.exports, 2);
        assert!(!report.is_dll); // the fixture is an EXE with an export table
    }

    #[test]
    fn dotnet_metadata_is_read() {
        let report = inspect(&Fixture::new().clr().build()).expect("fixture parses");
        assert!(report.is_dotnet);
        let dotnet = report.dotnet.expect("managed metadata");
        assert_eq!(dotnet.version, "v4.0.30319");
        assert!(dotnet.il_only);
        assert!(dotnet.streams.iter().any(|s| s == "#Strings"));
        assert!(dotnet.dll_imports.iter().any(|s| s == "virtualalloc"), "{:?}", dotnet.dll_imports);
        assert!(dotnet.dll_imports.iter().any(|s| s == "amsiscanbuffer"));
        assert!(dotnet.obfuscators.iter().any(|s| s == "ConfuserEx"), "{:?}", dotnet.obfuscators);
        assert!(dotnet.assembly_loads.iter().any(|s| s == "Assembly.Load"), "{:?}", dotnet.assembly_loads);
        assert!(report.reasons.iter().any(|r| r.fr.contains("système sensibles")));
    }

    #[test]
    fn capability_graph_spots_injection() {
        let imports: HashSet<&str> =
            ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"].into_iter().collect();
        assert_eq!(capability_graph(&imports, ""), vec![Capability::Injection]);
        let imports: HashSet<&str> = ["NtProtectVirtualMemory", "GetProcAddress", "LoadLibraryA"].into_iter().collect();
        assert_eq!(capability_graph(&imports, ""), vec![Capability::DirectSyscall]);
        let imports: HashSet<&str> = ["CryptUnprotectData"].into_iter().collect();
        assert_eq!(capability_graph(&imports, r"\user data\login data"), vec![Capability::Infostealer]);
        let imports: HashSet<&str> = ["FindFirstFileW", "CryptEncrypt"].into_iter().collect();
        assert_eq!(capability_graph(&imports, "vssadmin delete shadows"), vec![Capability::Ransomware]);
        assert!(capability_graph(&HashSet::new(), "").is_empty());
    }

    // ---- robustness

    #[test]
    fn truncated_input_never_panics() {
        let data = test_program();
        let mut cuts = vec![0, 1, 2, 63, 64, 0x100, 0x200, 0x400, data.len() / 2, data.len() - 1];
        cuts.retain(|&cut| cut <= data.len());
        cuts.dedup();
        for cut in cuts {
            let slice = &data[..cut];
            let _ = inspect(slice);
            let _ = imphash(slice);
            let _ = fuzzy(slice);
            let garbage = noise(cut as u32 + 1, cut.min(4096));
            let _ = inspect(&garbage);
            let _ = imphash(&garbage);
            let _ = fuzzy(&garbage);
        }
    }

    // ---- side-by-side DLLs

    #[test]
    fn neighbour_dlls_finds_unsigned_proxies() {
        let dir = std::env::temp_dir().join(format!("rado-pe-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("app.exe");
        std::fs::write(&exe, Fixture::new().build()).unwrap();
        let dll = dir.join("version.dll");
        std::fs::write(&dll, Fixture::new().export_forwarders().build()).unwrap();
        std::fs::write(dir.join("readme.txt"), b"not a dll").unwrap();

        let found = neighbour_dlls(&exe);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, dll);
        assert_eq!(found[0].forwarded_exports, 2);
        assert!(!found[0].signed);
        assert!(found[0].score >= 3);

        // A DLL outside a user-writable folder is not reported.
        let elsewhere = neighbour_dlls(Path::new(r"C:\Windows\System32\notepad.exe"));
        assert!(elsewhere.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }
}
