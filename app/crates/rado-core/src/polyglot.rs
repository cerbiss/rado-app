//! True file type, appended payloads and HTML/SVG smuggling.
//!
//! A file is what its bytes say, not what its name says. `sniff` reads the magic
//! numbers, `appended` looks for a second file hidden after the logical end of the
//! first (a polyglot), `smuggling` reads web pages that build a download in the
//! browser (HTML smuggling) or hide code inside an SVG image, and `masquerade`
//! compares a name with its content.

use crate::script::Reason;

/// What the first bytes of a file say it really is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Pe,
    Zip,
    SevenZip,
    Rar,
    Cab,
    Iso,
    Pdf,
    Elf,
    Lnk,
    Ole2,
    OneNote,
    Script,
    Text,
    Unknown,
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const OLE2: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
/// OneNote section: GUID {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}.
const ONE_NOTE: &[u8] = &[
    0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3,
];
/// Shell link header: size 0x4C, CLSID 00021401-0000-0000-C000-000000000046.
const LNK: &[u8] = &[
    0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x46,
];

/// A zip has several valid starts: local header, empty archive, spanned marker.
fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") || data.starts_with(b"PK\x07\x08")
}

fn is_iso(data: &[u8]) -> bool {
    // The primary volume descriptor is at sector 16, right after the 32 KiB system area.
    data.len() >= 0x8006 && &data[0x8001..0x8006] == b"CD001"
}

/// Plausible text: readable characters, no binary zeroes. UTF-16 with a byte-order
/// mark counts even though it is full of zero bytes. Only the start is read.
fn looks_text(data: &[u8]) -> bool {
    const SAMPLE: usize = 8 * 1024;
    let sample = &data[..data.len().min(SAMPLE)];
    if sample.is_empty() {
        return false;
    }
    if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]) || data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return true;
    }
    if sample.contains(&0) {
        return false;
    }
    if let Ok(text) = std::str::from_utf8(sample) {
        return text.chars().all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r' | '\x0C'));
    }
    let printable = sample.iter().filter(|&&b| matches!(b, 9 | 10 | 13 | 32..=126) || b >= 0x80).count();
    printable * 100 / sample.len() >= 90
}

/// The real type of a file, from its magic bytes alone.
pub fn sniff(data: &[u8]) -> Kind {
    if data.starts_with(b"MZ") {
        Kind::Pe
    } else if is_zip(data) {
        Kind::Zip
    } else if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        Kind::SevenZip
    } else if data.starts_with(b"Rar!\x1a\x07") {
        Kind::Rar
    } else if data.starts_with(b"MSCF") {
        Kind::Cab
    } else if is_iso(data) {
        Kind::Iso
    } else if data.starts_with(b"%PDF") {
        Kind::Pdf
    } else if data.starts_with(b"\x7fELF") {
        Kind::Elf
    } else if data.starts_with(LNK) {
        Kind::Lnk
    } else if data.starts_with(OLE2) {
        Kind::Ole2
    } else if data.starts_with(ONE_NOTE) {
        Kind::OneNote
    } else if data.starts_with(b"#!") {
        Kind::Script
    } else if looks_text(data) {
        Kind::Text
    } else {
        Kind::Unknown
    }
}

/// A second file hidden after the end of the first one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Appended {
    /// Where the container ends: the first byte that does not belong to it.
    pub offset: usize,
    /// What the extra data looks like, when it starts with a known marker.
    pub kind: Kind,
    /// Whether the extra data looks encrypted or compressed (Shannon entropy above 7).
    pub high_entropy: bool,
}

/// At most this much of the trailing data is inspected.
const MAX_TAIL: usize = 1024 * 1024;
const ENTROPY_SAMPLE: usize = 64 * 1024;
/// Below this many bytes, entropy cannot meaningfully reach 7 anyway.
const MIN_ENTROPY_LEN: usize = 128;
const HIGH_ENTROPY: f64 = 7.0;

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum()
}

fn rfind(data: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || data.len() < needle.len() {
        return None;
    }
    data.windows(needle.len()).rposition(|w| w == needle)
}

/// Offset just past the last byte that belongs to the container, when the format
/// has a trustworthy end marker. Formats without one return `None`.
fn logical_eof(data: &[u8]) -> Option<usize> {
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        // JPEG: the last end-of-image marker.
        return rfind(data, &[0xFF, 0xD9]).map(|p| p + 2);
    }
    if data.starts_with(PNG) {
        // PNG: the IEND chunk, type and CRC included.
        return rfind(data, b"IEND").filter(|p| p + 8 <= data.len()).map(|p| p + 8);
    }
    if data.starts_with(b"%PDF") {
        // PDF: the last end-of-file comment.
        return rfind(data, b"%%EOF").map(|p| p + 5);
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return data.iter().rposition(|&b| b == 0x3B).map(|p| p + 1);
    }
    if is_zip(data) {
        // End of central directory record, plus its optional comment. The last
        // record wins: a nested zip stored inside a jar must not cut the outer one.
        let search = data.len().saturating_sub(22 + u16::MAX as usize);
        let eocd = rfind(&data[search..], b"PK\x05\x06").map(|p| search + p)?;
        let comment = data
            .get(eocd + 20..eocd + 22)
            .map_or(0, |c| u16::from_le_bytes([c[0], c[1]]) as usize);
        return Some((eocd + 22 + comment).min(data.len()));
    }
    None
}

fn is_padding(b: u8) -> bool {
    matches!(b, 0 | b'\t' | b'\r' | b'\n' | b' ')
}

fn starts_ci(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && data[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Looks for a second file hidden after the logical end of the first: a program,
/// an archive or a script appended to an image, a document or an archive. The tail
/// inspection is bounded, so a huge trailing blob costs no more than a small one.
pub fn appended(data: &[u8]) -> Option<Appended> {
    let offset = logical_eof(data)?;
    let tail = data.get(offset..)?;
    let tail = &tail[..tail.len().min(MAX_TAIL)];
    // Zeroes and whitespace before a payload are common (alignment, padding).
    let start = tail.iter().position(|&b| !is_padding(b))?;
    let payload = &tail[start..];

    let kind = if payload.starts_with(b"MZ") {
        Kind::Pe
    } else if is_zip(payload) {
        Kind::Zip
    } else if payload.starts_with(b"#!") || starts_ci(payload, b"<script") || starts_ci(payload, b"<html") {
        Kind::Script
    } else {
        Kind::Unknown
    };

    let sample = &payload[..payload.len().min(ENTROPY_SAMPLE)];
    let high_entropy = sample.len() >= MIN_ENTROPY_LEN && entropy(sample) > HIGH_ENTROPY;
    if kind == Kind::Unknown && !high_entropy {
        return None;
    }
    Some(Appended { offset, kind, high_entropy })
}

fn extension(name: &str) -> String {
    let file = name.rsplit(['\\', '/']).next().unwrap_or(name);
    file.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default()
}

/// Smuggling pages can be megabytes; only the start is read.
const MAX_TEXT: usize = 4 * 1024 * 1024;

fn bounded(text: &str) -> &str {
    if text.len() <= MAX_TEXT {
        return text;
    }
    let mut end = MAX_TEXT;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// True when `needle` appears in `text` with one of `exts` within `window` bytes after it.
fn near(text: &str, needle: &str, exts: &[&str], window: usize) -> bool {
    let mut from = 0;
    for _ in 0..64 {
        let Some(at) = text[from..].find(needle) else { return false };
        let at = from + at;
        let mut end = (at + needle.len() + window).min(text.len());
        while end > at && !text.is_char_boundary(end) {
            end -= 1;
        }
        let slice = &text[at..end];
        if exts.iter().any(|e| slice.contains(e)) {
            return true;
        }
        from = at + needle.len();
    }
    false
}

fn push_reason(out: &mut Vec<Reason>, points: u32, fr: String, en: String) {
    if !out.iter().any(|seen| seen.fr == fr) {
        out.push(Reason { points, fr, en });
    }
}

/// A file the browser would treat as a web page or a vector image.
fn is_web(name: &str, low: &str) -> bool {
    matches!(extension(name).as_str(), "html" | "htm" | "svg" | "xhtml" | "xht" | "hta" | "mht" | "mhtml")
        || low.contains("<svg")
}

/// Executable or disk-image extensions a `download` link may carry that the web
/// rules in `rules.json` do not already name (they cover exe, bat, msi, scr, jar, cmd).
const DOWNLOAD_EXTS: [&str; 10] =
    [".iso", ".img", ".vhd", ".vhdx", ".lnk", ".ps1", ".hta", ".wsf", ".vbe", ".jse"];

/// A loop that XORs character codes and turns the result back into data. Hashing a string
/// also XORs its character codes, but builds nothing out of them.
fn xor_decodes(low: &str) -> bool {
    static XOR: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"charcodeat\([^;\n]{0,60}\)\s*\)?\s*\^|\^\s*\(?[^;\n]{0,60}charcodeat\(").expect("xor shape")
    });
    XOR.find_iter(low).any(|found| {
        let mut from = found.start().saturating_sub(250);
        while !low.is_char_boundary(from) {
            from -= 1;
        }
        let mut to = (found.end() + 250).min(low.len());
        while !low.is_char_boundary(to) {
            to += 1;
        }
        let around = &low[from..to];
        around.contains("fromcharcode") || around.contains("uint8array")
    })
}

/// HTML/SVG smuggling: a web page that decodes a hidden blob and hands it to the
/// browser as a download, or an SVG image that carries script.
pub fn smuggling(name: &str, text: &str) -> Vec<Reason> {
    let text = bounded(text);
    let low = text.to_lowercase();
    if !is_web(name, &low) {
        return Vec::new();
    }
    let has = |needle: &str| low.contains(needle);
    let mut out = Vec::new();

    // Base64 blob decoded into bytes, wrapped in a Blob and saved.
    if has("atob(")
        && (has("uint8array") || has("arraybuffer"))
        && (has("blob") || has("createobjecturl") || has("mssave"))
    {
        push_reason(
            &mut out,
            8,
            "Un contenu caché est décodé (base64) puis assemblé en fichier par le navigateur (HTML smuggling)".into(),
            "Hidden content is decoded (base64) then assembled into a file by the browser (HTML smuggling)".into(),
        );
    }
    // Offering a file made in the page is how every "export" button works. It counts when
    // the content was decoded from something hidden, or the file is one that can run.
    let hidden = has("atob(") || xor_decodes(&low);
    let runnable = near(&low, "download", &DOWNLOAD_EXTS, 300)
        || near(&low, "download", &[".exe", ".msi", ".scr", ".bat", ".cmd", ".dll", ".vbs"], 300);
    if has("createobjecturl") && has("blob") && has("download") && (hidden || runnable) {
        push_reason(
            &mut out,
            6,
            "Un fichier est fabriqué en mémoire puis proposé au téléchargement".into(),
            "A file is built in memory then offered for download".into(),
        );
    }
    if has("mssaveoropenblob") || has("mssaveblob") {
        push_reason(
            &mut out,
            7,
            "Enregistre un fichier directement depuis la page (msSaveBlob)".into(),
            "Saves a file straight from the page (msSaveBlob)".into(),
        );
    }

    // Byte-by-byte decoders: XOR over character codes, AES through a JS library.
    if xor_decodes(&low) {
        push_reason(
            &mut out,
            7,
            "Boucle de décodage XOR sur des codes de caractères".into(),
            "XOR decoding loop over character codes".into(),
        );
    }
    if (has("cryptojs") || has("crypto.subtle"))
        && has("decrypt")
        && (has("fromcharcode") || has("uint8array") || has("atob"))
    {
        push_reason(
            &mut out,
            6,
            "Déchiffre (AES) un contenu caché dans la page".into(),
            "Decrypts (AES) content hidden in the page".into(),
        );
    }

    // A download link for a program or a disk image.
    if near(&low, "download", &DOWNLOAD_EXTS, 300) {
        push_reason(
            &mut out,
            6,
            "Lien qui télécharge un programme ou une image disque".into(),
            "Link that downloads a program or a disk image".into(),
        );
    }

    // SVG images execute their script when opened in a browser. A page or script that only
    // draws an inline icon is not an SVG image.
    let start = low.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if extension(name) == "svg" || start.starts_with("<svg") || (start.starts_with("<?xml") && has("<svg")) {
        if has("<script") {
            push_reason(
                &mut out,
                8,
                "Du code script est caché dans une image SVG".into(),
                "Script code is hidden inside an SVG image".into(),
            );
        }
        if has("onload") {
            push_reason(
                &mut out,
                5,
                "Le code se déclenche au chargement de l'image SVG".into(),
                "Code runs when the SVG image loads".into(),
            );
        }
        if has("foreignobject") {
            push_reason(
                &mut out,
                7,
                "Du HTML est caché dans l'image SVG (foreignObject)".into(),
                "HTML is hidden inside the SVG image (foreignObject)".into(),
            );
        }
        if has("data:") && (has("base64") || has("application/")) {
            push_reason(
                &mut out,
                7,
                "Charge un contenu encodé par une adresse data: dans le SVG".into(),
                "Loads encoded content through a data: URI in the SVG".into(),
            );
        }
    }
    out
}

fn kind_fr(kind: Kind) -> &'static str {
    match kind {
        Kind::Pe => "programme Windows",
        Kind::Script => "script",
        Kind::Lnk => "raccourci Windows",
        Kind::Zip => "archive ZIP",
        Kind::SevenZip => "archive 7-Zip",
        Kind::Rar => "archive RAR",
        Kind::Cab => "archive CAB",
        Kind::Iso => "image ISO",
        _ => "fichier exécutable",
    }
}

fn kind_en(kind: Kind) -> &'static str {
    match kind {
        Kind::Pe => "Windows program",
        Kind::Script => "script",
        Kind::Lnk => "Windows shortcut",
        Kind::Zip => "ZIP archive",
        Kind::SevenZip => "7-Zip archive",
        Kind::Rar => "RAR archive",
        Kind::Cab => "CAB archive",
        Kind::Iso => "ISO image",
        _ => "executable file",
    }
}

/// Names that promise harmless content.
fn document_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt" | "md"
            | "log"
            | "csv"
            | "json"
            | "xml"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "webp"
            | "ico"
            | "tif"
            | "tiff"
            | "mp3"
            | "mp4"
            | "avi"
            | "mkv"
            | "mov"
            | "wav"
            | "pdf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "rtf"
            | "odt"
            | "ods"
            | "odp"
    )
}

/// The extensions `scan.rs` treats as harmless: a program wearing one of those
/// names is already reported by `Heuristic.DisguisedProgram`.
const HARMLESS: [&str; 12] = ["jpg", "jpeg", "png", "gif", "bmp", "pdf", "txt", "mp3", "mp4", "avi", "doc", "csv"];

/// A name that contradicts the content: an active file or an archive wearing a
/// document's extension. Cases already covered by `scan.rs` return `None`.
pub fn masquerade(name: &str, data: &[u8]) -> Option<Reason> {
    let ext = extension(name);
    if ext.is_empty() || !document_ext(&ext) {
        return None;
    }
    let kind = sniff(data);

    if matches!(kind, Kind::Pe | Kind::Script | Kind::Lnk) {
        // A Windows program with a harmless document name is reported by scan.rs.
        if kind == Kind::Pe && HARMLESS.contains(&ext.as_str()) {
            return None;
        }
        return Some(Reason {
            points: 8,
            fr: format!("Le contenu est un {} actif, pas un fichier .{ext}", kind_fr(kind)),
            en: format!("The content is an active {}, not a .{ext} file", kind_en(kind)),
        });
    }

    // Office and OpenDocument files are zip archives by design.
    let archive_ok = matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp");
    let document_like = matches!(
        ext.as_str(),
        "txt" | "csv" | "json" | "xml" | "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "mp3" | "mp4" | "avi" | "pdf"
    );
    if matches!(kind, Kind::Zip | Kind::SevenZip | Kind::Rar | Kind::Cab | Kind::Iso) && document_like && !archive_ok {
        return Some(Reason {
            points: 6,
            fr: format!("Le contenu est en réalité une {}, derrière l'extension .{ext}", kind_fr(kind)),
            en: format!("The content is really a {}, behind the .{ext} extension", kind_en(kind)),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png() -> Vec<u8> {
        let mut v = PNG.to_vec();
        v.extend_from_slice(&13u32.to_be_bytes());
        v.extend_from_slice(b"IHDR");
        v.extend_from_slice(&[0u8; 13]);
        v.extend_from_slice(&[0u8; 4]); // CRC, not verified here
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(b"IEND");
        v.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        v
    }

    fn jpeg() -> Vec<u8> {
        vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0xFF, 0xD9]
    }

    fn pdf() -> Vec<u8> {
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF".to_vec()
    }

    fn empty_zip() -> Vec<u8> {
        let mut v = b"PK\x05\x06".to_vec();
        v.extend_from_slice(&[0u8; 18]);
        v
    }

    fn zip_with_comment() -> Vec<u8> {
        let mut v = b"PK\x05\x06".to_vec();
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(&3u16.to_le_bytes());
        v.extend_from_slice(b"hi!");
        v
    }

    #[test]
    fn magic_bytes_are_recognised() {
        assert_eq!(sniff(b"MZ\x90\x00"), Kind::Pe);
        assert_eq!(sniff(b"PK\x03\x04"), Kind::Zip);
        assert_eq!(sniff(b"PK\x05\x06"), Kind::Zip);
        assert_eq!(sniff(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]), Kind::SevenZip);
        assert_eq!(sniff(b"Rar!\x1a\x07\x00"), Kind::Rar);
        assert_eq!(sniff(b"MSCF"), Kind::Cab);
        assert_eq!(sniff(b"%PDF-1.7"), Kind::Pdf);
        assert_eq!(sniff(b"\x7fELF"), Kind::Elf);
        assert_eq!(sniff(LNK), Kind::Lnk);
        assert_eq!(sniff(OLE2), Kind::Ole2);
        assert_eq!(sniff(ONE_NOTE), Kind::OneNote);
        assert_eq!(sniff(b"#!/bin/sh\n"), Kind::Script);
        assert_eq!(sniff(b"hello world\n"), Kind::Text);
        assert_eq!(sniff(b""), Kind::Unknown);
        assert_eq!(sniff(&[0u8; 16]), Kind::Unknown);
        let mut iso = vec![0u8; 0x8006];
        iso[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_eq!(sniff(&iso), Kind::Iso);
        // Truncated magics never panic and are never mistaken for the full one.
        for magic in [b"MZ".as_slice(), b"PK\x03\x04", b"%PDF", b"\x7fELF", b"MSCF", OLE2, ONE_NOTE, LNK] {
            for n in 0..magic.len() {
                let _ = sniff(&magic[..n]);
            }
            assert_ne!(sniff(&magic[..magic.len() - 1]), Kind::Pe);
        }
    }

    #[test]
    fn appended_program_after_png() {
        let mut data = png();
        let len = data.len();
        data.extend_from_slice(b"MZ\x90\x00\x03\x00\x00\x00");
        let found = appended(&data).expect("the program after the image is seen");
        assert_eq!(found.kind, Kind::Pe);
        assert_eq!(found.offset, len);
        assert!(!found.high_entropy);
    }

    #[test]
    fn appended_archive_after_pdf() {
        let mut data = pdf();
        let len = data.len();
        data.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00");
        let found = appended(&data).expect("the zip after the pdf is seen");
        assert_eq!(found.kind, Kind::Zip);
        assert_eq!(found.offset, len);
    }

    #[test]
    fn appended_encrypted_data_is_high_entropy() {
        let mut data = png();
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        for _ in 0..512 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            data.push((x >> 33) as u8);
        }
        let found = appended(&data).expect("random-looking data after the image is seen");
        assert!(found.high_entropy);
        assert_eq!(found.kind, Kind::Unknown);
    }

    #[test]
    fn clean_files_have_nothing_appended() {
        assert!(appended(&png()).is_none());
        assert!(appended(&jpeg()).is_none());
        assert!(appended(&pdf()).is_none());
        assert!(appended(&empty_zip()).is_none());
        assert!(appended(&zip_with_comment()).is_none());
        // Trailing whitespace is not a payload.
        let mut padded = pdf();
        padded.extend_from_slice(b"\r\n\n");
        assert!(appended(&padded).is_none());
    }

    #[test]
    fn truncated_inputs_do_not_panic() {
        assert!(appended(b"").is_none());
        assert!(appended(b"%PDF-").is_none());
        assert!(appended(&png()[..12]).is_none());
        assert!(appended(&jpeg()[..6]).is_none());
        assert!(appended(b"PK\x03\x04\x14").is_none());
        assert!(appended(b"GIF89a").is_none());
        // A PNG cut inside its IEND chunk is not treated as ended.
        let cut = png();
        assert!(appended(&cut[..cut.len() - 2]).is_none());
    }

    #[test]
    fn html_smuggling_is_seen() {
        let page = r#"<html><body><script>
            var b = atob('TVqQAAMAAAAEAAAA');
            var bytes = new Uint8Array(b.length);
            for (var i = 0; i < b.length; i++) { bytes[i] = b.charCodeAt(i); }
            var blob = new Blob([bytes], {type: 'application/octet-stream'});
            var url = URL.createObjectURL(blob);
            var a = document.createElement('a'); a.href = url; a.download = 'invoice.pdf';
            a.click();
        </script></body></html>"#;
        let reasons = smuggling("invoice.html", page);
        assert!(reasons.iter().any(|r| r.points >= 8), "{reasons:?}");
        assert!(smuggling("hello.html", "<html><body>Hello</body></html>").is_empty());
        // Not a web page: the same text in a .txt is left to the script rules.
        assert!(smuggling("notes.txt", page).is_empty());
        // A download link for a disk image, but not one rules.json already covers.
        assert!(!smuggling("page.html", r##"<a href="#" download="setup.iso">Get it</a>"##).is_empty());
        assert!(smuggling("page.html", r##"<a href="#" download="setup.exe">Get it</a>"##).is_empty());
    }

    #[test]
    fn svg_with_script_is_seen() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">
            <script>fetch('https://example.com')</script>
            <foreignObject><body xmlns="http://www.w3.org/1999/xhtml">hi</body></foreignObject>
        </svg>"#;
        let reasons = smuggling("picture.svg", svg);
        assert!(reasons.iter().any(|r| r.en.contains("SVG")), "{reasons:?}");
        assert!(smuggling("picture.svg", r#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"#).is_empty());
    }

    #[test]
    fn masquerade_is_reported_only_when_scan_does_not() {
        // A Windows program wearing a harmless document name: scan.rs reports it.
        assert!(masquerade("photo.jpg", b"MZ\x90\x00fake").is_none());
        // But not a zip disguised as a picture or a document.
        assert!(masquerade("photo.jpg", b"PK\x03\x04rest").is_some());
        assert!(masquerade("invoice.pdf", b"PK\x03\x04rest").is_some());
        assert!(masquerade("readme.txt", b"#!/bin/sh\necho hi").is_some());
        assert!(masquerade("notes.txt", b"just some text").is_none());
        assert!(masquerade("program.exe", b"MZ\x90\x00").is_none());
        // docx is a zip by design.
        assert!(masquerade("holiday.docx", b"PK\x03\x04rest").is_none());
        assert!(masquerade("no-extension", b"MZ").is_none());
    }
}
