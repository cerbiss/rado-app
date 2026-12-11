//! Uncovers what scripts and programs try to hide, so the rules can read it.
//!
//! [`unmask`] finds the first few layers for a command line; [`unwrap_deep`] keeps peeling a file
//! for up to six layers, with hard size limits so a malformed input can never run away.

use std::collections::HashSet;
use std::io::Read;
use std::sync::LazyLock;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::Regex;

const MAX_BLOBS: usize = 24;
const MAX_LAYER: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hidden {
    /// `powershell -EncodedCommand …`
    Command,
    Base64,
    /// Strings glued together or spelled out with `[char]` codes.
    Pieces,
}

pub struct Layer {
    pub how: Hidden,
    pub text: String,
}

/// Everything found below the surface of a script.
#[derive(Default)]
pub struct Unmasked {
    pub layers: Vec<Layer>,
    /// A program carried inside the text as base64.
    pub program: Option<Vec<u8>>,
}

static ENCODED: LazyLock<Regex> = LazyLock::new(|| {
    // PowerShell accepts any unambiguous prefix of -EncodedCommand.
    Regex::new(r#"(?i)[-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+["']?([A-Za-z0-9+/]{16,}={0,2})"#).unwrap()
});
static BLOB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{40,}={0,2}").unwrap());
static CHARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:(?:\[char\]|chr\w?\()\s*\d{1,3}\s*\)?\s*[+&,]?\s*){5,}").unwrap());
static NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{1,3}").unwrap());
static JOINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["']\s*(?:\+|&(?:\s*_\s*)?)\s*["']"#).unwrap());

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    if text.len() > MAX_LAYER * 2 {
        return None;
    }
    STANDARD_NO_PAD.decode(text).ok().or_else(|| STANDARD.decode(text).ok())
}

fn utf16le(data: &[u8]) -> String {
    let units = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

fn utf16be(data: &[u8]) -> String {
    let units = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
    char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

/// Decoded bytes as text, if they read like text (UTF-8 or UTF-16).
fn readable(data: &[u8]) -> Option<String> {
    let looks_wide = data.len() > 3 && data.chunks_exact(2).take(64).filter(|c| c[1] == 0).count() * 10 >= data.len().min(128) / 2 * 8;
    let text = if looks_wide { utf16le(data) } else { std::str::from_utf8(data).ok()?.to_owned() };
    let sample = text.chars().take(400);
    let (total, odd) = sample.fold((0, 0), |(n, bad), c| (n + 1, bad + usize::from(c.is_control() && !c.is_whitespace() || c == '\u{FFFD}')));
    (total >= 6 && odd * 20 <= total).then_some(text)
}

/// Runs of UTF-16 text inside a binary file, such as a shortcut or a program.
pub fn wide_strings(data: &[u8]) -> String {
    let mut out = String::new();
    // Strings may start on either byte of a pair.
    for shift in 0..2 {
        let mut run = String::new();
        for pair in data.get(shift..).unwrap_or_default().chunks_exact(2) {
            if pair[1] == 0 && (0x20..0x7f).contains(&pair[0]) {
                run.push(pair[0] as char);
            } else {
                if run.len() >= 5 {
                    out.push_str(&run);
                    out.push('\n');
                }
                run.clear();
            }
        }
        if run.len() >= 5 {
            out.push_str(&run);
            out.push('\n');
        }
        if out.len() > MAX_LAYER {
            break;
        }
    }
    out
}

fn peel(text: &str, found: &mut Unmasked, depth: u8) {
    let mut new = Vec::new();
    let mut seen_at = Vec::new();

    for capture in ENCODED.captures_iter(text).take(MAX_BLOBS) {
        let blob = capture.get(1).unwrap();
        seen_at.push(blob.start());
        if let Some(decoded) = decode_base64(blob.as_str()) {
            new.push(Layer { how: Hidden::Command, text: utf16le(&decoded) });
        }
    }
    for blob in BLOB.find_iter(text).filter(|m| !seen_at.contains(&m.start())).take(MAX_BLOBS) {
        let Some(decoded) = decode_base64(blob.as_str()) else { continue };
        if decoded.starts_with(b"MZ") && decoded.len() > 256 {
            found.program.get_or_insert(decoded);
        } else if let Some(text) = readable(&decoded) {
            new.push(Layer { how: Hidden::Base64, text });
        }
    }

    let mut rebuilt = String::new();
    for run in CHARS.find_iter(text).take(MAX_BLOBS) {
        let spelled: String = NUMBER
            .find_iter(run.as_str())
            .filter_map(|n| n.as_str().parse::<u32>().ok().and_then(char::from_u32))
            .collect();
        rebuilt.push_str(&spelled);
        rebuilt.push('\n');
    }
    if JOINT.find_iter(text).take(3).count() == 3 || text.matches('`').count() >= 6 {
        rebuilt.push_str(&JOINT.replace_all(text, "").replace('`', ""));
    }
    if !rebuilt.trim().is_empty() {
        new.push(Layer { how: Hidden::Pieces, text: rebuilt });
    }

    for layer in new {
        if layer.text.len() > MAX_LAYER || found.layers.len() >= MAX_BLOBS {
            continue;
        }
        // Layers are often wrapped twice.
        if depth < 2 && layer.how != Hidden::Pieces {
            peel(&layer.text, found, depth + 1);
        }
        found.layers.push(layer);
    }
}

pub fn unmask(text: &str) -> Unmasked {
    let mut found = Unmasked::default();
    peel(text, &mut found, 0);
    found
}

// ---------------------------------------------------------------------------
// Deep unwrapping
// ---------------------------------------------------------------------------

/// Largest input accepted by [`unwrap_deep`].
const MAX_INPUT: usize = 8 << 20;
/// Largest text a single layer may produce.
const MAX_OUTPUT: usize = 2 << 20;
/// Layers opened at most: deeper nesting is left alone.
const MAX_DEPTH: usize = 6;

/// One layer uncovered by [`unwrap_deep`]: what it was (`kind`) and what it became (`text`).
///
/// The older [`Layer`] keeps its original shape for the existing callers, so deep layers have
/// their own type.
#[derive(Debug, Clone)]
pub struct DeepLayer {
    pub kind: &'static str,
    pub text: String,
}

static DEEP_B64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_-]{40,}={0,2}").unwrap());
static HEX_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:0x[0-9a-f]{1,2}\s*,\s*){2,}0x[0-9a-f]{1,2}").unwrap());
static HEX_NUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)0x([0-9a-f]{1,2})").unwrap());
static DEC_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:\d{1,3}\s*,\s*){7,}\d{1,3}").unwrap());
static ESC_HEX_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:\\x[0-9a-f]{2}){4,}").unwrap());
static ESC_HEX_NUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\\x([0-9a-f]{2})").unwrap());
static CHAR_ARRAY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:\[char\]\s*\d{1,7}\s*[+&,]?\s*){3,}").unwrap());
static CODE_NUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{1,7}").unwrap());
static FROM_CHAR_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)String\.fromCharCode\s*\(([^)]{0,4096})\)").unwrap());
static CHR_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bChrW?\s*\(\s*(\d{1,7})\s*\)").unwrap());
static FORMAT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?s)"((?:[^"\\]|\\.){1,2000})"\s*-f\s*((?:'[^']*'|"[^"]*")(?:\s*,\s*(?:'[^']*'|"[^"]*")){0,32})"#).unwrap());
static FORMAT_ARG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"'([^']*)'|"([^"]*)""#).unwrap());
static FORMAT_SLOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{(\d+)(?:\s*[,:][^}]{0,32})?\}").unwrap());
static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.)*""#).unwrap());
static JOIN_GAP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*[+&]\s*$").unwrap());
static ENV_CMD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"%([A-Za-z_][A-Za-z0-9_]*(?:\([^)%]{0,64}\))?):~(-?\d+)(?:,(-?\d+))?%").unwrap());
static ENV_PS_RANGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\$env:([A-Za-z_][A-Za-z0-9_]*)\[(-?\d+)\.\.(-?\d+)\]").unwrap());
static ENV_PS_SUB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\$env:([A-Za-z_][A-Za-z0-9_]*)\.Substring\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\)").unwrap());
static XOR_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:-bxor|\bxor)\s+(?:0x([0-9a-f]{1,2})|(\d{1,3}))").unwrap());
static INFLATE_HINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)gzipstream|deflatestream").unwrap());

/// Unwraps up to six layers of encoding from a file's bytes.
///
/// `ext` is the file extension, used as a hint: shortcuts (`lnk`, `url`) are always read for
/// their UTF-16 contents, and plain text extensions skip the wide-string pass.
pub fn unwrap_deep(data: &[u8], ext: &str) -> Vec<DeepLayer> {
    let Some(text) = initial_text(data, ext) else { return Vec::new() };
    let mut seen = HashSet::new();
    seen.insert(text.clone());
    let mut layers = Vec::new();
    let backticks = !template_literals(ext) || escapes_inside_words(&text);
    walk(&text, &mut layers, &mut seen, 0, backticks);
    layers
}

/// The text view of a file: itself when it is text, otherwise the text runs inside it.
fn initial_text(data: &[u8], ext: &str) -> Option<String> {
    if data.len() > MAX_INPUT {
        return None;
    }
    let text = match data {
        [0xFF, 0xFE, rest @ ..] => Some(utf16le(rest)),
        [0xFE, 0xFF, rest @ ..] => Some(utf16be(rest)),
        [0xEF, 0xBB, 0xBF, rest @ ..] => std::str::from_utf8(rest).ok().map(str::to_owned),
        _ => std::str::from_utf8(data).ok().map(str::to_owned),
    };
    if let Some(text) = text {
        return Some(truncate(text, MAX_INPUT));
    }
    // Not text: keep the wide strings (shortcuts, resources) and the raw runs.
    let text_ext = matches!(
        ext,
        "txt" | "ps1" | "psm1" | "bat" | "cmd" | "js" | "jse" | "vbs" | "vbe" | "wsf" | "wsh" | "htm" | "html" | "hta" | "xml" | "json" | "md"
    );
    let wide = if matches!(ext, "lnk" | "url") || !text_ext { wide_strings(data) } else { String::new() };
    let raw = String::from_utf8_lossy(data);
    let joined = if wide.is_empty() { raw.into_owned() } else { format!("{wide}\n{raw}") };
    let joined = truncate(joined, MAX_INPUT);
    (!joined.trim().is_empty()).then_some(joined)
}

fn truncate(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

/// File types where a backtick opens a string, so removing it undoes nothing.
fn template_literals(ext: &str) -> bool {
    matches!(ext, "js" | "jse" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "htm" | "html" | "md" | "json")
}

/// PowerShell hidden in such a file puts its backticks inside words: ``p`ow`ershell``.
fn escapes_inside_words(text: &str) -> bool {
    let bytes = text.as_bytes();
    let total = bytes.iter().filter(|&&b| b == b'`').count();
    let inside = bytes.windows(3).filter(|w| w[1] == b'`' && w[0].is_ascii_alphabetic() && w[2].is_ascii_alphabetic()).count();
    inside >= 2 && inside * 4 >= total
}

/// Opens one layer, then the next, keeping only new and bounded texts.
fn walk(text: &str, layers: &mut Vec<DeepLayer>, seen: &mut HashSet<String>, depth: usize, backticks: bool) {
    if depth >= MAX_DEPTH || layers.len() >= MAX_DEPTH {
        return;
    }
    for (kind, decoded) in decode_all(text) {
        if layers.len() >= MAX_DEPTH {
            return;
        }
        if decoded.len() > MAX_OUTPUT || decoded.trim().is_empty() || decoded == text || !seen.insert(decoded.clone()) {
            continue;
        }
        if kind == "backtick" && !backticks {
            continue;
        }
        layers.push(DeepLayer { kind, text: decoded.clone() });
        walk(&decoded, layers, seen, depth + 1, backticks);
    }
}

type Decoder = fn(&str) -> Option<(&'static str, String)>;

fn decode_all(text: &str) -> Vec<(&'static str, String)> {
    const DECODERS: [Decoder; 9] =
        [deep_base64, deep_hex, deep_inflate, deep_backtick, deep_decimal, deep_format, deep_concat, deep_env_slice, deep_xor];
    DECODERS.iter().filter_map(|decode| decode(text)).collect()
}

fn decode_base64_any(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() < 4 || text.len() > MAX_OUTPUT / 3 * 4 + 8 {
        return None;
    }
    [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD].iter().find_map(|engine| engine.decode(text).ok())
}

/// Base64 blobs of a text, the whole text first, then the longest runs.
fn base64_blobs(text: &str) -> Vec<&str> {
    let trimmed = text.trim();
    let mut blobs: Vec<&str> = Vec::new();
    let whole = trimmed.len() >= 16
        && trimmed.len() <= MAX_OUTPUT / 3 * 4 + 8
        && trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '='));
    if whole {
        blobs.push(trimmed);
    }
    let mut found: Vec<&str> = DEEP_B64.find_iter(text).map(|m| m.as_str()).take(MAX_BLOBS * 2).collect();
    found.sort_by_key(|b| std::cmp::Reverse(b.len()));
    for blob in found.into_iter().take(MAX_BLOBS) {
        if !blobs.contains(&blob) {
            blobs.push(blob);
        }
    }
    blobs
}

fn deep_base64(text: &str) -> Option<(&'static str, String)> {
    for blob in base64_blobs(text) {
        let Some(decoded) = decode_base64_any(blob) else { continue };
        if let Some(out) = readable_or_inflated(&decoded) {
            if out != text && !out.trim().is_empty() {
                return Some(("base64", out));
            }
        }
    }
    None
}

/// Decoded bytes as text, gunzipping or inflating first when they are compressed.
fn readable_or_inflated(data: &[u8]) -> Option<String> {
    if let Some(text) = readable(data) {
        return Some(text);
    }
    inflate_bytes(data, false).and_then(|inflated| readable(&inflated))
}

fn read_limited(reader: impl Read, out: &mut Vec<u8>) -> Option<()> {
    let mut limited = reader.take((MAX_OUTPUT + 1) as u64);
    limited.read_to_end(out).ok()?;
    (out.len() <= MAX_OUTPUT).then_some(())
}

/// Inflates gzip or zlib data; raw deflate only when the caller knows it is deflate.
fn inflate_bytes(data: &[u8], allow_raw: bool) -> Option<Vec<u8>> {
    if data.len() < 2 {
        return None;
    }
    let mut out = Vec::new();
    if data.starts_with(&[0x1f, 0x8b]) {
        read_limited(GzDecoder::new(data), &mut out)?;
    } else if data[0] & 0x0f == 8 && u16::from_be_bytes([data[0], data[1]]) % 31 == 0 {
        read_limited(ZlibDecoder::new(data), &mut out)?;
    } else if allow_raw {
        read_limited(DeflateDecoder::new(data), &mut out)?;
    } else {
        return None;
    }
    (!out.is_empty()).then_some(out)
}

fn parse_hex_numbers(text: &str) -> Vec<u8> {
    HEX_NUM.captures_iter(text).filter_map(|c| u8::from_str_radix(&c[1], 16).ok()).collect()
}

fn parse_decimals(text: &str) -> Vec<u8> {
    CODE_NUM.find_iter(text).filter_map(|n| n.as_str().parse::<u16>().ok()).filter(|v| *v <= 255).map(|v| v as u8).collect()
}

/// Byte-array literals of a text: `0x..` lists and long decimal lists.
fn byte_arrays(text: &str, limit: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for run in HEX_RUN.find_iter(text).take(limit) {
        let bytes = parse_hex_numbers(run.as_str());
        if bytes.len() >= 3 {
            out.push(bytes);
        }
    }
    for run in DEC_RUN.find_iter(text).take(limit) {
        let bytes = parse_decimals(run.as_str());
        if bytes.len() >= 8 {
            out.push(bytes);
        }
    }
    out
}

fn longest_blob(text: &str) -> Option<&str> {
    DEEP_B64.find_iter(text).map(|m| m.as_str()).max_by_key(|b| b.len())
}

/// Bytes written as an array literal or as base64, nearest to the end of `text`.
fn literal_bytes_in(text: &str) -> Option<Vec<u8>> {
    if let Some(bytes) = byte_arrays(text, 8).pop() {
        return Some(bytes);
    }
    longest_blob(text).and_then(decode_base64_any)
}

fn deep_hex(text: &str) -> Option<(&'static str, String)> {
    for run in HEX_RUN.find_iter(text).take(4) {
        if let Some(out) = readable(&parse_hex_numbers(run.as_str())) {
            return Some(("hex", out));
        }
    }
    for run in ESC_HEX_RUN.find_iter(text).take(4) {
        let bytes: Vec<u8> = ESC_HEX_NUM.captures_iter(run.as_str()).filter_map(|c| u8::from_str_radix(&c[1], 16).ok()).collect();
        if let Some(out) = readable(&bytes) {
            return Some(("hex", out));
        }
    }
    None
}

/// `MemoryStream` fed with a literal array or base64, read through `GZipStream`/`DeflateStream`.
fn deep_inflate(text: &str) -> Option<(&'static str, String)> {
    if !INFLATE_HINT.is_match(text) {
        return None;
    }
    let mut candidates = byte_arrays(text, 4);
    if let Some(blob) = longest_blob(text).and_then(decode_base64_any) {
        candidates.push(blob);
    }
    for bytes in candidates {
        let kind = if bytes.starts_with(&[0x1f, 0x8b]) { "gzip" } else { "deflate" };
        if let Some(out) = inflate_bytes(&bytes, true).and_then(|d| readable(&d)) {
            return Some((kind, out));
        }
    }
    None
}

fn deep_decimal(text: &str) -> Option<(&'static str, String)> {
    let mut out = String::new();
    for run in CHAR_ARRAY.find_iter(text).take(4) {
        out.extend(CODE_NUM.find_iter(run.as_str()).filter_map(|n| n.as_str().parse::<u32>().ok()).filter_map(char::from_u32));
    }
    for capture in FROM_CHAR_CODE.captures_iter(text).take(4) {
        out.extend(CODE_NUM.find_iter(&capture[1]).filter_map(|n| n.as_str().parse::<u32>().ok()).filter_map(char::from_u32));
    }
    for capture in CHR_CALL.captures_iter(text).take(64) {
        if let Some(c) = capture[1].parse::<u32>().ok().and_then(char::from_u32) {
            out.push(c);
        }
    }
    (!out.trim().is_empty()).then_some(("decimal", out))
}

/// PowerShell backtick escapes: `` `n `` is a newline, `` `x `` is just `x`.
fn deep_backtick(text: &str) -> Option<(&'static str, String)> {
    if !text.contains('`') {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '`' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('a') => out.push('\u{7}'),
            Some('b') => out.push('\u{8}'),
            Some('e') => out.push('\u{1b}'),
            Some('f') => out.push('\u{c}'),
            Some('v') => out.push('\u{b}'),
            Some(other) => out.push(other),
            None => out.push('`'),
        }
    }
    (out != text).then_some(("backtick", out))
}

/// `"{1}{0}" -f 'a','b'` becomes `ba`.
fn deep_format(text: &str) -> Option<(&'static str, String)> {
    let capture = FORMAT.captures(text)?;
    let args: Vec<String> = FORMAT_ARG
        .captures_iter(&capture[2])
        .map(|c| c.get(1).or_else(|| c.get(2)).map(|m| m.as_str().to_owned()).unwrap_or_default())
        .collect();
    if args.is_empty() {
        return None;
    }
    let mut replaced = false;
    let out = FORMAT_SLOT.replace_all(&capture[1], |c: &regex::Captures| {
        let index: usize = c[1].parse().unwrap_or(usize::MAX);
        match args.get(index) {
            Some(arg) => {
                replaced = true;
                arg.clone()
            }
            None => c[0].to_owned(),
        }
    });
    let out = out.replace("{{", "{").replace("}}", "}");
    (replaced && out != text).then_some(("format", out))
}

fn unquote(lit: &str) -> String {
    let Some(quote) = lit.chars().next() else { return String::new() };
    let inner = lit.strip_prefix(quote).and_then(|l| l.strip_suffix(quote)).unwrap_or(lit);
    match quote {
        '\'' => inner.replace("''", "'"),
        _ => inner.replace("\\\"", "\"").replace("\\\\", "\\"),
    }
}

/// Glues runs of quoted strings joined by `+` or `&`: `'po'+'wer'+'shell'`.
fn deep_concat(text: &str) -> Option<(&'static str, String)> {
    let pieces: Vec<_> = QUOTED.find_iter(text).take(4096).collect();
    let mut out = String::new();
    let mut i = 0;
    while i < pieces.len() {
        let mut j = i;
        while j + 1 < pieces.len() && JOIN_GAP.is_match(&text[pieces[j].end()..pieces[j + 1].start()]) {
            j += 1;
        }
        if j > i {
            let folded: String = pieces[i..=j].iter().map(|m| unquote(m.as_str())).collect();
            if folded.len() >= 4 {
                out.push_str(&folded);
                out.push('\n');
            }
        }
        i = j + 1;
    }
    let out = out.trim_end().to_owned();
    (!out.is_empty()).then_some(("concat", out))
}

fn env_value(name: &str) -> Option<String> {
    if let Ok(value) = std::env::var(name) {
        return Some(value);
    }
    std::env::vars_os()
        .find(|(key, _)| key.to_string_lossy().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.to_string_lossy().into_owned())
}

/// `:~start,length` of cmd: negative offsets count from the end.
fn slice_chars(value: &str, start: i64, len: Option<i64>) -> String {
    let chars: Vec<char> = value.chars().collect();
    let n = chars.len() as i64;
    let start = if start < 0 { (n + start).max(0) } else { start.min(n) };
    let end = match len {
        None => n,
        Some(l) if l >= 0 => (start + l).min(n),
        Some(l) => (n + l).max(start),
    };
    chars[start as usize..end as usize].iter().collect()
}

/// PowerShell range indexing: `[2..4]` or a descending `[4..2]`.
fn range_chars(value: &str, a: i64, b: i64) -> String {
    let chars: Vec<char> = value.chars().collect();
    let n = chars.len() as i64;
    if n == 0 {
        return String::new();
    }
    let index = |i: i64| if i < 0 { n + i } else { i };
    let a = index(a).clamp(0, n - 1);
    let b = index(b).clamp(0, n - 1);
    if a <= b {
        chars[a as usize..=b as usize].iter().collect()
    } else {
        (b..=a).rev().map(|i| chars[i as usize]).collect()
    }
}

fn chars_slice(value: &str, start: usize, len: Option<usize>) -> String {
    value.chars().skip(start).take(len.unwrap_or(usize::MAX)).collect()
}

/// `%COMSPEC:~10,1%`, `$env:ComSpec[10..1]`, `$env:ComSpec.Substring(10,1)`.
fn deep_env_slice(text: &str) -> Option<(&'static str, String)> {
    let mut touched = false;
    let out = ENV_CMD.replace_all(text, |c: &regex::Captures| {
        let Some(value) = env_value(&c[1]) else { return c[0].to_owned() };
        touched = true;
        let start = c[2].parse().unwrap_or(0);
        let len = c.get(3).and_then(|m| m.as_str().parse().ok());
        slice_chars(&value, start, len)
    });
    let out = ENV_PS_RANGE.replace_all(&out, |c: &regex::Captures| {
        let Some(value) = env_value(&c[1]) else { return c[0].to_owned() };
        touched = true;
        range_chars(&value, c[2].parse().unwrap_or(0), c[3].parse().unwrap_or(0))
    });
    let out = ENV_PS_SUB.replace_all(&out, |c: &regex::Captures| {
        let Some(value) = env_value(&c[1]) else { return c[0].to_owned() };
        touched = true;
        chars_slice(&value, c[2].parse().unwrap_or(0), c.get(3).and_then(|m| m.as_str().parse().ok()))
    });
    (touched && out != text).then_some(("env-slice", out.into_owned()))
}

/// A single-byte XOR over a nearby literal array, base64 blob or string.
fn deep_xor(text: &str) -> Option<(&'static str, String)> {
    let key_capture = XOR_KEY.captures(text)?;
    let key = match (key_capture.get(1), key_capture.get(2)) {
        (Some(hex), _) => u8::from_str_radix(hex.as_str(), 16).ok()?,
        (_, Some(dec)) => u8::try_from(dec.as_str().parse::<u16>().ok()?).ok()?,
        _ => return None,
    };
    if key == 0 {
        return None;
    }
    let prefix = &text[..key_capture.get(0).map_or(0, |m| m.start())];
    let source = literal_bytes_in(prefix).or_else(|| QUOTED.find_iter(prefix).last().map(|m| unquote(m.as_str()).into_bytes()))?;
    if source.len() > MAX_OUTPUT {
        return None;
    }
    let out: Vec<u8> = source.iter().map(|b| b ^ key).collect();
    readable(&out).map(|text| ("xor", text))
}

/// Shannon entropy of the bytes, in bits per byte (0..8).
pub fn entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f32;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f32 / len;
            -p * p.log2()
        })
        .sum()
}

/// Whether a text looks like an encrypted, escaped or otherwise opaque blob rather than code.
///
/// Minified JS/CSS keeps bracket structure and reuses identifiers; a blob does neither.
pub fn looks_random(text: &str) -> bool {
    let bytes = text.as_bytes();
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.len() < 64 {
        return false;
    }
    let e = entropy(sample);
    let whitespace = sample.iter().filter(|b| b.is_ascii_whitespace()).count() as f32 / sample.len() as f32;

    let opens = sample.iter().filter(|&&b| matches!(b, b'(' | b'[' | b'{')).count();
    let closes = sample.iter().filter(|&&b| matches!(b, b')' | b']' | b'}')).count();

    let mut words: Vec<&[u8]> = sample.split(|b| !b.is_ascii_alphanumeric()).filter(|w| w.len() >= 2).collect();
    let total = words.len();
    words.sort_unstable();
    words.dedup();
    let repetition = if total == 0 { 1.0 } else { 1.0 - words.len() as f32 / total as f32 };

    let longest_run = sample.split(|b| b.is_ascii_whitespace()).map(<[u8]>::len).max().unwrap_or(0);
    let escapes = sample
        .windows(2)
        .filter(|w| (w[0] == b'\\' && matches!(w[1], b'x' | b'u' | b'n' | b'r' | b't')) || (w[0] == b'%' && w[1].is_ascii_hexdigit()))
        .count();
    let escape_ratio = escapes as f32 / sample.len() as f32;

    // Code has bracket structure and reuses words; a blob has neither.
    let code_like = opens + closes >= 2 && closes as f32 >= opens as f32 * 0.5 && repetition >= 0.02;
    let blob_like = longest_run >= 160 || escape_ratio >= 0.12 || (e >= 5.9 && whitespace <= 0.05);
    blob_like && !code_like
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    fn b64(text: &str) -> String {
        STANDARD.encode(text)
    }

    #[test]
    fn unmask_still_opens_encoded_commands() {
        let wide: Vec<u8> = "Write-Host hi".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let found = unmask(&format!("powershell -EncodedCommand {}", STANDARD.encode(wide)));
        assert_eq!(found.layers[0].how, Hidden::Command);
        assert_eq!(found.layers[0].text, "Write-Host hi");
    }

    #[test]
    fn base64_layer() {
        let secret = "powershell -c 'Invoke-Expression $payload'";
        let layers = unwrap_deep(b64(secret).as_bytes(), "txt");
        assert_eq!(layers[0].kind, "base64");
        assert_eq!(layers[0].text, secret);
    }

    #[test]
    fn base64_url_safe_layer() {
        let secret = ">>>>>> hidden url-safe payload";
        let encoded = URL_SAFE.encode(secret);
        assert!(encoded.contains('-'), "the sample must exercise the url-safe alphabet: {encoded}");
        let layers = unwrap_deep(encoded.as_bytes(), "txt");
        assert_eq!(layers[0].text, secret);
    }

    #[test]
    fn base64_utf16_layer() {
        let secret = "Write-Host 'wide secret'";
        let wide: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let layers = unwrap_deep(STANDARD.encode(wide).as_bytes(), "ps1");
        assert_eq!(layers[0].text, secret);
    }

    #[test]
    fn hex_layers() {
        let layers = unwrap_deep(br"0x68,0x65,0x6c,0x6c,0x6f,0x20,0x77,0x6f,0x72,0x6c,0x64", "txt");
        assert_eq!(layers[0].kind, "hex");
        assert_eq!(layers[0].text, "hello world");

        let layers = unwrap_deep(br"\x68\x65\x6c\x6c\x6f\x20\x77\x6f\x72\x6c\x64", "txt");
        assert_eq!(layers[0].text, "hello world");
    }

    #[test]
    fn decimal_layers() {
        let char_array = "[char]104+[char]101+[char]108+[char]108+[char]111";
        assert!(unwrap_deep(char_array.as_bytes(), "ps1").iter().any(|l| l.text == "hello"));

        let js = "String.fromCharCode(104,101,108,108,111)";
        assert!(unwrap_deep(js.as_bytes(), "js").iter().any(|l| l.text == "hello"));

        let vbs = "Chr(104)&Chr(101)&Chr(108)&Chr(108)&Chr(111)";
        assert!(unwrap_deep(vbs.as_bytes(), "vbs").iter().any(|l| l.text == "hello"));
    }

    #[test]
    fn backtick_layer() {
        let layers = unwrap_deep("p`owershell -c 'w`hoami'".as_bytes(), "ps1");
        assert!(layers.iter().any(|l| l.text == "powershell -c 'whoami'"), "{layers:?}");
    }

    #[test]
    fn format_layer() {
        let layers = unwrap_deep(r#""{1}{0}" -f 'a','b'"#.as_bytes(), "ps1");
        assert!(layers.iter().any(|l| l.text == "ba"), "{layers:?}");
    }

    #[test]
    fn concatenation_layer() {
        let layers = unwrap_deep("'po'+'wer'+'shell' -nop".as_bytes(), "ps1");
        assert!(layers.iter().any(|l| l.text == "powershell"), "{layers:?}");
    }

    #[test]
    fn environment_slices() {
        std::env::set_var("RADO_TEST_ENV", "ABCDEFGHIJ");
        for (text, ext) in [
            ("%RADO_TEST_ENV:~2,3%", "bat"),
            ("$env:RADO_TEST_ENV[2..4]", "ps1"),
            ("$env:RADO_TEST_ENV.Substring(2,3)", "ps1"),
        ] {
            let layers = unwrap_deep(text.as_bytes(), ext);
            assert!(layers.iter().any(|l| l.kind == "env-slice" && l.text == "CDE"), "{text}: {layers:?}");
        }
    }

    #[test]
    fn xor_layer() {
        let payload = "[byte[]](0x48,0x49,0x44,0x44,0x45,0x4E) | % { $_ -bxor 0x20 }";
        let layers = unwrap_deep(payload.as_bytes(), "ps1");
        assert!(layers.iter().any(|l| l.kind == "xor" && l.text == "hidden"), "{layers:?}");
    }

    #[test]
    fn gzip_base64_powershell_payload() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b64("compressed payload was here").as_bytes()).unwrap();
        let gz = encoder.finish().unwrap();
        let script = format!(
            "$ms = New-Object System.IO.MemoryStream(,[Convert]::FromBase64String('{}')); $gs = New-Object System.IO.GzipStream($ms, [System.IO.Compression.CompressionMode]::Decompress)",
            STANDARD.encode(&gz)
        );
        let layers = unwrap_deep(script.as_bytes(), "ps1");
        // The inner text is itself base64, so unwrapping must continue after decompression.
        assert!(layers.iter().any(|l| l.text == "compressed payload was here"), "{layers:?}");
    }

    #[test]
    fn gzip_byte_array_payload() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"$x = 'from a literal byte array'").unwrap();
        let gz = encoder.finish().unwrap();
        let decimal: Vec<String> = gz.iter().map(u8::to_string).collect();
        let script = format!(
            "$ms = New-Object System.IO.MemoryStream(, [byte[]]({})); $gs = New-Object System.IO.GzipStream($ms, 'Decompress')",
            decimal.join(",")
        );
        let layers = unwrap_deep(script.as_bytes(), "ps1");
        assert!(layers.iter().any(|l| l.text.contains("from a literal byte array")), "{layers:?}");
        assert!(layers.iter().any(|l| l.kind == "gzip"), "{layers:?}");
    }

    #[test]
    fn six_layer_cap() {
        let mut text = String::from("hello world");
        let mut chain = vec![text.clone()];
        for _ in 0..8 {
            text = STANDARD.encode(text.as_bytes());
            chain.push(text.clone());
        }
        let layers = unwrap_deep(text.as_bytes(), "txt");
        assert_eq!(layers.len(), MAX_DEPTH);
        // Eight nested encodings, six opened: the last layer is the text two encodings down.
        assert_eq!(layers.last().unwrap().text, chain[2]);
    }

    #[test]
    fn size_caps() {
        let too_big = vec![b'a'; MAX_INPUT + 1];
        assert!(unwrap_deep(&too_big, "txt").is_empty());

        // A layer over 2 MiB is dropped even though the input stays under 8 MiB.
        let big = "A".repeat(MAX_OUTPUT + 1);
        let encoded = STANDARD.encode(big.as_bytes());
        assert!(encoded.len() <= MAX_INPUT);
        assert!(unwrap_deep(encoded.as_bytes(), "txt").is_empty());
    }

    #[test]
    fn stops_when_nothing_progresses() {
        assert!(unwrap_deep(b"nothing hidden here, just a sentence", "txt").is_empty());
        // Base64 that decodes to binary is not a text layer.
        let binary = STANDARD.encode([0xffu8; 32]);
        assert!(unwrap_deep(binary.as_bytes(), "txt").is_empty());
    }

    #[test]
    fn entropy_measure() {
        assert_eq!(entropy(b""), 0.0);
        assert_eq!(entropy(b"aaaaaaaa"), 0.0);
        assert!((entropy(&[0, 1]) - 1.0).abs() < 1e-6);
        assert!((entropy(&[0, 1, 2, 3]) - 2.0).abs() < 1e-6);
    }

    #[test]
    fn random_looking() {
        let js = "function t(e){return e.map((function(e){return e*2}))}var n=t([1,2,3]);console.log(n),function r(e){if(e){return r(e-1)}return 0}";
        assert!(!looks_random(js));

        let mut blob = Vec::new();
        for i in 0..64u8 {
            blob.extend_from_slice(&Sha256::digest([i]));
        }
        assert!(looks_random(&STANDARD.encode(&blob)));
        assert!(looks_random(&blob.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    }
}
