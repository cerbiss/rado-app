//! Where a file came from: Mark-of-the-Web and NTFS alternate data streams.
//!
//! Browsers and mail clients store the Mark-of-the-Web in the `Zone.Identifier` alternate data
//! stream of a downloaded file. Everything here is read-only: the analysed file and its streams
//! are never modified.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::script::Reason;

/// Name of the stream that carries the Mark-of-the-Web.
const ZONE_STREAM: &str = "Zone.Identifier";

/// Extensions that should never hide inside a data stream.
const DANGEROUS_EXTENSIONS: &[&str] =
    &["exe", "dll", "ps1", "bat", "vbs", "js", "hta", "cmd", "scr", "lnk"];

/// Mark-of-the-Web: the zone the file came from, plus the URL it was downloaded from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Provenance {
    /// `ZoneId`: 0 local machine, 1 intranet, 2 trusted sites, 3 internet, 4 restricted sites.
    pub zone: Option<u32>,
    /// URL the file was downloaded from, when the writer recorded it.
    pub host_url: Option<String>,
    /// Page that linked to the file, when the writer recorded it.
    pub referrer_url: Option<String>,
}

/// One NTFS alternate data stream of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamInfo {
    /// Stream name, without the leading colon and the `:$DATA` type suffix.
    pub name: String,
    /// Size of the stream in bytes.
    pub size: u64,
}

/// Builds `path:name`, the Win32 spelling of an alternate data stream.
fn stream_path(path: &Path, name: &str) -> PathBuf {
    let mut raw: OsString = path.as_os_str().to_owned();
    raw.push(":");
    raw.push(name);
    PathBuf::from(raw)
}

/// Reads the `Zone.Identifier` stream of `path`. Returns `None` when the file carries no
/// Mark-of-the-Web, or when the stream holds nothing usable.
pub fn read(path: &Path) -> Option<Provenance> {
    let data = fs::read(stream_path(path, ZONE_STREAM)).ok()?;
    let p = parse(&decode(&data));
    (p.zone.is_some() || p.host_url.is_some() || p.referrer_url.is_some()).then_some(p)
}

/// Decodes the stream: UTF-8 by default, with a tolerated UTF-8 or UTF-16 BOM.
fn decode(data: &[u8]) -> String {
    match data {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(data).into_owned(),
    }
}

fn utf16(data: &[u8], read: fn([u8; 2]) -> u16) -> String {
    let units = data.chunks_exact(2).map(|c| read([c[0], c[1]]));
    char::decode_utf16(units).filter_map(Result::ok).collect()
}

/// Parses the INI content of a `Zone.Identifier` stream. Unknown sections, comments and
/// malformed lines are ignored; keys are case-insensitive.
fn parse(text: &str) -> Provenance {
    let mut p = Provenance::default();
    // Keys before any section header are accepted, for streams written without `[ZoneTransfer]`.
    let mut in_zone = true;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let name = header.split_once(']').map_or(header, |(name, _)| name);
            in_zone = name.trim().eq_ignore_ascii_case("ZoneTransfer");
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        if !in_zone {
            continue;
        }
        let value = value.trim().trim_matches('"');
        match key.trim().to_ascii_lowercase().as_str() {
            "zoneid" => p.zone = value.parse().ok().or(p.zone),
            "hosturl" if !value.is_empty() => p.host_url = Some(value.to_owned()),
            "referrerurl" if !value.is_empty() => p.referrer_url = Some(value.to_owned()),
            _ => {}
        }
    }
    p
}

/// Every alternate data stream of `path`, excluding the unnamed default stream.
#[cfg(windows)]
pub fn streams(path: &Path) -> Vec<StreamInfo> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
    };

    let mut out = Vec::new();
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut data = WIN32_FIND_STREAM_DATA::default();
    let buffer = std::ptr::from_mut(&mut data).cast::<core::ffi::c_void>();
    // SAFETY: `wide` is NUL-terminated and `buffer` points to a live, correctly sized struct.
    let find = unsafe { FindFirstStreamW(wide.as_ptr(), FindStreamInfoStandard, buffer, 0) };
    if find == INVALID_HANDLE_VALUE {
        return out;
    }
    loop {
        let raw = &data.cStreamName;
        let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
        let name = String::from_utf16_lossy(&raw[..len]);
        // Named data streams look like `:name:$DATA`; the default one is `::$DATA`.
        if let Some(name) = name.strip_prefix(':').and_then(|n| n.strip_suffix(":$DATA")) {
            if !name.is_empty() {
                out.push(StreamInfo { name: name.to_owned(), size: data.StreamSize.max(0) as u64 });
            }
        }
        // SAFETY: `find` is a live handle and `buffer` is still a valid out buffer.
        if unsafe { FindNextStreamW(find, buffer) } == 0 {
            break;
        }
    }
    // SAFETY: `find` came from FindFirstStreamW and is closed exactly once.
    unsafe { FindClose(find) };
    out
}

/// Every alternate data stream of `path`, excluding the unnamed default stream.
#[cfg(not(windows))]
pub fn streams(_path: &Path) -> Vec<StreamInfo> {
    Vec::new()
}

/// Whether a stream name carries an executable or script extension.
fn is_dangerous(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| DANGEROUS_EXTENSIONS.iter().any(|d| e.eq_ignore_ascii_case(d)))
}

/// Hidden executable or script payloads stored in alternate data streams.
pub fn hidden_payloads(path: &Path) -> Vec<Reason> {
    streams(path)
        .into_iter()
        .filter(|s| is_dangerous(&s.name))
        .map(|s| Reason {
            points: 6,
            fr: format!("Charge utile cachée dans un flux NTFS : {} ({} octets)", s.name, s.size),
            en: format!("Payload hidden in an NTFS stream: {} ({} bytes)", s.name, s.size),
        })
        .collect()
}

/// Extra risk points from where the file came from. A file from the internet (or a restricted
/// site) is worth more, especially when it carries no valid signature.
pub fn risk(p: &Provenance, unsigned: bool) -> u32 {
    match p.zone {
        // 3 internet, 4 restricted sites: both are untrusted origins.
        Some(3 | 4) => 2 + u32::from(unsigned),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_file() -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("rado-provenance-{}-{n}.bin", std::process::id()));
        fs::write(&path, b"rado").expect("temp file");
        path
    }

    /// Writes an alternate stream; returns false when the filesystem does not support it.
    fn write_stream(path: &Path, name: &str, data: &[u8]) -> bool {
        fs::write(stream_path(path, name), data).is_ok()
    }

    #[test]
    fn parses_zone_identifier_with_bom_crlf_and_garbage() {
        let text = "\u{feff}[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/setup.exe\r\n\
                    ReferrerUrl=https://example.com/\r\ngarbage\r\n[Other]\r\nZoneId=0\r\n";
        let p = parse(text);
        assert_eq!(p.zone, Some(3));
        assert_eq!(p.host_url.as_deref(), Some("https://example.com/setup.exe"));
        assert_eq!(p.referrer_url.as_deref(), Some("https://example.com/"));
    }

    #[test]
    fn parses_keys_without_section_and_quoted_values() {
        let p = parse("zoneid = 2\nHostUrl=\"about:internet\"\n");
        assert_eq!(p.zone, Some(2));
        assert_eq!(p.host_url.as_deref(), Some("about:internet"));
    }

    #[test]
    fn tolerates_garbage() {
        let p = parse("not an ini\n[ZoneTransfer]\nZoneId=not-a-number\nHostUrl=\n");
        assert_eq!(p, Provenance::default());
    }

    #[test]
    fn decodes_utf16() {
        let mut data = vec![0xFF, 0xFE];
        for unit in "[ZoneTransfer]\r\nZoneId=3".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(parse(&decode(&data)).zone, Some(3));
    }

    #[test]
    fn reads_zone_identifier_ads() {
        let file = temp_file();
        let content = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.org/a.exe\r\n";
        if write_stream(&file, ZONE_STREAM, content) {
            let p = read(&file).expect("provenance");
            assert_eq!(p.zone, Some(3));
            assert_eq!(p.host_url.as_deref(), Some("https://example.org/a.exe"));
        } else {
            eprintln!("alternate data streams unsupported here, skipping");
        }
        let _ = fs::remove_file(&file);
    }

    #[test]
    fn missing_stream_reads_none() {
        let file = temp_file();
        assert_eq!(read(&file), None);
        let _ = fs::remove_file(&file);
    }

    #[test]
    fn enumerates_streams_and_hidden_payloads() {
        let file = temp_file();
        if !write_stream(&file, "payload.exe", b"hello") {
            eprintln!("alternate data streams unsupported here, skipping");
            let _ = fs::remove_file(&file);
            return;
        }
        assert!(write_stream(&file, "notes.txt", b"abc"));
        let found = streams(&file);
        assert!(found.iter().any(|s| s.name == "payload.exe" && s.size == 5), "{found:?}");
        assert!(found.iter().any(|s| s.name == "notes.txt" && s.size == 3), "{found:?}");
        assert!(!found.iter().any(|s| s.name.is_empty()), "default stream must be skipped: {found:?}");
        let reasons = hidden_payloads(&file);
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(reasons[0].en.contains("payload.exe"));
        let _ = fs::remove_file(&file);
    }

    #[test]
    fn dangerous_extensions() {
        for name in
            ["evil.exe", "lib.DLL", "run.ps1", "x.bat", "x.vbs", "x.js", "x.hta", "x.cmd", "x.scr", "x.lnk"]
        {
            assert!(is_dangerous(name), "{name}");
        }
        for name in ["Zone.Identifier", "notes.txt", "data.json", "noext", "archive.exe.zip"] {
            assert!(!is_dangerous(name), "{name}");
        }
    }

    #[test]
    fn internet_zone_amplifies_risk() {
        let internet = Provenance { zone: Some(3), ..Provenance::default() };
        assert_eq!(risk(&internet, false), 2);
        assert_eq!(risk(&internet, true), 3);
        for zone in [None, Some(0), Some(1), Some(2)] {
            assert_eq!(risk(&Provenance { zone, ..Provenance::default() }, true), 0);
        }
    }
}
