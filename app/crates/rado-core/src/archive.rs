//! Opens files that hold other files (zip, jar, Office documents, gzip, tar, disk images,
//! cabinets) in memory, within strict limits so that an "archive bomb" cannot exhaust the
//! machine.

use std::cell::Cell;
use std::io::{Cursor, Read};
use std::path::{Component, Path};

use crate::containers;

const MAX_ENTRIES: usize = 2000;
const MAX_ENTRY: u64 = 32 << 20;
const MAX_TOTAL: u64 = 256 << 20;

thread_local! {
    /// Bytes left to decompress for the archive tree being scanned on this thread.
    /// Nested archives share it, so recursion cannot multiply the total work.
    static BUDGET: Cell<Option<u64>> = const { Cell::new(None) };
}

pub fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
}

/// Whether the files inside can be read.
pub fn is_container(data: &[u8]) -> bool {
    is_zip(data) || containers::is_gzip(data) || containers::is_tar(data) || containers::is_iso(data) || containers::is_cab(data)
}

/// A plain relative name for an entry. Drive letters, UNC shares, leading slashes and
/// `..` are dropped, so whoever receives the name can never escape its own folder
/// (zip-slip). `None` when nothing usable is left.
fn safe_name(raw: &str) -> Option<String> {
    // Inside a zip both separators count, whatever the host system.
    let unified = raw.replace('\\', "/").replace('\0', "");
    let parts: Vec<String> = Path::new(&unified)
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => {
                let part = part.to_string_lossy();
                // Windows ignores trailing dots and spaces, so `.. ` would be read as `..`.
                let trimmed = part.trim_end_matches(['.', ' ']);
                if trimmed.is_empty() || trimmed == ".." {
                    None
                } else {
                    // Colons open alternate data streams on Windows, so they are defused too.
                    Some(trimmed.replace(':', "_"))
                }
            }
            // Root, prefix (`C:`, `\\server\share`) and `..` never survive.
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Reads at most `budget` bytes. Returns the content, the budget left and whether the
/// read succeeded. The budget is charged even for a failed read: otherwise an archive
/// full of corrupt-but-inflating entries could burn CPU without ever shrinking it.
fn drain(reader: impl Read, budget: u64) -> (Vec<u8>, u64, bool) {
    let mut content = Vec::new();
    let read = reader.take(MAX_ENTRY.min(budget)).read_to_end(&mut content);
    let left = budget.saturating_sub(content.len() as u64);
    (content, left, read.is_ok())
}

/// Holds the shared budget for as long as the outermost archive is open.
struct BudgetScope {
    outermost: bool,
}

impl BudgetScope {
    fn enter(total: u64) -> Self {
        let outermost = BUDGET.with(|budget| budget.get().is_none());
        if outermost {
            BUDGET.with(|budget| budget.set(Some(total)));
        }
        Self { outermost }
    }
}

impl Drop for BudgetScope {
    fn drop(&mut self) {
        if self.outermost {
            BUDGET.with(|budget| budget.set(None));
        }
    }
}

/// Calls `visit` with the name and content of each file inside. Stops early if `visit` says so.
pub fn for_each(data: &[u8], visit: impl FnMut(&str, &[u8]) -> bool) {
    for_each_within(data, MAX_ENTRIES, MAX_TOTAL, visit);
}

/// [`for_each`] with the caller's limits on how many entries and how many unpacked bytes.
pub fn for_each_within(data: &[u8], entries: usize, total: u64, visit: impl FnMut(&str, &[u8]) -> bool) {
    unpack("", data, entries, total, visit);
}

fn left() -> u64 {
    BUDGET.with(|budget| budget.get().unwrap_or(0))
}

fn spend(left: u64) {
    BUDGET.with(|budget| budget.set(Some(left)));
}

/// [`for_each_within`], told the outer file's name: a gzip file often keeps no other.
pub fn unpack(outer: &str, data: &[u8], entries: usize, total: u64, mut visit: impl FnMut(&str, &[u8]) -> bool) {
    if is_zip(data) {
        return zip_entries(data, entries, total, visit);
    }
    let _scope = BudgetScope::enter(total);
    if containers::is_gzip(data) {
        let (content, rest, ok) = drain(flate2::read::MultiGzDecoder::new(data), left());
        spend(rest);
        if let (true, Some(name)) = (ok, safe_name(&inside_gzip(outer, data))) {
            visit(&name, &content);
        }
        return;
    }
    // These hold their files whole, but may point at the same bytes many times over.
    let mut give = |name: &str, content: &[u8]| {
        let size = content.len() as u64;
        if size > MAX_ENTRY {
            return true;
        }
        let Some(rest) = left().checked_sub(size) else { return false };
        spend(rest);
        let Some(name) = safe_name(name) else { return true };
        visit(&name, content) && rest > 0
    };
    if containers::is_tar(data) {
        containers::tar(data, entries, &mut give);
    } else if containers::is_iso(data) {
        containers::iso(data, entries, &mut give);
    } else if containers::is_cab(data) {
        containers::cab(data, entries, left().min(4 * MAX_ENTRY) as usize, &mut give);
    }
}

/// The name a gzip file carries, else the outer name without `.gz`.
fn inside_gzip(outer: &str, data: &[u8]) -> String {
    const EXTRA: u8 = 4;
    const NAME: u8 = 8;
    let flags = data.get(3).copied().unwrap_or(0);
    let mut at = 10;
    if flags & EXTRA != 0 {
        at += 2 + data.get(10..12).map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
    }
    let stored = data.get(at..).filter(|_| flags & NAME != 0).and_then(|rest| rest.split(|&b| b == 0).next());
    if let Some(name) = stored.filter(|name| !name.is_empty()) {
        return String::from_utf8_lossy(name).into_owned();
    }
    let file = outer.rsplit(['/', '\\']).next().unwrap_or_default();
    match file.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("tgz") => format!("{stem}.tar"),
        Some((stem, ext)) if ext.eq_ignore_ascii_case("gz") && !stem.is_empty() => stem.to_owned(),
        _ => "content".into(),
    }
}

fn zip_entries(data: &[u8], entries: usize, total: u64, mut visit: impl FnMut(&str, &[u8]) -> bool) {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(data)) else {
        return;
    };
    let _scope = BudgetScope::enter(total);
    for i in 0..archive.len().min(entries) {
        // Password-protected or damaged entries are skipped.
        let Ok(file) = archive.by_index(i) else { continue };
        // Directories and links are not data: a link entry only holds a target path.
        if !file.is_file() || file.size() > MAX_ENTRY {
            continue;
        }
        let Some(name) = safe_name(file.name()) else { continue };
        let budget = BUDGET.with(|budget| budget.get().unwrap_or(0));
        let (content, left, ok) = drain(file, budget);
        BUDGET.with(|budget| budget.set(Some(left)));
        if !ok {
            continue;
        }
        if !visit(&name, &content) || left == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in entries {
            writer.start_file(*name, SimpleFileOptions::default()).unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn collect(data: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for_each(data, |name, content| {
            out.push((name.to_owned(), content.to_vec()));
            true
        });
        out
    }

    #[test]
    fn every_container_is_opened_and_names_cannot_escape() {
        use crate::containers::tests::{make_cab, make_iso, make_tar};
        let packed = |data: &[u8]| {
            let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            writer.write_all(data).unwrap();
            writer.finish().unwrap()
        };
        for data in [make_tar(&[("../a.ps1", b"x")]), make_iso(&[("a.ps1", b"x")]), make_cab(&[(r"..\a.ps1", b"x")], true)] {
            assert!(is_container(&data));
            assert_eq!(collect(&data), [("a.ps1".to_owned(), b"x".to_vec())]);
        }
        let data = packed(b"hello");
        assert!(is_container(&data));
        let mut got = Vec::new();
        unpack(r"C:\x\report.ps1.gz", &data, 10, 100, |name, content| {
            got.push((name.to_owned(), content.to_vec()));
            true
        });
        assert_eq!(got, [("report.ps1".to_owned(), b"hello".to_vec())]);
        // A small file that unpacks to a lot stops at the budget.
        let bomb = packed(&vec![0u8; 1 << 20]);
        let mut size = 0;
        unpack("b.gz", &bomb, 10, 1000, |_, content| {
            size = content.len();
            true
        });
        assert_eq!(size, 1000);
    }

    #[test]
    fn entry_names_can_never_escape() {
        let data = zip(&[
            (r"..\..\evil.exe", b"a"),
            ("../evil2.exe", b"b"),
            (r"C:\Windows\evil3.exe", b"c"),
            (r"\\server\share\evil4.exe", b"d"),
            ("/abs/evil5.exe", b"e"),
            ("dir/sub/good.exe", b"f"),
            ("a/../../escape.exe", b"g"),
            (".. /trailing.exe", b"h"),
        ]);
        let got = collect(&data);
        // The content of every entry is still offered for scanning.
        assert_eq!(got.len(), 8);
        for (name, _) in &got {
            assert!(!Path::new(name).is_absolute(), "{name}");
            assert!(!name.contains('\\'), "{name}");
            assert!(!name.contains(':'), "{name}");
            assert!(Path::new(name).components().all(|c| matches!(c, Component::Normal(_))), "{name}");
        }
        assert!(got.iter().any(|(name, _)| name == "evil.exe"));
        assert!(got.iter().any(|(name, _)| name == "dir/sub/good.exe"));
    }

    #[test]
    fn symlink_entries_are_not_visited() {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file("normal.txt", SimpleFileOptions::default()).unwrap();
        writer.write_all(b"hello").unwrap();
        writer.add_symlink("link.exe", r"C:\Windows\System32\evil.exe", SimpleFileOptions::default()).unwrap();
        let data = writer.finish().unwrap().into_inner();

        let got = collect(&data);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "normal.txt");
    }

    #[test]
    fn entry_count_is_capped() {
        let names: Vec<String> = (0..MAX_ENTRIES + 5).map(|i| format!("{i}.txt")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|name| (name.as_str(), b"x" as &[u8])).collect();
        let data = zip(&entries);
        assert_eq!(collect(&data).len(), MAX_ENTRIES);
    }

    #[test]
    fn oversized_entries_are_skipped() {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file("big.bin", SimpleFileOptions::default()).unwrap();
        writer.write_all(&vec![0u8; (MAX_ENTRY + 1) as usize]).unwrap();
        writer.start_file("small.bin", SimpleFileOptions::default()).unwrap();
        writer.write_all(b"ok").unwrap();
        let data = writer.finish().unwrap().into_inner();

        let got = collect(&data);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "small.bin");
    }

    #[test]
    fn the_visitor_can_stop_the_walk() {
        let data = zip(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        let mut seen = Vec::new();
        for_each(&data, |name, _| {
            seen.push(name.to_owned());
            name != "b"
        });
        assert_eq!(seen, ["a", "b"]);
    }

    #[test]
    fn invalid_data_is_ignored() {
        assert!(!is_zip(b"not a zip"));
        for_each(b"not a zip", |_, _| panic!("nothing should be visited"));
    }

    struct FailsAfter(usize);

    impl Read for FailsAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt entry"));
            }
            let n = buf.len().min(self.0);
            buf[..n].fill(b'x');
            self.0 -= n;
            Ok(n)
        }
    }

    #[test]
    fn a_failed_read_still_charges_the_budget() {
        let (content, left, ok) = drain(FailsAfter(100), 500);
        assert!(!ok);
        assert_eq!(content.len(), 100);
        assert_eq!(left, 400, "the bytes inflated before the error must count");
    }

    #[test]
    fn nested_archives_share_one_budget() {
        // The inner archive is opened from the visitor of the outer one, like scan.rs
        // does: it must draw from the same budget instead of getting a fresh one.
        let inner = zip(&[("in.txt", &[7u8; 1000][..])]);
        let outer = zip(&[("outer.bin", &[1u8; 10][..])]);
        let mut left_after_inner = None;
        for_each(&outer, |_, _| {
            for_each(&inner, |_, _| true);
            left_after_inner = BUDGET.with(|budget| budget.get());
            true
        });
        assert!(left_after_inner.unwrap() < MAX_TOTAL);
        // And the budget is released when the outermost archive finishes.
        assert_eq!(BUDGET.with(|budget| budget.get()), None);
    }
}
