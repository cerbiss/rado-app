//! The compiled blocklist: SHA-256 fingerprints of known-bad files and SHA-1 or SHA-256
//! thumbprints of known-bad signing certificates, kept as sorted fixed-width arrays.
//!
//! Text lists are megabytes of hex and a `HashSet<String>` would cost tens of bytes per
//! entry plus a slow parse at every start. Here each entry is exactly its own length,
//! sorted once, and looked up by binary search (`O(log N)`), so a list of a million
//! hashes is 32 MB and a lookup is twenty comparisons.

use std::fs;
use std::io;
use std::path::Path;

const MAGIC: &[u8; 8] = b"RADOIOC1";
const VERSION: u16 = 2;
/// Version 1 had no SHA-256 certificate thumbprints.
const HEADER_V1: usize = 32;
const HEADER: usize = 36;

/// The SHA-256 and SHA-1 of nothing. A list that carries one would flag every empty file.
const EMPTY_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4,
    0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];
const EMPTY_SHA1: [u8; 20] = [
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
];

/// A CRC-32 (the polynomial zip and Ethernet use), so a truncated file is refused.
fn crc32(bytes: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut value = i as u32;
        for _ in 0..8 {
            value = if value & 1 != 0 { 0xEDB8_8320 ^ (value >> 1) } else { value >> 1 };
        }
        *slot = value;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc = table[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[derive(Default, Clone, PartialEq, Eq, Debug)]
pub struct HashIndex {
    sha256: Vec<[u8; 32]>,
    certs: Vec<[u8; 20]>,
    certs256: Vec<[u8; 32]>,
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Every token of exactly `width` hex digits, in order. Lines, commas, quotes and the
/// rest of a CSV or JSON line are simply not hex and are skipped.
fn hex_tokens(text: &str, width: usize, mut take: impl FnMut(&[u8])) {
    let mut digits = Vec::new();
    for byte in text.bytes().chain([b'\n']) {
        if hex_value(byte).is_some() {
            digits.push(byte);
        } else {
            if digits.len() == width {
                let decoded = digits
                    .chunks_exact(2)
                    .map(|pair| Some((hex_value(pair[0])? << 4) | hex_value(pair[1])?))
                    .collect::<Option<Vec<u8>>>();
                if let Some(decoded) = decoded {
                    take(&decoded);
                }
            }
            digits.clear();
        }
    }
}

impl HashIndex {
    pub fn contains_sha256(&self, digest: &[u8; 32]) -> bool {
        self.sha256.binary_search(digest).is_ok()
    }

    pub fn contains_cert(&self, thumbprint: &[u8; 20]) -> bool {
        self.certs.binary_search(thumbprint).is_ok()
    }

    /// The same for a SHA-256 thumbprint, which is what abuse.ch's blocklist publishes.
    pub fn contains_cert_sha256(&self, thumbprint: &[u8; 32]) -> bool {
        self.certs256.binary_search(thumbprint).is_ok()
    }

    /// File fingerprints, and certificate thumbprints of both widths.
    pub fn counts(&self) -> (usize, usize) {
        (self.sha256.len(), self.certs.len() + self.certs256.len())
    }

    pub fn is_empty(&self) -> bool {
        self.sha256.is_empty() && self.certs.is_empty() && self.certs256.is_empty()
    }

    fn push_sha256(&mut self, token: &[u8]) {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(token);
        if digest != EMPTY_SHA256 {
            self.sha256.push(digest);
        }
    }

    /// Adds the SHA-256 fingerprints in a text list (one per line, or a CSV/JSON file:
    /// any 64-digit hex token counts).
    pub fn add_sha256_text(&mut self, text: &str) {
        hex_tokens(text, 64, |token| self.push_sha256(token));
    }

    /// Adds the first fingerprint of each line of a CSV export, so that a hash quoted in a
    /// later column (a file name, a reference link) is not taken for a listed one. With
    /// `only`, lines that do not contain that word are left out.
    pub fn add_sha256_csv(&mut self, text: &str, only: Option<&str>) {
        for line in text.lines() {
            if line.starts_with('#') || only.is_some_and(|word| !line.contains(word)) {
                continue;
            }
            let mut first = true;
            hex_tokens(line, 64, |token| {
                if std::mem::take(&mut first) {
                    self.push_sha256(token);
                }
            });
        }
    }

    /// Adds a user's own list, which may hold either kind: a line with 64-digit tokens
    /// lists files, and one with only 40-digit tokens lists certificate thumbprints (so
    /// the SHA-1 column of a file list is not taken for one).
    pub fn add_list_text(&mut self, text: &str) {
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let mut files = false;
            hex_tokens(line, 64, |token| {
                files = true;
                self.push_sha256(token);
            });
            if !files {
                self.add_sha1_certs(line);
            }
        }
    }

    fn add_sha1_certs(&mut self, text: &str) {
        hex_tokens(text, 40, |token| {
            let mut thumbprint = [0u8; 20];
            thumbprint.copy_from_slice(token);
            if thumbprint != EMPTY_SHA1 {
                self.certs.push(thumbprint);
            }
        });
    }

    /// Adds the thumbprints in a list of certificates: SHA-1 (40 digits) or SHA-256 (64).
    pub fn add_cert_text(&mut self, text: &str) {
        self.add_sha1_certs(text);
        hex_tokens(text, 64, |token| {
            let mut thumbprint = [0u8; 32];
            thumbprint.copy_from_slice(token);
            if thumbprint != EMPTY_SHA256 {
                self.certs256.push(thumbprint);
            }
        });
    }

    /// Takes in everything from another list; call [`HashIndex::finish`] afterwards.
    pub fn merge(&mut self, other: &Self) {
        self.sha256.extend_from_slice(&other.sha256);
        self.certs.extend_from_slice(&other.certs);
        self.certs256.extend_from_slice(&other.certs256);
    }

    /// Drops one fingerprint from a finished list. Says whether it was there.
    pub fn remove_sha256(&mut self, digest: &[u8; 32]) -> bool {
        match self.sha256.binary_search(digest) {
            Ok(at) => {
                self.sha256.remove(at);
                true
            }
            Err(_) => false,
        }
    }

    /// Sorts and removes duplicates; call before writing or querying a built list.
    pub fn finish(&mut self) {
        self.sha256.sort_unstable();
        self.sha256.dedup();
        self.certs.sort_unstable();
        self.certs.dedup();
        self.certs256.sort_unstable();
        self.certs256.dedup();
    }

    /// Reads an index written by [`HashIndex::write`]. A missing or damaged file is
    /// `None`: the scan carries on without it rather than refusing to start.
    pub fn load(path: &Path) -> Option<Self> {
        let bytes = fs::read(path).ok()?;
        if bytes.len() < HEADER_V1 || &bytes[..8] != MAGIC {
            return None;
        }
        let number = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        let version = u16::from_le_bytes(bytes[8..10].try_into().ok()?);
        let (header, cert256_count, checksum) = match version {
            1 => (HEADER_V1, 0, number(28)?),
            VERSION => (HEADER, number(28)? as usize, number(32)?),
            _ => return None,
        };
        let sha_count = number(20)? as usize;
        let cert_count = number(24)? as usize;
        let body = bytes.get(header..)?;
        let expected = sha_count
            .checked_mul(32)?
            .checked_add(cert_count.checked_mul(20)?)?
            .checked_add(cert256_count.checked_mul(32)?)?;
        if body.len() != expected || crc32(body) != checksum {
            return None;
        }
        let (sha, rest) = body.split_at(sha_count * 32);
        let (certs, certs256) = rest.split_at(cert_count * 20);
        let index = Self {
            sha256: sha.chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect(),
            certs: certs.chunks_exact(20).map(|c| c.try_into().expect("20 bytes")).collect(),
            certs256: certs256.chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect(),
        };
        // Sorted files are written by write(); a hand-edited one would break the search.
        fn sorted<T: Ord>(list: &[T]) -> bool {
            list.windows(2).all(|w| w[0] < w[1])
        }
        if !sorted(&index.sha256) || !sorted(&index.certs) || !sorted(&index.certs256) {
            return None;
        }
        Some(index)
    }

    /// Writes the index in one go: the caller renames it into place.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let mut body = Vec::with_capacity(self.sha256.len() * 32 + self.certs.len() * 20 + self.certs256.len() * 32);
        body.extend(self.sha256.iter().flatten());
        body.extend(self.certs.iter().flatten());
        body.extend(self.certs256.iter().flatten());
        let mut out = Vec::with_capacity(HEADER + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        out.extend_from_slice(&stamp.to_le_bytes());
        out.extend_from_slice(&(self.sha256.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.certs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.certs256.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc32(&body).to_le_bytes());
        out.extend_from_slice(&body);
        let mut file = fs::File::create(path)?;
        io::Write::write_all(&mut file, &out)?;
        file.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_lists_of_every_shape_are_read() {
        let mut index = HashIndex::default();
        index.add_sha256_text(
            "# comment\n\
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
             not a hash\n\
             \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"Family\"\n\
             1111111111111111111111111111111111111111111111111111111111111111;Name\n",
        );
        index.add_cert_text("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\nshort\n");
        index.finish();
        assert_eq!(index.counts(), (2, 1));
        assert!(index.contains_sha256(&[0xAA; 32]));
        assert!(index.contains_sha256(&[0x11; 32]));
        assert!(!index.contains_sha256(&[0x22; 32]));
        assert!(index.contains_cert(&[0xBB; 20]));
        assert!(!index.contains_cert(&[0xCC; 20]));
    }

    #[test]
    fn a_written_index_reads_back_and_a_damaged_one_does_not() {
        let folder = std::env::temp_dir().join(format!("rado-ioc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("ioc-index.bin");

        let mut index = HashIndex::default();
        index.add_sha256_text(&format!("{}\n{}\n", "ab".repeat(32), "cd".repeat(32)));
        index.add_cert_text(&format!("{}\n", "ef".repeat(20)));
        index.finish();
        index.write(&path).unwrap();
        let read = HashIndex::load(&path).expect("loads");
        assert_eq!(read, index);

        // One flipped byte is refused rather than searched wrongly.
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(&path, bytes).unwrap();
        assert!(HashIndex::load(&path).is_none());

        // Truncated too.
        index.write(&path).unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(HashIndex::load(&path).is_none());
        let _ = fs::remove_dir_all(folder);
    }

    #[test]
    fn a_custom_list_may_hold_files_certificates_or_both() {
        let mut index = HashIndex::default();
        index.add_list_text(&format!(
            "# {}\n{}\n{}\n\"{}\",\"{}\"\n",
            "9".repeat(64),
            "1".repeat(64),
            "2".repeat(40),
            "3".repeat(64),
            "4".repeat(40),
        ));
        index.finish();
        assert_eq!(index.counts(), (2, 1));
        assert!(index.contains_cert(&[0x22; 20]) && !index.contains_cert(&[0x44; 20]));
    }

    #[test]
    fn a_csv_line_lists_only_its_first_fingerprint() {
        let (listed, other) = ("1".repeat(64), "2".repeat(64));
        let mut index = HashIndex::default();
        index.add_sha256_csv(&format!("# {other}\n\"2026-01-01\",\"{listed}\",\"{other}\"\n"), None);
        // Only lines of the wanted type count.
        index.add_sha256_csv(&format!("\"7\",\"{}\",\"url\"\n\"8\",\"{}\",\"sha256_hash\"\n", "3".repeat(64), "4".repeat(64)), Some("sha256_hash"));
        index.finish();
        assert_eq!(index.counts().0, 2);
        assert!(index.contains_sha256(&[0x11; 32]) && index.contains_sha256(&[0x44; 32]));
    }

    #[test]
    fn the_empty_file_is_never_listed_and_sha256_thumbprints_survive_a_round_trip() {
        let mut index = HashIndex::default();
        index.add_sha256_text("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n");
        index.add_cert_text("da39a3ee5e6b4b0d3255bfef95601890afd80709\n");
        assert!(index.is_empty());
        index.add_cert_text(&format!("{}\n{}\n", "ab".repeat(32), "cd".repeat(20)));
        index.finish();
        assert_eq!(index.counts(), (0, 2));
        let path = std::env::temp_dir().join(format!("rado-ioc256-{}.bin", std::process::id()));
        index.write(&path).unwrap();
        let read = HashIndex::load(&path).expect("loads");
        assert_eq!(read, index);
        assert!(read.contains_cert_sha256(&[0xAB; 32]) && read.contains_cert(&[0xCD; 20]));
        assert!(!read.contains_cert_sha256(&[0xCD; 32]));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn crc_matches_the_known_check_value() {
        // The standard CRC-32 of "123456789".
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
