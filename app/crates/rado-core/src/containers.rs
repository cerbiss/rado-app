//! Disk images, cabinets and tar files, read in memory. Malware arrives inside these as
//! often as inside a zip. Nothing is written to disk and nothing is mounted; every offset
//! comes from the file itself, so every read is checked.

use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;

/// Takes one file's name and content; `false` stops the walk.
pub(crate) type Give<'a> = dyn FnMut(&str, &[u8]) -> bool + 'a;

const SECTOR: usize = 2048;
const MAX_DEPTH: usize = 8;

pub fn is_gzip(data: &[u8]) -> bool {
    data.starts_with(&[0x1F, 0x8B, 0x08])
}

pub fn is_tar(data: &[u8]) -> bool {
    data.get(257..262) == Some(b"ustar")
}

pub fn is_iso(data: &[u8]) -> bool {
    data.get(16 * SECTOR + 1..16 * SECTOR + 6) == Some(b"CD001")
}

pub fn is_cab(data: &[u8]) -> bool {
    data.starts_with(b"MSCF\0\0\0\0")
}

fn bytes(data: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    data.get(at..at.checked_add(len)?)
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    bytes(data, at, 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    bytes(data, at, 4).and_then(|b| usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok())
}

/// A text ending at a zero byte, and where the next field starts.
fn zero_ended(data: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let rest = data.get(at..)?;
    let end = rest.iter().take(1024).position(|&b| b == 0)?;
    Some((&rest[..end], at + end + 1))
}

// ------------------------------------------------------------------ tar

pub(crate) fn tar(data: &[u8], entries: usize, give: &mut Give<'_>) {
    let mut at = 0;
    let mut long_name = None;
    for _ in 0..entries {
        let Some(header) = bytes(data, at, 512) else { return };
        if header.iter().all(|&b| b == 0) {
            return;
        }
        let text = |field: &[u8]| String::from_utf8_lossy(field.split(|&b| b == 0).next().unwrap_or_default()).into_owned();
        let Ok(size) = usize::from_str_radix(text(&header[124..136]).trim(), 8) else { return };
        let Some(content) = bytes(data, at + 512, size) else { return };
        let prefix = text(&header[345..500]);
        let mut name = text(&header[..100]);
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
        match header[156] {
            // The next entry's name, too long for its own header.
            b'L' => long_name = Some(text(content)),
            b'0' | 0 => {
                if !give(&long_name.take().unwrap_or(name), content) {
                    return;
                }
            }
            _ => long_name = None,
        }
        at += 512 + size.div_ceil(512) * 512;
    }
}

// ------------------------------------------------------------------ ISO 9660

/// Walks the Joliet tree when there is one (the names Windows shows), else the plain one.
pub(crate) fn iso(data: &[u8], entries: usize, give: &mut Give<'_>) {
    let mut root = None;
    let mut joliet = false;
    for sector in 16..64 {
        let Some(volume) = bytes(data, sector * SECTOR, SECTOR) else { break };
        if &volume[1..6] != b"CD001" || volume[0] == 255 {
            break;
        }
        let unicode = volume[0] == 2 && matches!(&volume[88..91], b"%/@" | b"%/C" | b"%/E");
        if volume[0] == 1 && root.is_none() || unicode {
            root = u32_at(volume, 156 + 2).zip(u32_at(volume, 156 + 10));
            joliet = unicode;
        }
    }
    let Some(root) = root else { return };

    let mut folders = vec![(root, String::new(), 0)];
    let mut seen = std::collections::HashSet::new();
    // Folders count too, so a tree that only holds folders still ends.
    let mut left = entries;
    while let Some(((extent, length), path, depth)) = folders.pop() {
        if !seen.insert(extent) {
            continue;
        }
        let Some(start) = extent.checked_mul(SECTOR) else { continue };
        let Some(table) = data.get(start..).map(|rest| &rest[..length.min(rest.len())]) else { continue };
        let mut at = 0;
        while at < table.len() && left > 0 {
            let size = usize::from(table[at]);
            // Records never cross a sector: a zero means the next one starts in the next.
            if size == 0 {
                at = (at / SECTOR + 1) * SECTOR;
                continue;
            }
            let Some(record) = bytes(table, at, size) else { break };
            at += size;
            let Some(raw) = record.get(32).and_then(|&n| bytes(record, 33, usize::from(n))) else { break };
            // The folder itself and its parent.
            if raw == [0] || raw == [1] {
                continue;
            }
            left -= 1;
            let name = if joliet {
                let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                String::from_utf16_lossy(&units)
            } else {
                String::from_utf8_lossy(raw).into_owned()
            };
            let name = name.split(';').next().unwrap_or_default().trim_end_matches('.');
            let full = format!("{path}{name}");
            let (Some(child), Some(child_length)) = (u32_at(record, 2), u32_at(record, 10)) else { break };
            if record[25] & 2 != 0 {
                if depth < MAX_DEPTH {
                    folders.push(((child, child_length), format!("{full}/"), depth + 1));
                }
            } else if let Some(content) = child.checked_mul(SECTOR).and_then(|from| bytes(data, from, child_length)) {
                if !give(&full, content) {
                    return;
                }
            }
        }
    }
}

// ------------------------------------------------------------------ CAB

/// One folder's compressed blocks, unpacked. `None` for a method not read here (LZX,
/// Quantum) or a damaged folder.
fn cab_folder(data: &[u8], mut at: usize, blocks: usize, method: usize, reserve: usize, limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for _ in 0..blocks {
        let packed = u16_at(data, at + 4)?;
        let unpacked = u16_at(data, at + 6)?;
        let block = bytes(data, at + 8 + reserve, packed)?;
        at += 8 + reserve + packed;
        let end = out.len().checked_add(unpacked)?;
        if end > limit {
            break;
        }
        match method {
            0 => out.extend_from_slice(block),
            // MSZIP: deflate, where a block may point back into the ones before it.
            1 => {
                let deflated = block.strip_prefix(b"CK")?;
                let from = out.len();
                out.resize(end, 0);
                let mut state = Box::new(DecompressorOxide::new());
                let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
                let (status, _, written) = decompress(&mut state, deflated, &mut out, from, flags);
                if status != TINFLStatus::Done || written != unpacked {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

pub(crate) fn cab(data: &[u8], entries: usize, limit: usize, give: &mut Give<'_>) {
    let mut read = || -> Option<()> {
        let files_at = u32_at(data, 16)?;
        let folder_count = u16_at(data, 26)?;
        let file_count = u16_at(data, 28)?;
        let flags = u16_at(data, 30)?;
        let mut at = 36;
        let (mut folder_reserve, mut data_reserve) = (0, 0);
        if flags & 4 != 0 {
            let header_reserve = u16_at(data, at)?;
            folder_reserve = usize::from(*data.get(at + 2)?);
            data_reserve = usize::from(*data.get(at + 3)?);
            at += 4 + header_reserve;
        }
        // The names of the cabinet before and after this one.
        for flag in [1, 2] {
            if flags & flag != 0 {
                at = zero_ended(data, zero_ended(data, at)?.1)?.1;
            }
        }
        let mut folders = Vec::new();
        let mut budget = limit;
        for _ in 0..folder_count.min(64) {
            let start = u32_at(data, at)?;
            let (blocks, method) = (u16_at(data, at + 4)?, u16_at(data, at + 6)? & 0x0F);
            at += 8 + folder_reserve;
            let content = cab_folder(data, start, blocks, method, data_reserve, budget).unwrap_or_default();
            budget -= content.len();
            folders.push(content);
        }
        let mut at = files_at;
        for _ in 0..file_count.min(entries) {
            let size = u32_at(data, at)?;
            let offset = u32_at(data, at + 4)?;
            let folder = u16_at(data, at + 8)?;
            let (name, next) = zero_ended(data, at + 16)?;
            at = next;
            let Some(content) = folders.get(folder).and_then(|f| bytes(f, offset, size)) else { continue };
            if !give(&String::from_utf8_lossy(name), content) {
                break;
            }
        }
        Some(())
    };
    let _ = read();
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn collect(read: impl FnOnce(&mut Give<'_>)) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        read(&mut |name, content| {
            out.push((name.to_owned(), content.to_vec()));
            true
        });
        out
    }

    pub(crate) fn make_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, content) in files {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
            header[156] = b'0';
            header[257..262].copy_from_slice(b"ustar");
            out.extend_from_slice(&header);
            out.extend_from_slice(content);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    /// A one-folder disc with a plain tree.
    pub(crate) fn make_iso(files: &[(&str, &[u8])]) -> Vec<u8> {
        let record = |name: &[u8], extent: usize, length: usize, flags: u8| {
            let mut r = vec![0u8; 33 + name.len() + (1 - name.len() % 2)];
            r[0] = r.len() as u8;
            r[2..6].copy_from_slice(&(extent as u32).to_le_bytes());
            r[10..14].copy_from_slice(&(length as u32).to_le_bytes());
            r[25] = flags;
            r[32] = name.len() as u8;
            r[33..33 + name.len()].copy_from_slice(name);
            r
        };
        let mut image = vec![0u8; 20 * SECTOR];
        image[16 * SECTOR] = 1;
        image[16 * SECTOR + 1..16 * SECTOR + 6].copy_from_slice(b"CD001");
        let root = record(&[0], 18, SECTOR, 2);
        image[16 * SECTOR + 156..16 * SECTOR + 156 + root.len()].copy_from_slice(&root);
        image[17 * SECTOR] = 255;
        image[17 * SECTOR + 1..17 * SECTOR + 6].copy_from_slice(b"CD001");
        let mut table = root;
        for (name, content) in files {
            let extent = image.len() / SECTOR;
            table.extend(record(format!("{name};1").as_bytes(), extent, content.len(), 0));
            image.extend_from_slice(content);
            image.resize(image.len().next_multiple_of(SECTOR), 0);
        }
        image[18 * SECTOR..18 * SECTOR + table.len()].copy_from_slice(&table);
        image
    }

    /// One folder, one block per 32 KiB, stored or MSZIP.
    pub(crate) fn make_cab(files: &[(&str, &[u8])], mszip: bool) -> Vec<u8> {
        let all: Vec<u8> = files.iter().flat_map(|(_, c)| c.to_vec()).collect();
        let mut names = Vec::new();
        let mut offset = 0u32;
        for (name, content) in files {
            names.extend((content.len() as u32).to_le_bytes());
            names.extend(offset.to_le_bytes());
            names.extend([0u8; 8]);
            names.extend(name.as_bytes());
            names.push(0);
            offset += content.len() as u32;
        }
        let mut blocks = Vec::new();
        for chunk in all.chunks(32 * 1024) {
            let packed = if mszip {
                [b"CK".to_vec(), miniz_oxide::deflate::compress_to_vec(chunk, 6)].concat()
            } else {
                chunk.to_vec()
            };
            blocks.extend(0u32.to_le_bytes());
            blocks.extend((packed.len() as u16).to_le_bytes());
            blocks.extend((chunk.len() as u16).to_le_bytes());
            blocks.extend(packed);
        }
        let files_at = 36 + 8;
        let data_at = files_at + names.len();
        let mut out = b"MSCF".to_vec();
        out.resize(36, 0);
        out[16..20].copy_from_slice(&(files_at as u32).to_le_bytes());
        out[26..28].copy_from_slice(&1u16.to_le_bytes());
        out[28..30].copy_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend((data_at as u32).to_le_bytes());
        out.extend((all.chunks(32 * 1024).count() as u16).to_le_bytes());
        out.extend((mszip as u16).to_le_bytes());
        out.extend(names);
        out.extend(blocks);
        out
    }

    #[test]
    fn tar_files_come_out() {
        let data = make_tar(&[("a/run.ps1", b"one"), ("b.txt", b"two")]);
        assert!(is_tar(&data));
        let got = collect(|give| tar(&data, 10, give));
        assert_eq!(got, [("a/run.ps1".to_owned(), b"one".to_vec()), ("b.txt".to_owned(), b"two".to_vec())]);
    }

    #[test]
    fn disc_files_come_out_without_their_version_numbers() {
        let data = make_iso(&[("SETUP.BAT", b"echo hi"), ("NOTE.TXT", b"x")]);
        assert!(is_iso(&data));
        let got = collect(|give| iso(&data, 10, give));
        assert_eq!(got, [("SETUP.BAT".to_owned(), b"echo hi".to_vec()), ("NOTE.TXT".to_owned(), b"x".to_vec())]);
    }

    #[test]
    fn cabinets_come_out_stored_or_compressed_across_blocks() {
        let big: Vec<u8> = (0..90_000u32).map(|i| (i % 251) as u8).collect();
        for mszip in [false, true] {
            let data = make_cab(&[("big.bin", &big), ("run.cmd", b"echo hi")], mszip);
            assert!(is_cab(&data));
            let got = collect(|give| cab(&data, 10, 1 << 20, give));
            assert_eq!(got.len(), 2, "mszip={mszip}");
            assert_eq!(got[0].1, big);
            assert_eq!(got[1].1, b"echo hi");
        }
    }

    #[test]
    fn damaged_files_end_quietly() {
        let full = [make_tar(&[("a", b"1")]), make_iso(&[("A", b"1")]), make_cab(&[("a", b"1")], true)];
        for data in full {
            for cut in (0..data.len()).step_by(97) {
                let part = &data[..cut];
                collect(|give| tar(part, 10, give));
                collect(|give| iso(part, 10, give));
                collect(|give| cab(part, 10, 1 << 20, give));
            }
            // Every byte of the headers turned to ones, one at a time.
            for at in (0..data.len()).step_by(13) {
                let mut broken = data.clone();
                broken[at] = 0xFF;
                collect(|give| tar(&broken, 10, give));
                collect(|give| iso(&broken, 10, give));
                collect(|give| cab(&broken, 10, 1 << 20, give));
            }
        }
    }
}
