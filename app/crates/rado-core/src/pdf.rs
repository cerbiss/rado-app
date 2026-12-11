//! PDF documents: what one starts by itself and what it carries. Opening a program from a
//! document, or running script that drops and opens a file, has no honest use here.
//!
//! The words are looked for in the document's own structure, not in the text of its pages,
//! so a book that writes about these tricks is not one.

use std::io::Read;

use crate::script::Reason;

const MAX_READ: usize = 16 << 20;
const MAX_STREAM: u64 = 4 << 20;
const MAX_STREAMS: usize = 400;

#[derive(Default)]
struct Parts {
    /// Dictionaries and object streams: where actions and attachments are declared.
    structure: String,
    /// What the other streams hold: a script among them, or the text of the pages.
    streams: String,
}

fn find(data: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    data.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|p| from + p)
}

/// Lowercase text, with `#41`-style escapes in names opened: `/J#61vaScript` is `/JavaScript`.
fn readable(data: &[u8]) -> String {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(data.len());
    let mut at = 0;
    while at < data.len() {
        if data[at] == b'#' {
            if let (Some(high), Some(low)) = (data.get(at + 1).and_then(|&b| hex(b)), data.get(at + 2).and_then(|&b| hex(b))) {
                out.push((high * 16 + low) as u8);
                at += 3;
                continue;
            }
        }
        out.push(data[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

fn split(data: &[u8]) -> Parts {
    let data = &data[..data.len().min(MAX_READ)];
    let mut structure = Vec::new();
    let mut streams = Vec::new();
    let mut at = 0;
    for _ in 0..MAX_STREAMS {
        let Some(open) = find(data, b"stream", at) else { break };
        let Some(close) = find(data, b"endstream", open + 6) else { break };
        structure.extend_from_slice(&data[at..open]);
        let mut body = &data[open + 6..close];
        body = body.strip_prefix(b"\r\n").or_else(|| body.strip_prefix(b"\n")).unwrap_or(body);
        let dictionary = &data[open.saturating_sub(512).max(at)..open];
        let mut unpacked = Vec::new();
        let room = MAX_STREAM.min((MAX_READ.saturating_sub(streams.len())) as u64);
        let inflated = flate2::read::ZlibDecoder::new(body).take(room).read_to_end(&mut unpacked).is_ok();
        let content = if inflated && !unpacked.is_empty() { unpacked.as_slice() } else { &body[..body.len().min(room as usize)] };
        if find(dictionary, b"/ObjStm", 0).is_some() {
            structure.extend_from_slice(content);
        } else {
            streams.extend_from_slice(content);
            streams.push(b'\n');
        }
        at = close + 9;
    }
    structure.extend_from_slice(data.get(at..).unwrap_or_default());
    Parts { structure: readable(&structure), streams: String::from_utf8_lossy(&streams).to_ascii_lowercase() }
}

/// Text within `reach` bytes after each `key`.
fn after<'a>(text: &'a str, key: &'a str, reach: usize) -> impl Iterator<Item = &'a str> {
    text.match_indices(key).take(64).map(move |(at, _)| {
        let mut end = (at + reach).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[at..end]
    })
}

pub fn analyze(data: &[u8]) -> Vec<Reason> {
    let mut found = Vec::new();
    if !data.starts_with(b"%PDF") {
        return found;
    }
    let mut add = |points, fr: &str, en: &str| found.push(Reason { points, fr: fr.into(), en: en.into() });
    let parts = split(data);
    let s = parts.structure.as_str();

    let programs = ["cmd.exe", "cmd /c", "powershell", "mshta", "wscript", "cscript", "rundll32", ".exe", ".scr", ".bat", ".vbs", ".hta"];
    if after(s, "/launch", 400).any(|action| programs.iter().any(|p| action.contains(p))) {
        add(9, "Ce PDF lance un programme à l’ouverture", "This PDF starts a program when it is opened");
    }

    let carried = ["exe", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "msi", "jar", "iso", "dll"];
    let attached = (s.contains("/embeddedfile") || s.contains("/filespec"))
        && ["/f", "/uf"].iter().any(|key| {
            after(s, key, 200).any(|field| {
                let Some(value) = field[key.len()..].trim_start().strip_prefix('(') else { return false };
                let name = value.split(')').next().unwrap_or_default().trim();
                !name.contains("://") && name.rsplit_once('.').is_some_and(|(_, ext)| carried.contains(&ext))
            })
        });
    if attached {
        add(7, "Ce PDF transporte un programme en pièce jointe", "This PDF carries a program as an attachment");
    }

    if s.contains("/javascript") || s.contains("/js") {
        let has = |word: &str| s.contains(word) || parts.streams.contains(word);
        if has("exportdataobject") && has("nlaunch") {
            add(9, "Le script du PDF dépose un fichier et l’ouvre", "The PDF's script writes out a file and opens it");
        }
        if has("unescape(\"%u9090") || has("unescape('%u9090") || has("unescape(\"%u0c0c") || has("unescape('%u0c0c") {
            add(9, "Le script du PDF prépare une attaque en mémoire", "The PDF's script sets up a memory attack");
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn pdf(objects: &str) -> Vec<u8> {
        format!("%PDF-1.7\n{objects}\ntrailer\n<<>>\n%%EOF").into_bytes()
    }

    fn points(data: &[u8]) -> u32 {
        analyze(data).iter().map(|r| r.points).sum()
    }

    #[test]
    fn launching_carrying_and_dropping_are_caught() {
        assert!(points(&pdf(r"1 0 obj << /S /Launch /Win << /F (cmd.exe) /P (/c echo) >> >> endobj")) >= 8);
        assert!(points(&pdf(r"1 0 obj << /S /L#61unch /F (C:\\tools\\run.bat) >> endobj")) >= 8);
        assert!(points(&pdf("1 0 obj << /Type /Filespec /F (invoice.pdf.exe) /EF << /F 2 0 R >> >> endobj")) >= 4);
        let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        packed.write_all(br#"this.exportDataObject({cName:"a", nLaunch: 2});"#).unwrap();
        let mut data = b"%PDF-1.7\n1 0 obj << /S /JavaScript /JS 2 0 R >> endobj\n2 0 obj << /Filter /FlateDecode >>\nstream\n".to_vec();
        data.extend(packed.finish().unwrap());
        data.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        assert!(points(&data) >= 8);
    }

    #[test]
    fn ordinary_documents_pass() {
        // An invoice with its data attached, a link, a script that fills in a form, a
        // document opening another, and a page that only writes about these tricks.
        for objects in [
            "1 0 obj << /Type /Filespec /F (factur-x.xml) /EF << /F 2 0 R >> >> endobj",
            "1 0 obj << /S /URI /URI (https://example.com) >> endobj",
            "1 0 obj << /S /JavaScript /JS (this.getField('total').value = 1;) >> endobj",
            "1 0 obj << /S /Launch /F (appendix.pdf) >> endobj",
            "1 0 obj << /Length 60 >>\nstream\nBT (The /Launch action can start cmd.exe) Tj ET\nendstream\nendobj",
        ] {
            assert!(analyze(&pdf(objects)).is_empty(), "{objects}");
        }
    }
}
