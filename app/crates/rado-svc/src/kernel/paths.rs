//! The kernel names volumes `\Device\HarddiskVolume3`; everything else says `C:`.

use rado_ipc::transport::wide;
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

/// Pairs of (`C:`, `\Device\HarddiskVolume3`).
pub struct Volumes(Vec<(String, String)>);

impl Volumes {
    pub fn current() -> Self {
        let mut volumes = Vec::new();
        for letter in 'A'..='Z' {
            let drive = format!("{letter}:");
            let mut buffer = [0u16; 512];
            // SAFETY: the name is NUL-terminated and the buffer length is passed with it.
            let length = unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
            if length > 0 {
                let end = buffer.iter().position(|&c| c == 0).unwrap_or(0);
                volumes.push((drive, String::from_utf16_lossy(&buffer[..end])));
            }
        }
        Self(volumes)
    }

    #[cfg(test)]
    pub fn fake(pairs: &[(&str, &str)]) -> Self {
        Self(pairs.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect())
    }

    /// A path a program can open. Unknown forms are returned as they are.
    pub fn to_dos(&self, path: &str) -> String {
        if let Some(rest) = path.strip_prefix(r"\??\").or_else(|| path.strip_prefix(r"\\?\")) {
            return rest.to_owned();
        }
        if let Some(rest) = strip_prefix_ignoring_case(path, r"\SystemRoot\") {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            return format!(r"{root}\{rest}");
        }
        for (drive, device) in &self.0 {
            if let Some(rest) = strip_prefix_ignoring_case(path, device) {
                if rest.starts_with('\\') {
                    return format!("{drive}{rest}");
                }
            }
        }
        path.to_owned()
    }

    /// What the minifilter will call this folder, if its drive is a local one.
    pub fn to_device(&self, path: &str) -> Option<String> {
        let drive = path.get(..2)?;
        let device = &self.0.iter().find(|(d, _)| d.eq_ignore_ascii_case(drive))?.1;
        Some(format!("{device}{}", path[2..].trim_end_matches('\\')))
    }
}

fn strip_prefix_ignoring_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_translate_both_ways() {
        let volumes = Volumes::fake(&[("C:", r"\Device\HarddiskVolume3"), ("D:", r"\Device\HarddiskVolume30")]);
        assert_eq!(volumes.to_dos(r"\Device\HarddiskVolume3\Users\a.exe"), r"C:\Users\a.exe");
        // Volume 30 is not volume 3.
        assert_eq!(volumes.to_dos(r"\Device\HarddiskVolume30\x"), r"D:\x");
        assert_eq!(volumes.to_dos(r"\??\C:\x.sys"), r"C:\x.sys");
        assert_eq!(volumes.to_dos(r"\Device\Mup\server\x"), r"\Device\Mup\server\x");
        assert!(volumes.to_dos(r"\SystemRoot\System32\drivers\x.sys").ends_with(r"\System32\drivers\x.sys"));
        assert_eq!(volumes.to_device(r"c:\Users\a\Documents\").unwrap(), r"\Device\HarddiskVolume3\Users\a\Documents");
        assert_eq!(volumes.to_device(r"\\server\share"), None);
    }

    #[test]
    fn this_machine_has_a_system_drive() {
        let volumes = Volumes::current();
        let system = std::env::var("SystemDrive").unwrap();
        let device = volumes.to_device(&format!(r"{system}\Windows")).expect("no device for the system drive");
        assert_eq!(volumes.to_dos(&device), format!(r"{system}\Windows"));
    }
}
