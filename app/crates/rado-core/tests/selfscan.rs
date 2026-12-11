//! RADO must never convict its own programs. The rule files are scrambled into the
//! executables (see `build.rs`) precisely so that the strings RADO hunts are not sitting
//! readable inside RADO; this test scans the built binaries through the same content
//! engines a real file meets, and fails if any of them is flagged.

use std::path::PathBuf;

use rado_core::scan::Scanner;

/// Just under 30 MB: the built-in program rules only judge files smaller than that, so
/// the slice is scanned exactly as a real 30 MB program would be.
const SLICE: usize = 29 << 20;

fn binaries() -> Vec<PathBuf> {
    let target = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
    ["release/rado.exe", "release/rado-svc.exe", "debug/rado.exe", "debug/rado-svc.exe"]
        .iter()
        .map(|name| target.join(name))
        .filter(|path| path.is_file())
        .collect()
}

#[test]
fn rado_does_not_flag_itself() {
    let data_dir = std::env::temp_dir().join(format!("rado-selfscan-{}", std::process::id()));
    let scanner = Scanner::new(&data_dir).without_antivirus();
    let binaries = binaries();
    let mut flagged = Vec::new();
    for path in &binaries {
        let bytes = std::fs::read(path).expect("read a built program");
        let slice = &bytes[..bytes.len().min(SLICE)];
        let name = path.file_name().unwrap().to_string_lossy();
        if let Some(found) = scanner.check_data(&name, slice) {
            flagged.push(format!("{}: {found:?}", path.display()));
        }
    }
    assert!(flagged.is_empty(), "RADO flagged itself:\n{}", flagged.join("\n"));
    // Says so when run with --nocapture: a silent pass over nothing would prove nothing.
    eprintln!("self-scan: {} binaries clean", binaries.len());
}
