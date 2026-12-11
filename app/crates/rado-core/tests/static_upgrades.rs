//! False-alarm sweeps for the program habits read from imports, carried names and TLS
//! callbacks, and for the DDE and installer-command checks. They look at signed files too,
//! which a normal scan would trust. Reads only.
//!
//!   RADO_SWEEP="C:\Windows\System32;C:\Program Files" \
//!     cargo test -p rado-core --test static_upgrades -- --ignored --nocapture

use rado_core::{office, pe};

#[test]
#[ignore = "reads real folders named in RADO_SWEEP"]
fn new_program_habits_on_real_files() {
    let roots = std::env::var("RADO_SWEEP").expect("RADO_SWEEP: folders separated by ';'");
    let (mut read, mut hits) = (0u32, 0u32);
    for root in roots.split(';') {
        let programs = walkdir::WalkDir::new(root).into_iter().flatten().filter(|entry| {
            let ext = entry.path().extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
            ["exe", "dll", "node"].contains(&ext.as_str()) && entry.metadata().is_ok_and(|m| m.is_file() && m.len() <= 20 << 20)
        });
        for entry in programs.take(1200) {
            let Ok(data) = std::fs::read(entry.path()) else { continue };
            let Some(report) = pe::inspect(&data) else { continue };
            read += 1;
            for why in report.reasons.iter().filter(|r| ["AMSI/ETW", "passwords Windows", "Windows passwords", "(TLS)"].iter().any(|n| r.en.contains(n))) {
                hits += 1;
                println!("{}\t{} (total {})\t{}", why.en, report.is_suspicious(), report.points, entry.path().display());
            }
        }
    }
    println!("{read} programs read, {hits} new habits found");
}

#[test]
#[ignore = "reads real folders named in RADO_SWEEP"]
fn new_document_checks_on_real_files() {
    let roots = std::env::var("RADO_SWEEP").expect("RADO_SWEEP: folders separated by ';'");
    let (mut read, mut hits) = (0u32, 0u32);
    for root in roots.split(';') {
        let documents = walkdir::WalkDir::new(root).into_iter().flatten().filter(|entry| {
            let ext = entry.path().extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
            ["msi", "docx", "docm", "xlsx", "xlsm"].contains(&ext.as_str()) && entry.metadata().is_ok_and(|m| m.is_file() && m.len() <= 64 << 20)
        });
        for entry in documents.take(600) {
            let Ok(data) = std::fs::read(entry.path()) else { continue };
            read += 1;
            for why in office::analyze(&entry.path().to_string_lossy(), &data) {
                if why.en.starts_with("DDE ") || why.en.contains("downloaded command") {
                    hits += 1;
                    println!("{}\ttotal\t{}", why.en, entry.path().display());
                }
            }
        }
    }
    println!("{read} documents read, {hits} new findings");
}
