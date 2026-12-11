//! Measures false alarms and speed on real files. Reads only: nothing is run, moved or
//! changed. Uses RADO's own engines (no Windows antivirus, no downloaded rules unless a
//! data folder holding them is given).
//!
//!   cargo run -p rado-core --example measure -- <report.tsv> <folder>... [--data DIR] [--max N]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use rado_core::definitions::Definitions;
use rado_core::scan::Scanner;
use rayon::prelude::*;

const KINDS: [&str; 24] = [
    "exe", "dll", "sys", "scr", "msi", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "html", "lnk", "py", "sh",
    "php", "docx", "xlsm", "docm", "zip", "jar", "reg",
];
const LARGEST: u64 = 20 << 20;

fn collect(root: &Path, out: &mut Vec<PathBuf>) {
    for entry in walkdir::WalkDir::new(root).into_iter().flatten() {
        let path = entry.path();
        let wanted = path.extension().and_then(|e| e.to_str()).is_some_and(|e| KINDS.contains(&e.to_lowercase().as_str()));
        if wanted && entry.file_type().is_file() && entry.metadata().is_ok_and(|m| m.len() <= LARGEST) {
            out.push(path.to_owned());
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let report = PathBuf::from(args.next().expect("a report file"));
    let (mut roots, mut data, mut max) = (Vec::new(), None, 4000usize);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data" => data = args.next().map(PathBuf::from),
            "--max" => max = args.next().and_then(|n| n.parse().ok()).expect("a number after --max"),
            _ => roots.push(PathBuf::from(arg)),
        }
    }

    let mut files = Vec::new();
    for root in &roots {
        let mut found = Vec::new();
        collect(root, &mut found);
        found.sort();
        // An even spread over the folder rather than its first few thousand files.
        let step = found.len().div_ceil(max).max(1);
        files.extend(found.into_iter().step_by(step));
    }

    let data_dir = data.unwrap_or_else(|| std::env::temp_dir().join("rado-no-data"));
    let loaded = Instant::now();
    let scanner = Scanner::new(&data_dir)
        .with_definitions(Definitions::load(&data_dir).map(std::sync::Arc::new))
        .without_antivirus();
    let load = loaded.elapsed();

    let started = Instant::now();
    let done = AtomicUsize::new(0);
    let found = Mutex::new(Vec::new());
    files.par_iter().for_each(|file| {
        if let Some(detection) = scanner.check_file(file) {
            found.lock().unwrap().push(detection);
        }
        done.fetch_add(1, Ordering::Relaxed);
    });
    let took = started.elapsed();

    let mut found = found.into_inner().unwrap();
    found.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
    let mut levels = BTreeMap::new();
    let mut out = std::fs::File::create(&report).expect("report file");
    for d in &found {
        *levels.entry(format!("{:?}", d.level)).or_insert(0) += 1;
        let why = d.reasons.first().map_or("", |r| r.en.as_str());
        writeln!(out, "{:?}\t{}\t{}\t{}\t{why}", d.level, d.name, d.protected, d.path.display()).unwrap();
    }
    println!(
        "{} files in {:.1} s (engine ready in {:.1} s); flagged {}: {levels:?}",
        done.load(Ordering::Relaxed),
        took.as_secs_f32(),
        load.as_secs_f32(),
        found.len()
    );
}
