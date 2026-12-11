//! Command-line scan, used to measure detections and false alarms.
//! `cargo run --release --example scan -- [--no-antivirus] [--rules <dir>] <path>...`

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use rado_core::definitions::Definitions;
use rado_core::scan::Scanner;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut paths = Vec::new();
    let mut antivirus = true;
    let mut definitions = None;
    let mut why = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-antivirus" => antivirus = false,
            "--why" => why = true,
            "--list" => {
                let list = std::fs::read_to_string(args.next().expect("--list needs a file")).expect("readable list");
                paths.extend(list.lines().filter(|line| !line.is_empty()).map(PathBuf::from));
            }
            // Community rules already on disk, never downloaded.
            "--rules-local" => {
                let dir = PathBuf::from(args.next().expect("--rules-local needs a folder"));
                definitions = Definitions::load(&dir).map(Arc::new);
                println!("community rules: {}", definitions.as_ref().map_or(0, |d| d.count));
            }
            "--rules" => {
                let dir = PathBuf::from(args.next().expect("--rules needs a folder"));
                let options = rado_core::feeds::Options { profile: rado_core::feeds::Profile::Core, ..Default::default() };
                definitions = Definitions::load(&dir)
                    .or_else(|| rado_core::feeds::update(&dir, &options).ok().and_then(|_| Definitions::load(&dir)))
                    .map(Arc::new);
                println!("community rules: {}", definitions.as_ref().map_or(0, |d| d.count));
            }
            _ => paths.push(PathBuf::from(arg)),
        }
    }
    let mut scanner = Scanner::new(&rado_core::data_dir()).with_definitions(definitions);
    if !antivirus {
        scanner = scanner.without_antivirus();
    }
    let report = scanner.scan(&paths, &AtomicBool::new(false), |_, _| {});
    for d in &report.detections {
        println!("{:?}\t{}\t{:?}\t{}", d.level, d.name, d.engines, d.path.display());
        if why {
            for reason in &d.reasons {
                println!("    {} {}", reason.points, reason.en);
            }
        }
    }
    println!("scanned {} files in {:.1} s, {} detections", report.scanned, report.elapsed_ms as f64 / 1000.0, report.detections.len());
}
