//! Read-only measurements of the engine: how long it takes to load, how long files
//! take, and what a signature check costs cold and warm.
//!
//!   cargo run --release -p rado-core --example bench -- [data-dir] [file...]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use rado_core::definitions::Definitions;
use rado_core::scan::Scanner;

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn main() {
    let mut args = std::env::args().skip(1);
    let data = args.next().map(PathBuf::from).unwrap_or_else(rado_core::data_dir);
    let files: Vec<PathBuf> = args.map(PathBuf::from).collect();

    let start = Instant::now();
    let definitions = Definitions::load(&data);
    println!("definitions load: {:.1} ms ({} rules)", ms(start), definitions.as_ref().map_or(0, |d| d.count));

    let start = Instant::now();
    let bare = Scanner::new(&data).without_antivirus();
    println!("scanner without definitions: {:.1} ms", ms(start));
    let start = Instant::now();
    let scanner = Scanner::new(&data).with_definitions(definitions.map(Arc::new)).without_antivirus();
    println!("scanner with definitions: {:.1} ms", ms(start));
    drop(bare);

    for file in files {
        if !file.is_file() {
            continue;
        }
        let size = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        // One cold pass, then the warm median of five.
        let start = Instant::now();
        let found = scanner.check_file(&file);
        let cold = ms(start);
        let mut warm = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            let _ = scanner.check_file(&file);
            warm.push(ms(start));
        }
        warm.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "{} ({} KB): cold {:.1} ms, warm p50 {:.1} ms, max {:.1} ms, verdict {:?}",
            file.display(),
            size / 1024,
            cold,
            warm[2],
            warm[4],
            found.map(|d| d.name)
        );

        let start = Instant::now();
        let trusted = rado_core::is_trusted(&file);
        let cold = ms(start);
        let start = Instant::now();
        let again = rado_core::is_trusted(&file);
        println!("  authenticode: cold {:.1} ms ({trusted}), warm {:.3} ms ({again})", cold, ms(start));
    }
}
