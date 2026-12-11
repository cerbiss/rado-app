//! The analysis lab: one run says what RADO catches, what it flags by mistake, and what
//! changed since the run before. It reads only: nothing is run, moved, changed or downloaded.
//!
//!   cargo run --release -p rado-core --example lab -- [folder]... [--data DIR] [--max N]
//!       [--out DIR] [--fresh]
//!
//! Without folders it reads Program Files and your user folder. The list of files is kept
//! and read again next time, so two runs compare like with like (`--fresh` picks anew).
//! `--data` adds the downloaded rules held in a RADO data folder. It ends with an error code
//! when something got worse, so it can guard a change to the rules.
//!
//! The attacks are harmless imitations written alongside the rules: catching them shows the
//! rules still do what they did, not how much unknown malware would be caught.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rado_core::definitions::Definitions;
use rado_core::scan::Scanner;
use rado_core::script::Level;
use serde::{Deserialize, Serialize};

const KINDS: [&str; 31] = [
    "exe", "dll", "sys", "scr", "msi", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "html", "lnk", "py", "sh",
    "php", "docx", "xlsm", "docm", "zip", "jar", "reg", "pdf", "iso", "img", "cab", "gz", "tgz", "tar",
];
const LARGEST: u64 = 20 << 20;
const SAMPLE_FILES: [&str; 4] = ["techniques.json", "unseen.json", "newer.json", "more_samples.toml"];

#[derive(Deserialize)]
struct Sample {
    name: String,
    ext: String,
    text: String,
}

#[derive(Deserialize)]
struct Samples {
    bad: Vec<Sample>,
    good: Vec<Sample>,
}

/// What a run found, kept to compare the next one against.
#[derive(Default, Serialize, Deserialize)]
struct Outcome {
    caught: usize,
    attacks: usize,
    missed: BTreeSet<String>,
    lookalikes: usize,
    mistaken: BTreeSet<String>,
    files: usize,
    flagged: BTreeSet<String>,
}

/// Read at run time, so this program does not carry the text it tests for.
fn imitations(scanner: &Scanner, outcome: &mut Outcome) {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for file in SAMPLE_FILES {
        let text = std::fs::read_to_string(tests.join(file)).expect("a sample file");
        let samples: Samples = if file.ends_with(".toml") {
            toml::from_str(&text).expect("valid samples")
        } else {
            serde_json::from_str(&text).expect("valid samples")
        };
        let judge = |s: &Sample| scanner.check_data(&format!("{}.{}", s.name, s.ext), s.text.as_bytes());
        for sample in &samples.bad {
            outcome.attacks += 1;
            if judge(sample).is_some() {
                outcome.caught += 1;
            } else {
                outcome.missed.insert(format!("{file}: {}.{}", sample.name, sample.ext));
            }
        }
        for sample in &samples.good {
            outcome.lookalikes += 1;
            if let Some(found) = judge(sample) {
                outcome.mistaken.insert(format!("{file}: {}.{} ({})", sample.name, sample.ext, found.name));
            }
        }
    }
}

/// A file kept only in the cloud would be downloaded by reading it.
fn in_the_cloud(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    meta.file_attributes() & (OFFLINE | RECALL_ON_DATA_ACCESS) != 0
}

/// Up to `max` programs, scripts and documents, spread evenly over everything found.
fn pick(roots: &[PathBuf], max: usize) -> Vec<PathBuf> {
    // RADO's own repository holds the imitations: flagging those is no mistake.
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).map(Path::to_path_buf);
    let mut found = Vec::new();
    for root in roots {
        let walk = walkdir::WalkDir::new(root).into_iter().filter_entry(|e| own.as_deref() != Some(e.path()));
        for entry in walk.flatten() {
            let path = entry.path();
            let wanted = path.extension().and_then(|e| e.to_str()).is_some_and(|e| KINDS.contains(&e.to_lowercase().as_str()));
            if wanted && entry.file_type().is_file() && entry.metadata().is_ok_and(|m| m.len() <= LARGEST && !in_the_cloud(&m)) {
                found.push(path.to_owned());
            }
        }
    }
    found.sort();
    let step = found.len().div_ceil(max.max(1)).max(1);
    found.into_iter().step_by(step).collect()
}

fn list(title: &str, items: impl IntoIterator<Item = impl std::fmt::Display>) {
    let items: Vec<String> = items.into_iter().map(|i| i.to_string()).collect();
    if !items.is_empty() {
        println!("{title}");
        for item in items {
            println!("    {item}");
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut roots, mut data, mut max, mut fresh) = (Vec::new(), None, 5000usize, false);
    let mut out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/lab");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data" => data = args.next().map(PathBuf::from),
            "--out" => out = PathBuf::from(args.next().expect("--out needs a folder")),
            "--max" => max = args.next().and_then(|n| n.parse().ok()).expect("--max needs a number"),
            "--fresh" => fresh = true,
            _ => roots.push(PathBuf::from(arg)),
        }
    }
    if roots.is_empty() {
        roots = ["ProgramFiles", "ProgramFiles(x86)", "USERPROFILE"].iter().filter_map(std::env::var_os).map(PathBuf::from).collect();
    }
    std::fs::create_dir_all(&out).expect("the lab folder");

    // Only RADO's own engines, so the result does not depend on the antivirus installed.
    let scanner = |dir: &Path| {
        let definitions = data.as_deref().and_then(Definitions::load).map(Arc::new);
        Scanner::new(dir).with_definitions(definitions).without_antivirus()
    };
    let scanner = scanner(data.as_deref().unwrap_or(&out.join("no-data")));
    let mut outcome = Outcome::default();
    imitations(&scanner, &mut outcome);

    let list_path = out.join("files.txt");
    let kept = (!fresh).then(|| std::fs::read_to_string(&list_path).ok()).flatten();
    let files: Vec<PathBuf> = match kept {
        Some(text) => text.lines().map(PathBuf::from).filter(|p| p.is_file()).collect(),
        None => {
            println!("Choosing files…");
            let files = pick(&roots, max);
            let text: String = files.iter().map(|p| format!("{}\n", p.display())).collect();
            std::fs::write(&list_path, text).expect("the file list");
            files
        }
    };
    println!("Reading {} files…", files.len());
    let report = scanner.scan(&files, &AtomicBool::new(false), |_, _| {});
    outcome.files = report.scanned;
    outcome.flagged = report
        .detections
        .iter()
        .filter(|d| matches!(d.level, Level::Likely | Level::Severe))
        .map(|d| format!("{}  [{}]", d.path.display(), d.name))
        .collect();

    println!("\nImitated attacks caught: {} of {}", outcome.caught, outcome.attacks);
    list("  missed:", &outcome.missed);
    println!("Ordinary lookalikes flagged: {} of {}", outcome.mistaken.len(), outcome.lookalikes);
    list("  flagged:", &outcome.mistaken);
    println!("Real files flagged: {} of {} ({:.0} s)", outcome.flagged.len(), outcome.files, report.elapsed_ms as f64 / 1000.0);
    list("  flagged:", &outcome.flagged);

    // Running programs differ from one run to the next, so memory is shown, not compared.
    let (read, in_memory) = rado_core::memory::check(&scanner, &AtomicBool::new(false), |_| {});
    println!("Running programs with something hidden in memory: {} of {read} looked at", in_memory.len());
    list("  found:", in_memory.iter().map(|d| format!("{}  [{}]", d.path.display(), d.name)));

    let last_path = out.join("last.json");
    let last: Option<Outcome> = std::fs::read_to_string(&last_path).ok().and_then(|text| serde_json::from_str(&text).ok());
    let mut worse = false;
    if let Some(last) = last {
        println!("\nSince the last run:");
        let new_misses: Vec<&String> = outcome.missed.difference(&last.missed).collect();
        let new_mistakes: Vec<&String> = outcome.mistaken.difference(&last.mistaken).collect();
        let new_flags: Vec<&String> = outcome.flagged.difference(&last.flagged).collect();
        worse = !new_misses.is_empty() || !new_mistakes.is_empty() || !new_flags.is_empty();
        if !worse {
            println!("  nothing got worse");
        }
        list("  now missed:", new_misses);
        list("  lookalikes now flagged:", new_mistakes);
        list("  real files now flagged:", new_flags);
        list("  now caught:", last.missed.difference(&outcome.missed));
        list("  real files no longer flagged:", last.flagged.difference(&outcome.flagged));
    }
    std::fs::write(&last_path, serde_json::to_string_pretty(&outcome).expect("outcome")).expect("last run");
    println!("\nKept in {}", out.display());
    if worse {
        std::process::exit(1);
    }
}
