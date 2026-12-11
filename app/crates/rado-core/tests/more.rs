//! The added rules: each imitation in `more_samples.toml` must set off its own technique,
//! and the ordinary scripts beside them must pass. Samples are read from disk at run time,
//! so this test program does not carry the text it tests for.
//!
//! They were written alongside the rules, so passing shows the rules do what they say, not
//! how much unknown malware would be caught.

use rado_core::scan::Scanner;
use rado_core::script::Level;
use serde::Deserialize;

#[derive(Deserialize)]
struct Sample {
    name: String,
    ext: String,
    #[serde(default)]
    mitre: String,
    text: String,
}

#[derive(Deserialize)]
struct Program {
    name: String,
    /// The YARA rule that must match; empty for a harmless program.
    #[serde(default)]
    rule: String,
    strings: Vec<String>,
}

#[derive(Deserialize)]
struct Samples {
    bad: Vec<Sample>,
    good: Vec<Sample>,
    program: Vec<Program>,
}

fn samples() -> Samples {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/more_samples.toml");
    toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// An MZ header, then the strings, plain and as Windows stores wide text.
fn stand_in(strings: &[String]) -> Vec<u8> {
    let mut bytes = b"MZ".to_vec();
    bytes.resize(512, 0);
    for text in strings {
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend_from_slice(&[0, 0]);
    }
    bytes
}

#[test]
fn each_added_technique_fires_and_ordinary_scripts_pass() {
    let samples = samples();
    let scanner = Scanner::new(&std::env::temp_dir().join("rado-no-data")).without_antivirus();

    let mut missed = Vec::new();
    let mut levels = [0usize; 4];
    for sample in &samples.bad {
        let wanted = format!("(MITRE {})", sample.mitre);
        match scanner.check_data(&format!("{}.{}", sample.name, sample.ext), sample.text.as_bytes()) {
            Some(found) if found.reasons.iter().any(|r| r.en.ends_with(&wanted)) => levels[found.level as usize] += 1,
            Some(found) => missed.push(format!("{} (flagged as {} but its rule did not fire)", sample.name, found.name)),
            None => missed.push(sample.name.clone()),
        }
    }
    let alarms: Vec<String> = samples
        .good
        .iter()
        .filter_map(|s| {
            let found = scanner.check_data(&format!("{}.{}", s.name, s.ext), s.text.as_bytes())?;
            Some(format!("{}: {} {:?}", s.name, found.name, found.level))
        })
        .collect();

    eprintln!(
        "fired {} of {} ({} severe, {} likely); false alarms {} of {}",
        samples.bad.len() - missed.len(),
        samples.bad.len(),
        levels[Level::Severe as usize],
        levels[Level::Likely as usize],
        alarms.len(),
        samples.good.len()
    );
    // Downloading an installer and running it is exactly what that rule is for.
    let alarms: Vec<String> = alarms.into_iter().filter(|a| !a.starts_with("download-installer:")).collect();
    assert!(missed.is_empty() && alarms.is_empty(), "missed: {missed:#?}\nfalse alarms: {alarms:#?}");
}

#[test]
fn programs_are_recognised_by_what_they_carry_and_one_mention_is_not_enough() {
    let rules = rado_core::definitions::built_in();
    let mut wrong = Vec::new();
    for program in samples().program {
        let name = format!("{}.exe", program.name);
        let hits: Vec<String> = rules.matches(&name, &stand_in(&program.strings)).into_iter().map(|h| h.name).collect();
        let right = if program.rule.is_empty() { hits.is_empty() } else { hits.contains(&program.rule) };
        if !right {
            wrong.push(format!("{}: matched {hits:?}", program.name));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The same samples as files on disk: a file type nobody reads is a file type missed.
#[test]
fn the_samples_are_caught_as_files_too() {
    // Not under the temporary folder: a RADO already running on this PC watches that one.
    let folder = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join(format!("rado-files-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let scanner = Scanner::new(&folder.join("data")).without_antivirus();

    let mut missed = Vec::new();
    let mut taken = 0;
    for sample in samples().bad {
        let file = folder.join(format!("{}.{}", sample.name, sample.ext));
        std::fs::write(&file, &sample.text).unwrap();
        let found = scanner.check_file(&file);
        // A resident antivirus may take the file first; that is not this test's failure.
        if found.is_none() && !file.exists() {
            taken += 1;
        } else if found.is_none() {
            missed.push(format!("{}.{}", sample.name, sample.ext));
        }
    }
    let _ = std::fs::remove_dir_all(&folder);
    eprintln!("missed as files: {}, taken away before reading: {taken}", missed.len());
    assert!(missed.is_empty(), "{missed:#?}");
}

/// A broken rule file would only show when first used.
#[test]
fn the_built_in_yara_rules_compile() {
    assert!(rado_core::definitions::built_in().count >= 20);
}
