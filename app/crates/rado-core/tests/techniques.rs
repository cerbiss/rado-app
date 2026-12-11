//! How much of a list of attack techniques RADO catches, and how often it cries wolf.
//!
//! Every sample in `techniques.json` is harmless text that only imitates what a technique
//! looks like: example.com addresses, no payloads. They are judged in memory, never written
//! to disk. The list was written for RADO, so it measures what RADO was taught, not how it
//! would fare against malware it has never met.

use rado_core::scan::Scanner;
use serde::Deserialize;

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

/// Only RADO's own engines, so the result does not depend on the antivirus installed.
fn judge(sample: &Sample) -> Option<String> {
    let scanner = Scanner::new(&std::env::temp_dir().join("rado-no-data")).without_antivirus();
    scanner.check_data(&format!("{}.{}", sample.name, sample.ext), sample.text.as_bytes()).map(|d| format!("{} {:?}", d.name, d.level))
}

#[test]
fn techniques_are_caught_and_ordinary_scripts_are_not() {
    let samples: Samples = serde_json::from_str(include_str!("techniques.json")).unwrap();
    let missed: Vec<&str> = samples.bad.iter().filter(|s| judge(s).is_none()).map(|s| s.name.as_str()).collect();
    let alarms: Vec<String> = samples.good.iter().filter_map(|s| judge(s).map(|found| format!("{}: {found}", s.name))).collect();
    eprintln!("caught {} of {} techniques", samples.bad.len() - missed.len(), samples.bad.len());
    eprintln!("false alarms: {} of {}", alarms.len(), samples.good.len());
    eprintln!("missed: {missed:?}");
    eprintln!("alarms: {alarms:#?}");
    assert!(missed.is_empty(), "missed: {missed:?}");
    assert!(alarms.is_empty(), "false alarms: {alarms:?}");
}

/// Variants written after the first rules, to see how they did on text they were not written
/// for: 17 of 24 caught and 4 of 24 false alarms (the engine before them: 10 and 4). The rules
/// were then improved with them, so they are now a regression check, not a fresh measure.
/// The one alarm left is the Chocolatey install line, which really is "download and run".
#[test]
fn later_variants_stay_caught() {
    let samples: Samples = serde_json::from_str(include_str!("unseen.json")).unwrap();
    let missed: Vec<&str> = samples.bad.iter().filter(|s| judge(s).is_none()).map(|s| s.name.as_str()).collect();
    let alarms: Vec<&str> = samples.good.iter().filter(|s| judge(s).is_some()).map(|s| s.name.as_str()).collect();
    assert!(missed.is_empty(), "missed: {missed:?}");
    assert_eq!(alarms, ["hg-choco"]);
}

/// Techniques added later: copy-and-run web pages, script droppers, reverse shells and the
/// quieter ways of switching protections off, each with ordinary files that look close.
#[test]
fn newer_techniques_are_caught_and_their_lookalikes_are_not() {
    let samples: Samples = serde_json::from_str(include_str!("newer.json")).unwrap();
    let missed: Vec<&str> = samples.bad.iter().filter(|s| judge(s).is_none()).map(|s| s.name.as_str()).collect();
    let alarms: Vec<String> = samples.good.iter().filter_map(|s| judge(s).map(|found| format!("{}: {found}", s.name))).collect();
    assert!(missed.is_empty(), "missed: {missed:?}");
    assert!(alarms.is_empty(), "false alarms: {alarms:?}");
}
