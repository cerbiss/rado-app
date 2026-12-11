//! Every sample here is harmless: text that only looks like what it imitates.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use base64::Engine as _;
use rado_core::definitions::Definitions;
use rado_core::quarantine::{Error, Quarantine};
use rado_core::scan::{sha256_hex, Detection, Engine, Scanner};
use rado_core::script::{explain, Level};
use serde::Deserialize;

/// A fresh folder under the temp directory, removed when dropped.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rado-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    /// Only RADO's own engines, so results do not depend on the antivirus installed.
    fn scanner(&self) -> Scanner {
        Scanner::new(&self.0.join("data")).without_antivirus()
    }

    fn check(&self, name: &str, content: impl AsRef<[u8]>) -> Option<Detection> {
        self.scanner().check_file(&self.file(name, content))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn encoded_powershell(script: &str) -> String {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

#[derive(Deserialize)]
struct Sample {
    ext: String,
    text: String,
    score: u32,
    reasons: Vec<String>,
}

/// Scores recorded from the Python prototype, with its two rule bugs corrected.
#[test]
fn scores_match_the_prototype() {
    let samples: Vec<Sample> = serde_json::from_str(include_str!("samples.json")).unwrap();
    assert!(samples.len() >= 30);
    for (i, sample) in samples.iter().enumerate() {
        let found = explain(sample.text.as_bytes(), sample.ext.trim_start_matches('.'), false);
        let mut reasons: Vec<&str> = found.reasons.iter().map(|r| r.fr.as_str()).collect();
        reasons.sort_unstable();
        assert_eq!(reasons, sample.reasons, "sample {i}: {:?}", sample.text);
        assert_eq!(found.score, sample.score, "sample {i}: {:?}", sample.text);
    }
}

#[derive(Deserialize)]
struct BenignSample {
    name: String,
    ext: String,
    text: String,
}

/// Harmless scripts that merely look suspicious: installers, backups, admin helpers.
/// They must stay Quiet, or at most Watch when the behaviour is genuinely ambiguous.
#[test]
fn benign_samples_stay_quiet() {
    // A scheduled task or a self-updater is the same shape as malware persistence, so
    // those few may reach Watch, but nothing here may ever be Likely or worse.
    let watch_ok: &[&str] = &[];
    let samples: Vec<BenignSample> = serde_json::from_str(include_str!("benign.json")).unwrap();
    assert!(samples.len() >= 20);
    let mut bad = Vec::new();
    for sample in &samples {
        let found = explain(sample.text.as_bytes(), sample.ext.trim_start_matches('.'), false);
        let allowed = if watch_ok.contains(&sample.name.as_str()) { Level::Watch } else { Level::Clean };
        if found.level != Level::Clean && found.level != allowed {
            bad.push(format!(
                "{}: {:?} scored {} with {:?}",
                sample.name,
                found.level,
                found.score,
                found.reasons.iter().map(|r| r.fr.as_str()).collect::<Vec<_>>()
            ));
        }
    }
    assert!(bad.is_empty(), "benign samples were flagged:\n{}", bad.join("\n"));
}

#[test]
fn window_loop_is_very_dangerous() {
    let found = explain(b"@echo off\r\n:loop\r\nstart cmd\r\ngoto loop\r\n", "bat", false);
    assert_eq!(found.level, Level::Severe);
}

#[test]
fn utf16_and_caret_tricks_are_seen_through() {
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain("Do\r\n MsgBox 1\r\nLoop\r\n".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    assert!(explain(&utf16, "vbs", false).score >= 6);
    assert!(explain(b"s^t^a^r^t %0\r\n", "bat", false).score >= 6);
}

#[test]
fn encoded_powershell_is_opened() {
    let temp = Temp::new("encoded");
    let hidden = encoded_powershell("vssadmin delete shadows /all /quiet");
    let found = temp.check("update.ps1", format!("powershell -w hidden -enc {hidden}\n")).expect("detected");
    assert_eq!(found.level, Level::Severe);
    assert!(found.reasons.iter().any(|r| r.en.contains("Destroys Windows backups")), "{:?}", found.reasons);

    // The same encoding around something harmless raises no alarm.
    let calm = encoded_powershell("Get-ChildItem | Sort-Object Length | Select-Object -First 5");
    assert!(temp.check("list.ps1", format!("powershell -enc {calm}\n")).is_none());
}

#[test]
fn spelled_out_commands_are_rebuilt() {
    let temp = Temp::new("chars");
    let spelled: Vec<String> = "vssadmin delete shadows".chars().map(|c| format!("[char]{}", c as u32)).collect();
    let found = temp.check("a.ps1", format!("$c = {}\niex $c\n", spelled.join("+"))).expect("detected");
    assert_eq!(found.level, Level::Severe);
}

#[test]
fn zips_are_opened() {
    let temp = Temp::new("zip");
    let path = temp.0.join("holiday.zip");
    let mut zip = zip::ZipWriter::new(fs::File::create(&path).unwrap());
    zip.start_file("photos/start.bat", zip::write::SimpleFileOptions::default()).unwrap();
    zip.write_all(b"@echo off\n:a\nstart cmd\ngoto a\n").unwrap();
    zip.finish().unwrap();
    let found = temp.scanner().check_file(&path).expect("detected");
    assert!(found.reasons.iter().any(|r| r.en.contains("photos/start.bat")), "{:?}", found.reasons);
}

#[test]
fn name_tricks_and_disguised_programs() {
    let temp = Temp::new("names");
    assert!(temp.check("invoice.pdf.exe", "not really a program").is_some());
    assert!(temp.check("photo\u{202e}gpj.exe", "x").is_some());
    // This test program is itself a real Windows executable.
    let program = fs::read(std::env::current_exe().unwrap()).unwrap();
    let found = temp.check("holiday.jpg", &program).expect("a program wearing a picture's name");
    assert_eq!(found.level, Level::Severe);
}

#[test]
fn program_habits_must_add_up() {
    use rado_core::pe::{judge_imports, judge_strings, Habits, THRESHOLD};
    let mut thief = Habits::default();
    let imports: HashSet<&str> =
        ["CryptUnprotectData", "GetAsyncKeyState", "WinHttpOpen", "OpenProcess"].into_iter().collect();
    judge_imports(&imports, &mut thief);
    judge_strings(r"\Google\Chrome\User Data\Default\Login Data https://discord.com/api/webhooks/1/x", &mut thief);
    assert!(thief.points >= THRESHOLD, "{}", thief.points);

    let mut ordinary = Habits::default();
    let imports: HashSet<&str> = ["IsDebuggerPresent", "LoadLibraryA", "GetProcAddress", "VirtualAlloc", "InternetOpenW"].into_iter().collect();
    judge_imports(&imports, &mut ordinary);
    assert!(ordinary.points < THRESHOLD, "{}", ordinary.points);
}

#[test]
fn community_style_rules_apply() {
    let temp = Temp::new("yara");
    let definitions = Definitions::from_source(
        r#"rule Test_Marker { meta: score = 90 strings: $a = "rado-yara-marker" condition: $a }
           rule Broken { condition: nothing_defined }"#,
    )
    .expect("the good rule survives the broken one");
    assert_eq!(definitions.count, 1);
    let file = temp.file("data.bin.txt", "xx rado-yara-marker xx");
    let found = temp.scanner().with_definitions(Some(definitions.into())).check_file(&file).expect("detected");
    assert_eq!((found.name.as_str(), found.engines.contains(&Engine::Yara)), ("Test_Marker", true));
}

/// Uses Microsoft's harmless AMSI test sample, built in memory.
#[test]
fn windows_antivirus_engine_answers() {
    if !rado_core::antivirus::works() {
        eprintln!("no antivirus engine registered with AMSI: skipped");
        return;
    }
    assert_eq!(rado_core::antivirus::scan("note.txt", b"Buy bread."), Some(false));
}

#[test]
fn folder_scan_reports_only_what_is_wrong() {
    let temp = Temp::new("scan");
    temp.file("loop.bat", "@echo off\n:a\nstart cmd\ngoto a\n");
    temp.file("deep/invoice.pdf.exe", "not really a program");
    temp.file("deep/backup.bat", "@echo off\nxcopy photos E:\\ /s\n");
    temp.file("notes.txt", "Buy bread.");
    temp.file("article.txt", "An article that merely mentions mimikatz.");
    temp.file("photo.jpg", "not scanned");

    let report = temp.scanner().scan(std::slice::from_ref(&temp.0), &AtomicBool::new(false), |_, _| {});
    let mut found: Vec<String> = report.detections.iter().map(|d| d.path.file_name().unwrap().to_string_lossy().into_owned()).collect();
    found.sort_unstable();
    assert_eq!(report.scanned, 5);
    assert_eq!(found, ["invoice.pdf.exe", "loop.bat"]);
}

#[test]
fn user_signatures_are_loaded() {
    let temp = Temp::new("signature");
    let file = temp.file("tool.exe", "pretend payload");
    temp.file("data/signatures.txt", format!("# mine\n{};Test.Sample\n", sha256_hex(&file).unwrap().to_uppercase()));
    let found = temp.scanner().check_file(&file).unwrap();
    assert_eq!((found.name.as_str(), found.engines.contains(&Engine::Signature)), ("Test.Sample", true));
}

#[test]
fn system_folders_are_left_alone() {
    let windows = PathBuf::from(std::env::var("SystemRoot").unwrap());
    let temp = Temp::new("protected");
    assert!(temp.scanner().check_file(&windows.join("System32\\cmd.exe")).is_none());
    let quarantine = Quarantine::open(&temp.0).unwrap();
    assert!(matches!(quarantine.add(&windows.join("notepad.exe"), "x"), Err(Error::Protected)));
}

#[test]
fn quarantine_goes_both_ways() {
    let temp = Temp::new("quarantine");
    let file = temp.file("bad.bat", "start %0");
    let quarantine = Quarantine::open(&temp.0.join("data")).unwrap();

    let item = quarantine.add(&file, "Test").unwrap();
    assert!(!file.exists());
    assert_eq!(quarantine.list().unwrap().len(), 1);

    // Never overwrite a file that appeared in the meantime.
    fs::write(&file, "something else").unwrap();
    assert!(matches!(quarantine.restore(&item.id), Err(Error::Occupied)));
    fs::remove_file(&file).unwrap();

    quarantine.restore(&item.id).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "start %0");
    assert!(quarantine.list().unwrap().is_empty());

    assert!(matches!(quarantine.delete("../../etc"), Err(Error::Unknown)));
}
