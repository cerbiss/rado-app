//! Judges a command line, for commands that never touch a file.
//!
//! Only unmistakable commands are `Severe`, because those are stopped at once. Commands that
//! honest installers also use are `Likely`: reported, not stopped.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use crate::deobfuscate::{self, Hidden};
use crate::rules::RULES as DETECTION;
use crate::script::{Level, Reason};

struct Rule {
    regex: Regex,
    severe: bool,
    fr: &'static str,
    en: &'static str,
}

fn rule(pattern: &str, severe: bool, fr: &'static str, en: &'static str) -> Rule {
    Rule { regex: Regex::new(pattern).expect("command rule"), severe, fr, en }
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        rule(r"(?i)\bvssadmin(?:\.exe)?\s+delete\s+shadows|\bwmic(?:\.exe)?\s+shadowcopy\s+delete|\bwbadmin(?:\.exe)?\s+delete\s+catalog|\bbcdedit\b.{0,60}recoveryenabled\s+no",
            true, "Détruit les sauvegardes de Windows", "Destroys Windows backups"),
        rule(r#"(?i)\bmshta(?:\.exe)?["']?\s+["']?(?:https?:|javascript:|vbscript:)"#,
            true, "Exécute du code distant avec mshta", "Runs remote code through mshta"),
        rule(r"(?i)\bregsvr32(?:\.exe)?\b.{0,80}/i:\s*https?:",
            true, "Charge un script distant avec regsvr32", "Loads a remote script through regsvr32"),
        rule(r"(?i)\brundll32(?:\.exe)?\b\s+javascript:",
            true, "Exécute du JavaScript avec rundll32", "Runs JavaScript through rundll32"),
        rule(r"(?i)\bcertutil(?:\.exe)?\b.{0,80}-urlcache\b.{0,120}https?:",
            true, "Télécharge un fichier avec certutil", "Downloads a file with certutil"),
        rule(r"(?i)(?:set|add)-mppreference\b.{0,160}(?:-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection)\s+(?:\$true|1)|-exclusionpath)",
            true, "Affaiblit Microsoft Defender", "Weakens Microsoft Defender"),
        rule(r"(?i)amsi(?:init)?failed|\[ref\]\.assembly\.gettype\(.{0,60}amsi",
            true, "Tente de contourner l’analyse antivirus", "Tries to get around antivirus scanning"),
        rule(r"(?is)net\.sockets\.tcpclient.{0,600}getstream",
            true, "Ouvre un accès à distance (reverse shell)", "Opens remote access (reverse shell)"),
        rule(r"(?i)\bwevtutil(?:\.exe)?\s+cl\s+(?:security|system)\b",
            true, "Efface les journaux de Windows", "Wipes Windows logs"),
        rule(r"(?is)(?:\biex\b|invoke-expression).{0,300}(?:downloadstring|invoke-webrequest|invoke-restmethod|\b(?:iwr|irm)\b(?:\s*\(|\s+(?:[-$@'\x22(]|https?:|[\w-]+[./])))|(?:downloadstring|invoke-webrequest|invoke-restmethod|\b(?:iwr|irm)\b(?:\s*\(|\s+(?:[-$@'\x22(]|https?:|[\w-]+[./]))).{0,300}(?:\|\s*iex\b|invoke-expression)",
            false, "Télécharge un script et l’exécute aussitôt", "Downloads a script and runs it at once"),
        rule(r"(?i)\bbitsadmin(?:\.exe)?\s+/transfer\b.{0,200}https?:",
            false, "Télécharge un fichier avec bitsadmin", "Downloads a file with bitsadmin"),
    ]
});

pub struct Verdict {
    pub level: Level,
    pub reasons: Vec<Reason>,
}

/// Removes the `^` that cmd.exe ignores inside a word (`p^ow^er^shell`).
fn without_carets(command: &str) -> Cow<'_, str> {
    if !command.contains('^') {
        return Cow::Borrowed(command);
    }
    let mut out = String::with_capacity(command.len());
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        let inside_word = c == '^'
            && out.ends_with(|p: char| p.is_ascii_alphanumeric() || p == '-' || p == '/')
            && chars.peek().is_some_and(char::is_ascii_alphanumeric);
        if !inside_word {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

pub fn judge(command: &str) -> Option<Verdict> {
    let plain = without_carets(command);
    let command = plain.as_ref();
    let unmasked = deobfuscate::unmask(command);
    let encoded = unmasked.layers.iter().any(|l| l.how == Hidden::Command);
    let mut texts = vec![command];
    texts.extend(unmasked.layers.iter().map(|l| l.text.as_str()));

    let mut reasons = Vec::new();
    let mut severe = false;
    for r in RULES.iter().filter(|r| texts.iter().any(|t| r.regex.is_match(t))) {
        severe |= r.severe;
        reasons.push(Reason { points: if r.severe { 12 } else { 6 }, fr: r.fr.into(), en: r.en.into() });
    }
    for t in DETECTION.techniques.iter().filter(|t| t.process && texts.iter().any(|text| t.applies("cmd", text))) {
        severe |= t.severe;
        reasons.push(Reason { points: if t.severe { 12 } else { 6 }, fr: t.fr.clone(), en: t.en.clone() });
    }
    if reasons.is_empty() {
        return None;
    }
    // Hiding a dangerous command removes any benefit of the doubt.
    if encoded {
        severe = true;
        reasons.push(Reason { points: 6, fr: "Commande cachée par encodage".into(), en: "Command hidden by encoding".into() });
    }
    Some(Verdict { level: if severe { Level::Severe } else { Level::Likely }, reasons })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carets_do_not_hide_a_command() {
        let hidden = "vss^ad^min del^ete sha^dows /all";
        assert!(judge(hidden).is_some_and(|v| v.level == Level::Severe));
        // A caret that means something is kept, and a harmless line stays harmless.
        let kept = r#"findstr "^abc" file ^& echo 2^^8"#;
        assert_eq!(without_carets(kept), kept);
        assert!(judge("git log HEAD^ --one^line").is_none());
    }
}
