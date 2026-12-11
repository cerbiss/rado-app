//! Behaviour analysis of scripts: points for what the text would do.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::rules::{Rule, RULES};

/// Only the start of a very large script is read.
const MAX_CHARS: usize = 400_000;

#[derive(Debug, Clone, Serialize)]
pub struct Reason {
    pub points: u32,
    pub fr: String,
    pub en: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Clean,
    Watch,
    Likely,
    Severe,
}

impl Level {
    /// The lower of the two.
    fn min_with(self, other: Level) -> Level {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub score: u32,
    pub level: Level,
    /// Threat name, such as `Suspicious.Batch.WindowBomb`.
    pub name: String,
    pub reasons: Vec<Reason>,
}

fn level(score: u32) -> Level {
    match score {
        s if s >= 12 => Level::Severe,
        s if s >= RULES.threshold => Level::Likely,
        s if s >= 3 => Level::Watch,
        _ => Level::Clean,
    }
}

fn rules_for(ext: &str) -> Vec<&'static Rule> {
    let r = &*RULES;
    let sets: &[&'static Vec<Rule>] = match ext {
        "html" | "htm" => &[&r.web],
        "js" | "jse" => &[&r.web, &r.common],
        "hta" => &[&r.web, &r.common, &r.vbs],
        "bat" | "cmd" => &[&r.batch, &r.common],
        "vbs" | "vbe" | "wsf" | "wsh" => &[&r.vbs, &r.common],
        "ps1" => &[&r.ps, &r.common],
        // Python is not batch or VBScript: reading it as either finds things that are not there.
        // Its own attack patterns are the techniques.
        "py" | "pyw" => &[&r.common],
        _ => &[&r.batch, &r.vbs, &r.ps, &r.web, &r.common],
    };
    sets.iter().flat_map(|set| set.iter()).collect()
}

/// Decodes UTF-16, drops a UTF-8 BOM and removes the `^` used to disguise batch commands.
pub fn normalize<'a>(data: &'a [u8], ext: &str) -> Cow<'a, [u8]> {
    let mut out: Cow<[u8]> = match data {
        [0xFF, 0xFE, rest @ ..] => Cow::Owned(from_utf16(rest, u16::from_le_bytes)),
        [0xFE, 0xFF, rest @ ..] => Cow::Owned(from_utf16(rest, u16::from_be_bytes)),
        [0xEF, 0xBB, 0xBF, rest @ ..] => Cow::Borrowed(rest),
        _ => Cow::Borrowed(data),
    };
    if matches!(ext, "bat" | "cmd") && out.contains(&b'^') {
        let source = out.into_owned();
        let kept = source
            .iter()
            .enumerate()
            .filter(|&(i, &b)| b != b'^' || matches!(source.get(i + 1), Some(b'\r' | b'\n')))
            .map(|(_, &b)| b)
            .collect();
        out = Cow::Owned(kept);
    }
    out
}

fn from_utf16(data: &[u8], read: fn([u8; 2]) -> u16) -> Vec<u8> {
    let units = data.chunks_exact(2).map(|c| read([c[0], c[1]]));
    char::decode_utf16(units).filter_map(Result::ok).collect::<String>().into_bytes()
}

fn batch_has_loop(text: &str) -> bool {
    static FOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bfor\s+/l\b").unwrap());
    static LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*:(\w+)").unwrap());
    if FOR.is_match(text) {
        return true;
    }
    LABEL.captures_iter(text).any(|c| {
        let goto = format!(r"(?i)\bgoto\s+:?{}\b", regex::escape(&c[1]));
        Regex::new(&goto).is_ok_and(|g| g.is_match(&text[c.get(0).map_or(0, |m| m.end())..]))
    })
}

struct Score {
    reasons: Vec<Reason>,
    seen: HashSet<String>,
    /// Points per category, in the order the categories first appear.
    categories: Vec<(String, u32)>,
}

impl Score {
    fn add(&mut self, points: u32, category: &str, fr: String, en: String) {
        if !self.seen.insert(fr.clone()) {
            return;
        }
        self.reasons.push(Reason { points, fr, en });
        match self.categories.iter_mut().find(|(c, _)| c == category) {
            Some((_, total)) => *total += points,
            None => self.categories.push((category.to_owned(), points)),
        }
    }

    fn has(&self, category: &str) -> bool {
        self.categories.iter().any(|(c, _)| c == category)
    }
}

fn kind_label(ext: &str) -> &'static str {
    match ext {
        "bat" | "cmd" => "Batch",
        "vbs" | "vbe" => "VBS",
        "wsf" | "wsh" => "Script",
        "hta" => "HTA",
        "ps1" => "PowerShell",
        "js" | "jse" => "JS",
        "html" | "htm" => "Web",
        _ => "Script",
    }
}

fn category_label(category: &str) -> &'static str {
    match category {
        "popup" => "PopupBomb",
        "spawn" => "WindowBomb",
        "destructive" => "Destructive",
        "persistence" => "Persistence",
        "annoy" => "Annoyance",
        "download" => "Downloader",
        "webpopup" => "PopupSpam",
        "scam" => "TechSupportScam",
        "webdl" => "ForcedDownload",
        "defense" => "DefenseEvasion",
        "obfuscation" => "Obfuscation",
        "exfiltration" => "DataCollection",
        _ => "Behavior",
    }
}

/// True when what is started automatically looks like an attack rather than a program:
/// an interpreter, a download, a folder anyone can write to, or the script itself.
fn hides_what_it_starts(text: &str) -> bool {
    static MARKS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|\bcmd(?:\.exe)?\s+/c|%temp%|\\temp\\|%appdata%|\\appdata\\|\\public\\|programdata|\s-enc|hidden|https?://|%0|%~f0|%~dpnx0|scriptfullname")
            .expect("startup marks")
    });
    MARKS.is_match(text)
}

/// Lines that empty a cache Windows rebuilds by itself, the usual fix for a stuck printer
/// or update. They are left out of the judgement; the rest of the script still counts.
fn without_maintenance(text: &str) -> Cow<'_, str> {
    static CACHES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?im)^[ \t]*(?:del|erase|rd|rmdir)\b[^\r\n&|]*\\(?:spool\\printers|softwaredistribution|prefetch|windows\\temp|%windir%\\temp)\b[^\r\n&|]*$")
            .expect("cache lines")
    });
    CACHES.replace_all(text, "")
}

/// A restart that says it is coming, and waits: what updaters and administrators do.
fn announced_restart(text: &str) -> bool {
    static NOTICE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\bshutdown(?:\.exe)?\b[^\r\n]*[/-]t\s+[1-9]\d+|\b(?:restart|stop)-computer\b[^\r\n]*-confirm\b").expect("restart notice")
    });
    static NOW: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bshutdown(?:\.exe)?\b[^\r\n]*[/-]t\s+0\b|-confirm:\$false|(?m)^\s*goto\b|%0").expect("restart now"));
    NOTICE.is_match(text) && !NOW.is_match(text)
}

/// Scores the behaviour of already decoded script text. `ext` is lowercase, without the dot.
pub fn behaviour(text: &str, ext: &str, in_startup: bool) -> Analysis {
    let text = match text.char_indices().nth(MAX_CHARS) {
        Some((end, _)) => &text[..end],
        None => text,
    };
    let mut score = Score { reasons: Vec::new(), seen: HashSet::new(), categories: Vec::new() };

    let kept = without_maintenance(text);
    let text = kept.as_ref();
    for rule in rules_for(ext) {
        if rule.min == 0 {
            if rule.regex.is_match(text) {
                score.add(rule.points, &rule.category, rule.fr.clone(), rule.en.clone());
            }
        } else {
            let n = rule.regex.find_iter(text).count();
            if n >= rule.min {
                score.add(rule.points, &rule.category, format!("{} ({n} fois)", rule.fr), format!("{} ({n} times)", rule.en));
            }
        }
    }
    if matches!(ext, "bat" | "cmd") && (score.has("popup") || score.has("spawn")) && batch_has_loop(text) {
        score.add(
            3,
            "spawn",
            "Le script tourne en boucle sans fin (étiquette + goto)".into(),
            "The script loops forever (label and goto)".into(),
        );
    }
    if in_startup && !score.reasons.is_empty() {
        score.add(
            2,
            "persistence",
            "Se trouve dans le dossier Démarrage de Windows".into(),
            "Sits in the Windows Startup folder".into(),
        );
    }

    let total = score.reasons.iter().map(|r| r.points).sum();
    score.reasons.sort_by_key(|r| std::cmp::Reverse(r.points));
    // The category with the most points; the first seen wins a tie.
    let top = score
        .categories
        .iter()
        .fold(None::<&(String, u32)>, |best, c| match best {
            Some(b) if b.1 >= c.1 => Some(b),
            _ => Some(c),
        })
        .map_or("popup", |c| c.0.as_str());

    let only_startup = score.categories.iter().all(|(c, _)| c == "persistence") && !hides_what_it_starts(text);
    // Shutting down is the only thing it does, and it gives notice first.
    let only_restart = score.reasons.len() == 1 && score.has("destructive") && !in_startup && announced_restart(text);

    Analysis {
        score: total,
        level: if only_startup || only_restart { level(total).min_with(Level::Watch) } else { level(total) },
        name: format!("Suspicious.{}.{}", kind_label(ext), category_label(top)),
        reasons: score.reasons,
    }
}

/// Full explanation of a script: its behaviour plus every known pattern it contains.
pub fn explain(data: &[u8], ext: &str, in_startup: bool) -> Analysis {
    let norm = normalize(data, ext);
    explain_normalized(data, &norm, ext, in_startup)
}

/// [`explain`] when the caller has already normalised the file: the same work is not
/// repeated for every engine that wants to read the script.
pub fn explain_normalized(data: &[u8], norm: &[u8], ext: &str, in_startup: bool) -> Analysis {
    let text = String::from_utf8_lossy(norm);
    let mut analysis = behaviour(&text, ext, in_startup);
    // behaviour() only lowers a level when what it found is everyday on its own.
    let everyday = (analysis.level as u8) < (level(analysis.score) as u8);
    let mut only_startup = (everyday || analysis.score == 0) && !hides_what_it_starts(&text);
    let mut known = false;
    for index in RULES.matching_patterns(data, norm) {
        let pattern = &RULES.patterns[index];
        only_startup &= pattern.name == "Suspicious.Script.Persistence";
        known = true;
        analysis.reasons.push(Reason {
            points: 6,
            fr: format!("Motif malveillant connu : {}", pattern.name),
            en: format!("Known malicious pattern: {}", pattern.name),
        });
        analysis.score += 6;
    }
    analysis.reasons.sort_by_key(|r| std::cmp::Reverse(r.points));
    let calm = only_startup || (everyday && !known);
    analysis.level = if calm { level(analysis.score).min_with(Level::Watch) } else { level(analysis.score) };
    analysis
}
