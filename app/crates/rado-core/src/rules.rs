//! The detection rules, loaded once from `rules.json`. Edit that file to change them.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::{bytes, Regex, RegexBuilder};
use serde::Deserialize;
/// A behaviour rule: worth `points` when it matches (at least `min` times if `min` > 0).
pub struct Rule {
    pub regex: Regex,
    pub min: usize,
    pub points: u32,
    pub category: String,
    pub fr: String,
    pub en: String,
}

/// A known malicious pattern.
pub struct Pattern {
    pub name: String,
    matcher: Matcher,
}

enum Matcher {
    Bytes(bytes::Regex),
    /// Back-references need a backtracking engine, which works on text.
    Backtracking(fancy_regex::Regex),
}

impl Pattern {
    pub fn is_match(&self, data: &[u8]) -> bool {
        match &self.matcher {
            Matcher::Bytes(regex) => regex.is_match(data),
            Matcher::Backtracking(regex) => regex.is_match(&String::from_utf8_lossy(data)).unwrap_or(false),
        }
    }
}

/// Several signs that only mean something together, such as "encrypts" and "walks folders"
/// and "removes the originals". Each is one way of attacking a computer.
pub struct Technique {
    pub name: String,
    ext: Vec<String>,
    all: Vec<Regex>,
    none: Vec<Regex>,
    pub severe: bool,
    /// Plain enough to act on a running command line.
    pub process: bool,
    pub fr: String,
    pub en: String,
}

impl Technique {
    pub fn applies(&self, ext: &str, text: &str) -> bool {
        self.ext.iter().any(|e| e == ext) && self.all.iter().all(|r| r.is_match(text)) && !self.none.iter().any(|r| r.is_match(text))
    }
}

pub struct Extensions {
    pub exec: HashSet<String>,
    pub document: HashSet<String>,
    pub pattern: HashSet<String>,
    pub hash: HashSet<String>,
    pub script: HashSet<String>,
    pub pe: HashSet<String>,
}

pub struct Rules {
    pub threshold: u32,
    pub common: Vec<Rule>,
    pub batch: Vec<Rule>,
    pub vbs: Vec<Rule>,
    pub ps: Vec<Rule>,
    pub web: Vec<Rule>,
    pub patterns: Vec<Pattern>,
    /// Every byte pattern in one automaton: a single pass says which of them can match,
    /// instead of running each regex over the whole file.
    pattern_set: bytes::RegexSet,
    /// Entry `i` of the set is `patterns[pattern_map[i]]`.
    pattern_map: Vec<usize>,
    /// Patterns that need the backtracking engine and cannot join the set.
    backtracking: Vec<usize>,
    pub pe_dangerous: Vec<bytes::Regex>,
    pub pe_execution: bytes::Regex,
    pub extensions: Extensions,
    /// SHA-256 (lowercase hex) to threat name.
    pub signatures: HashMap<String, String>,
    pub techniques: Vec<Technique>,
}

impl Rules {
    /// Indices into `patterns` of every pattern matching `data` or `norm`, in rule order.
    /// One automaton pass covers all the byte patterns; the rare backtracking ones are
    /// tried only afterwards.
    pub fn matching_patterns(&self, data: &[u8], norm: &[u8]) -> Vec<usize> {
        let on_data = self.pattern_set.matches(data);
        let on_norm = self.pattern_set.matches(norm);
        let mut found: Vec<usize> = self
            .pattern_map
            .iter()
            .enumerate()
            .filter(|(i, _)| on_data.matched(*i) || on_norm.matched(*i))
            .map(|(_, &pattern)| pattern)
            .collect();
        for &index in &self.backtracking {
            if self.patterns[index].is_match(data) || self.patterns[index].is_match(norm) {
                found.push(index);
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    }
}

/// A rule file as built into the program (see build.rs).
pub(crate) fn unscramble(bytes: &[u8]) -> String {
    let plain = bytes.iter().enumerate().map(|(i, b)| b ^ (i as u8).wrapping_mul(31).wrapping_add(0x5A)).collect();
    String::from_utf8(plain).expect("a rule file is not UTF-8")
}

macro_rules! rule_file {
    ($name:literal) => {
        $crate::rules::unscramble(include_bytes!(concat!(env!("OUT_DIR"), "/", $name)))
    };
}
pub(crate) use rule_file;

pub static RULES: LazyLock<Rules> = LazyLock::new(|| {
    let mut rules = load(&rule_file!("rules.bin")).expect("rules.json is invalid");
    rules.techniques.extend(more(&rule_file!("rules-more.bin")).expect("rules-more.toml is invalid"));
    rules
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoreTechnique {
    name: String,
    ext: Vec<String>,
    all: Vec<String>,
    #[serde(default)]
    none: Vec<String>,
    severe: bool,
    #[serde(default)]
    process: bool,
    mitre: String,
    fr: String,
    en: String,
}

#[derive(Deserialize)]
struct More {
    technique: Vec<MoreTechnique>,
}

/// File types named by a group, such as `@win`.
fn expand(ext: &str) -> Vec<&str> {
    match ext {
        "@win" => vec!["bat", "cmd", "hta", "js", "jse", "lnk", "ps1", "psm1", "vbe", "vbs", "wsf", "wsh"],
        "@py" => vec!["py", "pyw"],
        "@sh" => vec!["sh", "bash"],
        other => vec![other],
    }
}

fn more(toml: &str) -> Result<Vec<Technique>, String> {
    let more: More = toml::from_str(toml).map_err(|e| e.to_string())?;
    let compile = |list: &[String]| list.iter().map(|p| text_regex(p)).collect::<Result<Vec<_>, _>>();
    more.technique
        .into_iter()
        .map(|t| {
            Ok(Technique {
                ext: t.ext.iter().flat_map(|e| expand(e)).map(str::to_owned).collect(),
                all: compile(&t.all)?,
                none: compile(&t.none)?,
                severe: t.severe,
                process: t.process,
                fr: format!("{} (MITRE {})", t.fr, t.mitre),
                en: format!("{} (MITRE {})", t.en, t.mitre),
                name: t.name,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct RawRule {
    pattern: String,
    min: usize,
    points: u32,
    category: String,
    fr: String,
    en: String,
}

#[derive(Deserialize)]
struct RawPattern {
    pattern: String,
    name: String,
}

#[derive(Deserialize)]
struct RawTechnique {
    name: String,
    ext: Vec<String>,
    all: Vec<String>,
    #[serde(default)]
    none: Vec<String>,
    severe: bool,
    #[serde(default)]
    process: bool,
    fr: String,
    en: String,
}

#[derive(Deserialize)]
struct RawExtensions {
    exec: HashSet<String>,
    document: HashSet<String>,
    pattern: HashSet<String>,
    hash: HashSet<String>,
    script: HashSet<String>,
    pe: HashSet<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    threshold: u32,
    sets: HashMap<String, Vec<RawRule>>,
    patterns: Vec<RawPattern>,
    pe_dangerous: Vec<String>,
    pe_execution: String,
    extensions: RawExtensions,
    signatures: HashMap<String, String>,
    techniques: Vec<RawTechnique>,
}

// Bounded repetitions such as `.{0,900}` compile to large automata.
const SIZE_LIMIT: usize = 1 << 27;

fn text_regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .size_limit(SIZE_LIMIT)
        .build()
        .map_err(|e| format!("{pattern}: {e}"))
}

fn byte_regex(pattern: &str) -> Result<bytes::Regex, String> {
    bytes::RegexBuilder::new(pattern)
        .unicode(false) // `.` matches any byte, as the rules expect
        .size_limit(SIZE_LIMIT)
        .build()
        .map_err(|e| format!("{pattern}: {e}"))
}

fn load(json: &str) -> Result<Rules, String> {
    let mut raw: Raw = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let mut set = |name: &str| -> Result<Vec<Rule>, String> {
        raw.sets
            .remove(name)
            .ok_or_else(|| format!("missing rule set {name}"))?
            .into_iter()
            .map(|r| {
                Ok(Rule {
                    regex: text_regex(&r.pattern)?,
                    min: r.min,
                    points: r.points,
                    category: r.category,
                    fr: r.fr,
                    en: r.en,
                })
            })
            .collect()
    };
    let (common, batch, vbs, ps, web) = (set("common")?, set("batch")?, set("vbs")?, set("ps")?, set("web")?);

    let mut patterns = Vec::new();
    let mut set_sources = Vec::new();
    let mut pattern_map = Vec::new();
    let mut backtracking = Vec::new();
    for p in raw.patterns {
        let index = patterns.len();
        if p.pattern.contains(r"\1") {
            backtracking.push(index);
            let regex = fancy_regex::Regex::new(&p.pattern).map_err(|e| format!("{}: {e}", p.pattern))?;
            patterns.push(Pattern { name: p.name, matcher: Matcher::Backtracking(regex) });
        } else {
            set_sources.push(p.pattern.clone());
            pattern_map.push(index);
            patterns.push(Pattern { name: p.name, matcher: Matcher::Bytes(byte_regex(&p.pattern)?) });
        }
    }
    let pattern_set = bytes::RegexSetBuilder::new(&set_sources)
        .unicode(false)
        .size_limit(SIZE_LIMIT)
        .build()
        .map_err(|e| format!("pattern prefilter: {e}"))?;

    let compile = |list: &[String]| list.iter().map(|p| text_regex(p)).collect::<Result<Vec<_>, _>>();
    let techniques = raw
        .techniques
        .into_iter()
        .map(|t| {
            let (all, none) = (compile(&t.all)?, compile(&t.none)?);
            Ok(Technique { name: t.name, ext: t.ext, all, none, severe: t.severe, process: t.process, fr: t.fr, en: t.en })
        })
        .collect::<Result<_, String>>()?;

    let e = raw.extensions;
    Ok(Rules {
        threshold: raw.threshold,
        common,
        batch,
        vbs,
        ps,
        web,
        patterns,
        pattern_set,
        pattern_map,
        backtracking,
        pe_dangerous: raw.pe_dangerous.iter().map(|p| byte_regex(p)).collect::<Result<_, _>>()?,
        pe_execution: byte_regex(&raw.pe_execution)?,
        extensions: Extensions {
            exec: e.exec,
            document: e.document,
            pattern: e.pattern,
            hash: e.hash,
            script: e.script,
            pe: e.pe,
        },
        signatures: raw.signatures,
        techniques,
    })
}
