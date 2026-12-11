//! YARA rules: RADO's own set, plus the community sets downloaded by [`crate::feeds`],
//! kept compiled on disk.

use std::fs;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use yara_x::{Compiler, MetaValue, Rules, Scanner};

use crate::script::Level;

pub const FILE: &str = "definitions.yrc";
/// Variables some community rules expect from their usual host program.
pub(crate) const GLOBALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];

pub struct Hit {
    pub name: String,
    pub level: Level,
}

/// RADO's own rules, compiled the first time they are needed.
static BUILT_IN: LazyLock<Definitions> = LazyLock::new(|| {
    Definitions::from_source(&crate::rules::rule_file!("rules-yar.bin")).expect("rules.yar does not compile")
});

pub fn built_in() -> &'static Definitions {
    &BUILT_IN
}

pub struct Definitions {
    rules: Rules,
    pub count: usize,
    /// Seconds since 1970.
    pub updated: u64,
}

/// The result of compiling a YARA source: what loaded, what was declared and why the
/// rest was left out. One broken third-party rule must never sink the whole set.
pub struct Compiled {
    pub rules: Rules,
    pub kept: usize,
    pub declared: usize,
    pub errors: Vec<String>,
}

impl Compiled {
    pub fn skipped(&self) -> usize {
        self.declared.saturating_sub(self.kept)
    }
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// One rule declaration as written in a source: where it starts and ends, and what it is.
pub(crate) struct Declaration<'a> {
    pub name: &'a str,
    pub start: usize,
    pub end: usize,
    pub global: bool,
}

/// The top-level rules of a YARA source, found by skipping comments, strings and regular
/// expressions and counting braces. YARA divides with a backslash, so a lone `/` can only
/// open a regular expression.
pub(crate) fn declarations(source: &str) -> Vec<Declaration<'_>> {
    let bytes = source.as_bytes();
    let mut found: Vec<Declaration> = Vec::new();
    // The rule being read, and the modifiers seen before its `rule` keyword.
    let (mut open, mut pending, mut global) = (None::<usize>, None::<usize>, false);
    let (mut depth, mut named, mut i) = (0usize, true, 0usize);
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < bytes.len() && !bytes[i..].starts_with(b"*/") {
                    i += 1;
                }
                i += 1;
            }
            b'"' | b'/' => {
                i += 1;
                while i < bytes.len() && bytes[i] != byte && bytes[i] != b'\n' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'{' => depth += 1,
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(at) = open.take() {
                        found[at].end = i + 1;
                    }
                }
            }
            _ if byte.is_ascii_alphanumeric() || byte == b'_' => {
                let start = i;
                while bytes.get(i + 1).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_') {
                    i += 1;
                }
                if depth == 0 {
                    // Every byte in the run is ASCII, so these are character boundaries.
                    match &source[start..=i] {
                        word if !named => {
                            if let Some(rule) = open.map(|at| &mut found[at]) {
                                rule.name = word;
                            }
                            named = true;
                        }
                        word @ ("private" | "global") => {
                            pending.get_or_insert(start);
                            global |= word == "global";
                        }
                        "rule" => {
                            open = Some(found.len());
                            found.push(Declaration { name: "", start: pending.take().unwrap_or(start), end: bytes.len(), global });
                            (named, global) = (false, false);
                        }
                        _ => (pending, global) = (None, false),
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

/// One source file, and the feed it came from. Each feed gets its own namespace.
pub(crate) struct Unit {
    pub namespace: String,
    pub name: String,
    pub source: String,
}

/// The first line of a compile error, and where it points.
fn brief(error: String) -> String {
    error.lines().take(2).map(str::trim).collect::<Vec<_>>().join(" ")
}

/// Compiles many files with the globals community rules expect. yara-x keeps every rule
/// that compiled even when others failed, so a bad rule only removes itself.
///
/// A YARA `global` rule vetoes every other rule of its namespace. A file that declares one
/// therefore gets a namespace of its own (`feed/1`), or one third-party file could
/// silently switch off all the rest.
pub(crate) fn compile_units(units: &[Unit]) -> Result<Compiled, String> {
    let mut compiler = Compiler::new();
    // `include` would let a downloaded rule file read any file the service can.
    compiler.relaxed_re_syntax(true).enable_includes(false);
    for name in GLOBALS {
        compiler.define_global(name, "").map_err(|e| e.to_string())?;
    }
    let mut declared = 0;
    let (mut shared, mut apart) = (Vec::new(), Vec::new());
    for unit in units {
        let rules = declarations(&unit.source);
        declared += rules.len();
        if rules.iter().any(|rule| rule.global) {
            apart.push(unit);
        } else {
            shared.push(unit);
        }
    }
    // A namespace cannot be reopened once left, so each feed's files go in together.
    shared.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    for unit in shared {
        compiler.new_namespace(&unit.namespace);
        let _ = compiler.add_source(yara_x::SourceCode::from(unit.source.as_str()).with_origin(&unit.name));
    }
    for (n, unit) in apart.into_iter().enumerate() {
        compiler.new_namespace(&format!("{}/{n}", unit.namespace));
        let _ = compiler.add_source(yara_x::SourceCode::from(unit.source.as_str()).with_origin(&unit.name));
    }
    let errors: Vec<String> = compiler.errors().iter().take(20).map(|e| brief(e.to_string())).collect();
    let rules = compiler.build();
    let kept = rules.iter().count();
    if kept == 0 {
        return Err(if errors.is_empty() { "No rule could be compiled".into() } else { errors.join("; ") });
    }
    Ok(Compiled { rules, kept, declared, errors })
}

/// Compiles a single YARA source.
pub fn compile_source(source: &str) -> Result<Compiled, String> {
    compile_units(&[Unit { namespace: "default".into(), name: "rules".into(), source: source.into() }])
}

/// Fills the variables community rules expect their host program to provide.
pub(crate) fn set_globals(scanner: &mut Scanner, path: &str) {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let extension = name.rsplit_once('.').map(|(_, e)| format!(".{}", e.to_lowercase())).unwrap_or_default();
    let _ = scanner.set_global("filename", name);
    let _ = scanner.set_global("filepath", path);
    let _ = scanner.set_global("extension", extension.as_str());
}

impl Definitions {
    pub fn from_source(source: &str) -> Result<Self, String> {
        let compiled = compile_source(source)?;
        Ok(Self { rules: compiled.rules, count: compiled.kept, updated: seconds(SystemTime::now()) })
    }

    pub fn load(data_dir: &Path) -> Option<Self> {
        let path = data_dir.join(FILE);
        // An update that found nothing new still counts: the rules are as fresh as that.
        let updated = seconds(fs::metadata(&path).ok()?.modified().ok()?).max(crate::feeds::last_checked(data_dir));
        let rules = Rules::deserialize(fs::read(path).ok()?).ok()?;
        let count = rules.iter().count();
        Some(Self { rules, count, updated })
    }

    pub fn matches(&self, path: &str, data: &[u8]) -> Vec<Hit> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(Duration::from_secs(10));
        set_globals(&mut scanner, path);

        let Ok(results) = scanner.scan(data) else { return Vec::new() };
        results
            .matching_rules()
            .filter(|rule| !rule.is_private())
            .map(|rule| {
                // YARA Forge rates each rule from 0 to 100.
                let score = rule
                    .metadata()
                    .find(|(key, _)| *key == "score")
                    .and_then(|(_, value)| match value {
                        MetaValue::Integer(n) => Some(n),
                        _ => None,
                    })
                    .unwrap_or(70);
                let level = match score {
                    s if s >= 80 => Level::Severe,
                    s if s >= 65 => Level::Likely,
                    _ => Level::Watch,
                };
                Hit { name: rule.identifier().to_owned(), level }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRICKY: &str = r#"import "pe"
// rule NotOne { condition: true }
/* rule NorThis { */
global private rule First : tag { strings: $a = "} rule Fake {" $b = { 4D 5A [2-4] ( 00 | 01 ) } $c = /\/rule \{/ condition: any of them }
private rule Second
{
    condition: filename matches /a}b/ and filesize > 4 \\ 2
}
rule Third { condition: Second }
"#;

    #[test]
    fn declarations_are_found_past_comments_strings_and_regexes() {
        let found = declarations(TRICKY);
        assert_eq!(found.iter().map(|d| d.name).collect::<Vec<_>>(), ["First", "Second", "Third"]);
        assert_eq!(found.iter().map(|d| d.global).collect::<Vec<_>>(), [true, false, false]);
        assert!(TRICKY[found[0].start..found[0].end].starts_with("global private rule First"));
        assert!(TRICKY[found[1].start..found[1].end].ends_with("\\ 2\n}"));
        assert_eq!(&TRICKY[found[2].start..found[2].end], "rule Third { condition: Second }");
    }

    #[test]
    fn a_global_rule_cannot_switch_off_other_files() {
        let unit = |namespace: &str, source: &str| Unit { namespace: namespace.into(), name: "f.yar".into(), source: source.into() };
        let compiled = compile_units(&[
            unit("one", "rule Kept { condition: true }"),
            unit("one", "global rule Veto { condition: false }"),
            unit("two", "rule Also { condition: true }"),
        ])
        .unwrap();
        let mut scanner = Scanner::new(&compiled.rules);
        let results = scanner.scan(b"x").unwrap();
        let mut hit: Vec<_> = results.matching_rules().map(|rule| rule.identifier().to_owned()).collect();
        hit.sort();
        assert_eq!(hit, ["Also", "Kept"]);
        assert_eq!((compiled.kept, compiled.declared), (3, 3));
    }

    #[test]
    fn include_statements_are_refused() {
        let compiled = compile_source("include \"C:/Windows/win.ini\"\nrule Fine { condition: true }").unwrap();
        assert_eq!(compiled.kept, 1);
        assert!(compiled.errors.iter().any(|e| e.to_lowercase().contains("include")), "{:?}", compiled.errors);
    }
}
