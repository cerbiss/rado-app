//! The updater against a mock server on this machine. Everything served is harmless: made
//! up rules that look for made up markers, and made up fingerprints.

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use super::*;
use crate::definitions::Definitions;

/// The made up key. It must never reach the disk or a message.
const KEY: &str = "0123456789abcdefTESTKEY0123456789";

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply { status: 200, headers: Vec::new(), body: body.into() }
}

fn status_only(status: u16) -> Reply {
    Reply { status, headers: Vec::new(), body: Vec::new() }
}

/// Serves whatever is registered for a path, answers 304 to a matching `If-None-Match`,
/// and keeps every request it saw.
#[derive(Clone)]
struct Server {
    base: String,
    routes: Arc<Mutex<HashMap<String, Reply>>>,
    seen: Arc<Mutex<Vec<String>>>,
}

fn answer(mut stream: TcpStream, server: &Server) {
    let mut request = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&request).to_lowercase();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")?.parse::<usize>().ok()).unwrap_or(0);
            if body.len() >= length {
                break;
            }
        }
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
    }
    let request = String::from_utf8_lossy(&request).into_owned();
    let path = request.split_whitespace().nth(1).unwrap_or_default().to_owned();
    server.seen.lock().unwrap().push(request.clone());
    let mut reply = server.routes.lock().unwrap().get(&path).cloned().unwrap_or_else(|| status_only(404));
    let etag = reply.headers.iter().find(|(name, _)| *name == "ETag").map(|(_, value)| value.clone());
    if let Some(etag) = etag {
        if request.to_lowercase().contains(&format!("if-none-match: {}", etag.to_lowercase())) {
            reply = Reply { status: 304, headers: reply.headers, body: Vec::new() };
        }
    }
    let mut head = format!("HTTP/1.1 {} X\r\nConnection: close\r\nContent-Length: {}\r\n", reply.status, reply.body.len());
    for (name, value) in &reply.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&reply.body);
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = Self { base, routes: Arc::default(), seen: Arc::default() };
        let serving = server.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                answer(stream, &serving);
            }
        });
        server
    }

    fn set(&self, path: &str, reply: Reply) {
        self.routes.lock().unwrap().insert(path.into(), reply);
    }

    /// A reply with a validator, so the next request can be answered with 304.
    fn set_tagged(&self, path: &str, body: Vec<u8>, tag: &str) {
        self.set(path, Reply { status: 200, headers: vec![("ETag", format!("\"{tag}\""))], body });
    }

    fn requests(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }

    fn target(&self, id: &str, kind: Kind, path: &str) -> Target {
        Target { id: id.into(), name: id.into(), url: format!("{}{path}", self.base), post: None, kind, auth: false }
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("rado-feeds-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn index(&self) -> HashIndex {
        HashIndex::load(&self.0.join(INDEX)).expect("an index was written")
    }

    /// The names of the community rules matching `data` in a file called `name`.
    fn matches(&self, name: &str, data: &str) -> Vec<String> {
        let definitions = Definitions::load(&self.0).expect("rules were written");
        let mut hits: Vec<String> = definitions.matches(name, data.as_bytes()).into_iter().map(|hit| hit.name).collect();
        hits.sort();
        hits
    }

    /// Every byte the updater left behind.
    fn everything(&self) -> Vec<u8> {
        fn walk(path: &Path, out: &mut Vec<u8>) {
            for entry in fs::read_dir(path).unwrap().flatten() {
                out.extend_from_slice(entry.path().to_string_lossy().as_bytes());
                if entry.path().is_dir() {
                    walk(&entry.path(), out);
                } else {
                    out.extend(fs::read(entry.path()).unwrap());
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.0, &mut out);
        out
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A rule that fires on its marker only. The marker is assembled when served, so that it
/// is not found in this test program, which would otherwise count as a harmless file.
fn rule(name: &str) -> String {
    format!("rule {name} {{ strings: $a = \"marker-{name}-marker\" condition: $a }}\n")
}

fn marker(name: &str) -> String {
    format!("marker-{name}-marker")
}

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut zip = zip::ZipWriter::new(Cursor::new(&mut bytes));
    for (name, data) in files {
        let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zip.start_file(*name, options).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap();
    bytes
}

fn harmless() -> Vec<Fixture> {
    vec![
        Fixture { path: r"C:\Windows\ordinary.txt".into(), bytes: b"an ordinary harmless note\n".to_vec() },
        Fixture { path: "ordinary.bat".into(), bytes: b"@echo off\r\ndir /b\r\n".to_vec() },
    ]
}

fn go(folder: &Folder, targets: &[Target]) -> Result<Outcome, String> {
    run(&folder.0, targets, Some(KEY), CAPS, harmless)
}

fn feed_of<'a>(outcome: &'a Outcome, id: &str) -> &'a FeedStatus {
    outcome.feeds.iter().find(|f| f.id == id).expect("a status for every target")
}

fn read(folder: &Folder, name: &str) -> Vec<u8> {
    fs::read(folder.0.join(name)).unwrap()
}

#[test]
fn only_https_is_accepted_outside_tests() {
    // In tests loopback HTTP stands in for the network.
    assert!(acceptable("http://127.0.0.1:1/x"));
    assert!(!acceptable("http://127.0.0.1.example.com/x"));
    assert!(!acceptable("http://example.com/x"));
    assert!(acceptable("https://example.com/x"));
    assert!(!acceptable("ftp://example.com/x"));
    assert!(CATALOGUE.iter().all(|feed| feed.url.starts_with("https://")));
}

#[test]
fn a_redirect_is_followed_but_never_off_https() {
    let server = Server::start();
    let ask = |path: &str| {
        let url = format!("{}{path}", server.base);
        let request = Request { url: &url, post: None, key: None, etag: None, modified: None };
        fetch(&request, CAPS)
    };
    server.set("/moved", Reply { status: 302, headers: vec![("Location", "/there".into())], body: Vec::new() });
    server.set("/there", ok("arrived"));
    assert!(matches!(ask("/moved"), Ok(Fetched::Body(download)) if download.bytes == b"arrived"));
    server.set("/out", Reply { status: 302, headers: vec![("Location", "http://example.invalid/x".into())], body: Vec::new() });
    assert_eq!(ask("/out").err().unwrap(), "refused a redirect away from HTTPS");
    server.set("/loop", Reply { status: 302, headers: vec![("Location", "/loop".into())], body: Vec::new() });
    assert_eq!(ask("/loop").err().unwrap(), "too many redirects");
}

#[test]
fn an_unchanged_feed_is_a_304_and_its_cached_copy_is_used() {
    let (server, folder) = (Server::start(), Folder::new("etag"));
    server.set_tagged("/forge", zip_of(&[("a.yar", rule("Forge").as_bytes())]), "v1");
    server.set_tagged("/extra", rule("Extra").into_bytes(), "e1");
    let targets = [server.target("yara-forge", Kind::Yara, "/forge"), server.target("extra", Kind::Yara, "/extra")];

    let first = go(&folder, &targets).unwrap();
    assert!(first.changed);
    assert_eq!((first.rules, feed_of(&first, "yara-forge").items), (2, 1));
    server.requests();
    let before = read(&folder, definitions::FILE);

    let second = go(&folder, &targets).unwrap();
    assert!(!second.changed);
    assert_eq!((second.rules, feed_of(&second, "yara-forge").state.as_str()), (2, "not modified"));
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r.to_lowercase().contains("if-none-match: \"")), "{requests:?}");
    assert_eq!(read(&folder, definitions::FILE), before);

    // One feed changes: the other is not downloaded again, and its rules stay.
    server.set_tagged("/extra", rule("Extra2").into_bytes(), "e2");
    let third = go(&folder, &targets).unwrap();
    assert!(third.changed);
    assert_eq!(feed_of(&third, "extra").state, "updated");
    assert_eq!(folder.matches("x", &marker("Forge")), ["Forge"]);
    assert_eq!(folder.matches("x", &marker("Extra2")), ["Extra2"]);
    assert!(folder.matches("x", &marker("Extra")).is_empty());
}

#[test]
fn a_failing_feed_keeps_its_rules_and_says_why() {
    let (server, folder) = (Server::start(), Folder::new("failing"));
    server.set("/forge", ok(rule("Forge")));
    server.set("/extra", ok(rule("Extra")));
    let targets = [server.target("yara-forge", Kind::Yara, "/forge"), server.target("extra", Kind::Yara, "/extra")];
    go(&folder, &targets).unwrap();

    server.set("/forge", status_only(500));
    server.set("/extra", ok(rule("Extra2")));
    let outcome = go(&folder, &targets).unwrap();
    assert_eq!(folder.matches("x", &marker("Forge")), ["Forge"]);
    assert_eq!(folder.matches("x", &marker("Extra2")), ["Extra2"]);
    let forge = feed_of(&outcome, "yara-forge");
    assert_eq!((forge.state.as_str(), forge.error.as_deref(), forge.items), ("failed", Some("HTTP 500"), 1));

    // An error page served with 200 is not a rule set either.
    server.set("/forge", ok("<html>come back later</html>"));
    let outcome = go(&folder, &targets).unwrap();
    assert_eq!(feed_of(&outcome, "yara-forge").error.as_deref(), Some("there are no YARA rules in it"));
    assert_eq!(folder.matches("x", &marker("Forge")), ["Forge"]);
}

#[test]
fn when_nothing_answers_the_update_fails_and_every_feed_says_why() {
    let (server, folder) = (Server::start(), Folder::new("offline"));
    server.set("/forge", ok(rule("Forge")));
    server.set("/extra", ok(rule("Extra")));
    let url = format!("{}/mine.txt", server.base);
    let targets = [
        server.target("yara-forge", Kind::Yara, "/forge"),
        Target { id: "custom-yara-0".into(), name: shown(&url), ..server.target("custom-yara-0", Kind::Yara, "/extra") },
    ];

    // Never downloaded: still an error, still recorded.
    let nowhere = [server.target("yara-forge", Kind::Yara, "/missing")];
    assert!(go(&folder, &nowhere).unwrap_err().contains("HTTP 404"));
    assert_eq!(status(&folder.0)[0].error.as_deref(), Some("HTTP 404"));
    assert!(!folder.0.join(definitions::FILE).exists());

    go(&folder, &targets).unwrap();
    let before = read(&folder, definitions::FILE);
    server.set("/forge", status_only(503));
    server.set("/extra", status_only(503));
    let refused = go(&folder, &targets).unwrap_err();
    assert!(refused.starts_with("no feed could be reached"), "{refused}");
    assert_eq!(read(&folder, definitions::FILE), before);
    let shown = status(&folder.0);
    let custom = shown.iter().find(|f| f.id == "custom-yara-0").expect("custom feeds have a status");
    assert!(custom.enabled && custom.name.ends_with("/mine.txt"));
    assert_eq!((custom.state.as_str(), custom.error.as_deref()), ("failed", Some("HTTP 503")));
}

#[test]
fn without_a_kept_copy_the_current_definitions_stay() {
    let (server, folder) = (Server::start(), Folder::new("lost"));
    server.set("/forge", ok(rule("Forge")));
    server.set("/extra", ok(rule("Extra")));
    let targets = [server.target("yara-forge", Kind::Yara, "/forge"), server.target("extra", Kind::Yara, "/extra")];
    go(&folder, &targets).unwrap();
    let before = read(&folder, definitions::FILE);

    fs::remove_dir_all(folder.0.join(CACHE)).unwrap();
    server.set("/forge", status_only(500));
    server.set("/extra", ok(rule("Extra2")));
    let refused = go(&folder, &targets).unwrap_err();
    assert!(refused.contains("current definitions are kept") && refused.contains("HTTP 500"), "{refused}");
    assert_eq!(read(&folder, definitions::FILE), before);
}

#[test]
fn turning_a_feed_off_removes_its_rules_and_its_copy() {
    let (server, folder) = (Server::start(), Folder::new("off"));
    server.set("/forge", ok(rule("Forge")));
    server.set("/extra", ok(rule("Extra")));
    let both = [server.target("yara-forge", Kind::Yara, "/forge"), server.target("neo23x0-yara", Kind::Yara, "/extra")];
    go(&folder, &both).unwrap();
    assert_eq!(fs::read_dir(folder.0.join(CACHE)).unwrap().count(), 2);

    assert!(go(&folder, &both[..1]).unwrap().changed);
    assert!(folder.matches("x", &marker("Extra")).is_empty());
    assert_eq!(fs::read_dir(folder.0.join(CACHE)).unwrap().count(), 1);
    let off = status(&folder.0).into_iter().find(|f| f.id == "neo23x0-yara").unwrap();
    assert_eq!((off.enabled, off.state.as_str(), off.items), (false, "disabled", 0));
}

#[test]
fn archives_over_a_limit_are_refused_not_cut_short() {
    let small = Caps { download: 4096, entry: 1000, unpacked: 1500, entries: 3 };
    let text = |n: usize| vec![b' '; n];
    // Exactly at a limit is allowed.
    assert_eq!(unpack(&zip_of(&[("a.yar", &text(1000)), ("b.yar", &text(500))]), &["yar"], small).unwrap().len(), 2);
    let error = |files: &[(&str, &[u8])]| unpack(&zip_of(files), &["yar"], small).expect_err("refused");
    // A very compressible entry: the zip is tiny, the content is not.
    assert!(error(&[("bomb.yar", &text(10_000_000))]).contains("larger than 1000 bytes"));
    assert!(error(&[("a.yar", &text(900)), ("b.yar", &text(900))]).contains("more than 1500 bytes"));
    assert!(error(&[("a", b""), ("b", b""), ("c", b""), ("d", b"")]).contains("4 entries"));
    // Other files are not unpacked, so they do not count towards the size.
    assert_eq!(unpack(&zip_of(&[("readme.md", &text(5000)), ("a.yar", &text(10))]), &["yar"], small).unwrap().len(), 1);

    // A zip cut short in transit is refused as a whole.
    let whole = zip_of(&[("a.yar", rule("Forge").as_bytes())]);
    assert!(unpack(&whole[..whole.len() - 10], &["yar"], CAPS).is_err());

    // Many large files: every rule survives, none truncated.
    let (server, folder) = (Server::start(), Folder::new("big"));
    let files: Vec<(String, String)> =
        (0..24).map(|n| (format!("{n}.yar"), format!("/*{}*/\n{}", " ".repeat(1 << 20), rule(&format!("R{n}"))))).collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(name, text)| (name.as_str(), text.as_bytes())).collect();
    server.set("/forge", ok(zip_of(&files)));
    let outcome = go(&folder, &[server.target("yara-forge", Kind::Yara, "/forge")]).unwrap();
    assert_eq!((outcome.rules, outcome.skipped), (24, 0));
}

#[test]
fn a_download_over_the_cap_is_an_error_and_changes_nothing() {
    let (server, folder) = (Server::start(), Folder::new("cap"));
    server.set("/forge", ok(rule("Forge")));
    let targets = [server.target("yara-forge", Kind::Yara, "/forge")];
    go(&folder, &targets).unwrap();
    let before = read(&folder, definitions::FILE);

    server.set("/forge", ok(format!("{}{}", rule("Forge2"), " ".repeat(5000))));
    let small = Caps { download: 4096, ..CAPS };
    let refused = run(&folder.0, &targets, None, small, harmless).unwrap_err();
    assert!(refused.contains("larger than 4096 bytes"), "{refused}");
    assert_eq!(read(&folder, definitions::FILE), before);
}

#[test]
fn a_noisy_or_broken_rule_is_dropped_and_the_rest_are_used() {
    let (server, folder) = (Server::start(), Folder::new("noisy"));
    // `Noisy` flags a harmless file; `Broken` does not compile.
    let source = format!(
        "{}rule Noisy {{ strings: $a = \"ordinary harmless\" condition: $a }}\nrule Broken {{ condition: no_such_thing }}\n{}",
        rule("Before"),
        rule("After"),
    );
    server.set("/forge", ok(source));
    let outcome = go(&folder, &[server.target("yara-forge", Kind::Yara, "/forge")]).unwrap();
    assert_eq!((outcome.rules, outcome.skipped), (2, 2));
    assert!(outcome.dropped.iter().any(|d| d.contains("Noisy: flagged the harmless file ordinary.txt")), "{:?}", outcome.dropped);
    assert!(outcome.dropped.iter().any(|d| d.contains("did not compile")), "{:?}", outcome.dropped);
    assert!(folder.matches("x", "an ordinary harmless note").is_empty());
    assert_eq!(folder.matches("x", &marker("After")), ["After"]);
}

#[test]
fn an_update_that_cannot_be_made_quiet_is_rolled_back() {
    let (server, folder) = (Server::start(), Folder::new("rollback"));
    server.set_tagged("/forge", rule("Forge").into_bytes(), "good");
    server.set("/hashes", ok("11".repeat(32)));
    let targets = [server.target("yara-forge", Kind::Yara, "/forge"), server.target("list", Kind::Hashes, "/hashes")];
    go(&folder, &targets).unwrap();
    let (rules, index) = (read(&folder, definitions::FILE), read(&folder, INDEX));

    let noisy: String = (0..=CANARY_DROPS)
        .map(|n| format!("rule Noisy{n} {{ strings: $a = \"ordinary harmless\" condition: $a }}\n"))
        .collect();
    server.set_tagged("/forge", noisy.into_bytes(), "bad");
    server.set("/hashes", ok("22".repeat(32)));
    let refused = go(&folder, &targets).unwrap_err();
    assert!(refused.contains("flag a harmless file"), "{refused}");
    assert_eq!((read(&folder, definitions::FILE), read(&folder, INDEX)), (rules, index));
    assert!(status(&folder.0)[0].error.is_some());

    // The refused download replaced nothing: the good copy is still the one kept.
    server.requests();
    server.set("/forge", status_only(500));
    server.set("/hashes", ok("33".repeat(32)));
    go(&folder, &targets).unwrap();
    assert_eq!(folder.matches("x", &marker("Forge")), ["Forge"]);
    assert!(server.requests()[0].to_lowercase().contains("if-none-match: \"good\""));
}

#[test]
fn rules_that_need_external_variables_are_compiled_and_fed() {
    let (server, folder) = (Server::start(), Folder::new("externals"));
    // As signature-base writes them: they only make sense with the file's name and place.
    let source = r#"
        rule ByName { condition: filename == "odd.dll" and extension == ".dll" }
        rule ByPlace { condition: filepath contains "\\strange\\" and filetype == "" and owner == "" }
    "#;
    server.set("/forge", ok(source));
    let outcome = go(&folder, &[server.target("yara-forge", Kind::Yara, "/forge")]).unwrap();
    assert_eq!((outcome.rules, outcome.skipped), (2, 0));
    assert_eq!(folder.matches(r"C:\a\odd.dll", "x"), ["ByName"]);
    assert_eq!(folder.matches(r"C:\strange\other.exe", "x"), ["ByPlace"]);
    assert!(folder.matches(r"C:\a\other.exe", "x").is_empty());
}

#[test]
fn listed_fingerprints_are_found_and_a_harmless_file_is_never_listed() {
    let (server, folder) = (Server::start(), Folder::new("index"));
    let (listed, thumb) = ([0x5A; 32], [0xC3; 20]);
    let harmless_hash = hex(&sha256(&harmless()[0].bytes));
    server.set("/forge", ok(rule("Forge")));
    let list = format!("# comment\n{}\n{harmless_hash}\n{}\n", hex(&listed), hex(&thumb));
    server.set("/list.zip", ok(zip_of(&[("full.csv", list.as_bytes())])));
    let outcome = go(
        &folder,
        &[server.target("yara-forge", Kind::Yara, "/forge"), server.target("custom-hash-0", Kind::Hashes, "/list.zip")],
    )
    .unwrap();
    assert_eq!((outcome.hashes, outcome.certs), (1, 1));
    let index = folder.index();
    assert!(index.contains_sha256(&listed) && index.contains_cert(&thumb));
    assert!(!index.contains_sha256(&sha256(&harmless()[0].bytes)));
    assert!(outcome.dropped.iter().any(|d| d.contains("harmless file")), "{:?}", outcome.dropped);
}

#[test]
fn abuse_ch_certificates_are_asked_for_with_the_key_in_a_header() {
    let (server, folder) = (Server::start(), Folder::new("cscb"));
    server.set("/forge", ok(rule("Forge")));
    let reply = format!(
        r#"{{"query_status":"ok","data":[{{"serial_number":"{}","thumbprint":"{}","thumbprint_algorithm":"SHA256"}}]}}"#,
        "AB".repeat(20),
        "7E".repeat(32),
    );
    server.set("/api/v1/", ok(reply));
    let cscb = Target { post: Some("query=get_cscb"), auth: true, ..server.target("abusech-cscb", Kind::Certificates, "/api/v1/") };
    let targets = [server.target("yara-forge", Kind::Yara, "/forge"), cscb];
    let outcome = go(&folder, &targets).unwrap();
    // The serial number is not mistaken for a thumbprint.
    assert_eq!(outcome.certs, 1);
    assert!(folder.index().contains_cert_sha256(&[0x7E; 32]));
    let asked = server.requests().into_iter().find(|r| r.starts_with("POST /api/v1/")).expect("a POST");
    assert!(asked.to_lowercase().contains(&format!("auth-key: {}", KEY.to_lowercase())), "{asked}");
    assert!(asked.ends_with("query=get_cscb"), "{asked}");

    // A refusal in the body keeps the last list.
    server.set("/api/v1/", ok(r#"{"query_status":"unknown_auth_key"}"#));
    let outcome = go(&folder, &targets).unwrap();
    assert_eq!(feed_of(&outcome, "abusech-cscb").error.as_deref(), Some("abuse.ch answered `unknown_auth_key`"));
    assert!(folder.index().contains_cert_sha256(&[0x7E; 32]));
}

#[test]
fn the_key_is_never_written_down() {
    let (server, folder) = (Server::start(), Folder::new("secret"));
    server.set("/forge", ok(rule("Forge")));
    let export = format!("/exports/{KEY}/recent.csv");
    // A server that quotes the address back.
    let csv = format!("# you asked for {export}\n\"2026-01-01\",\"{}\",\"md5\"\n", "6b".repeat(32));
    server.set(&export, ok(csv));
    let bazaar = Target { auth: true, ..server.target("abusech-malwarebazaar", Kind::Hashes, "/exports/{key}/recent.csv") };
    let targets = [server.target("yara-forge", Kind::Yara, "/forge"), bazaar];
    let first = go(&folder, &targets).unwrap();
    assert_eq!(first.hashes, 1);
    assert!(server.requests().iter().any(|r| r.contains(&export)), "the key goes in the path");

    server.set(&export, status_only(403));
    let second = go(&folder, &targets).unwrap();
    assert_eq!(feed_of(&second, "abusech-malwarebazaar").error.as_deref(), Some("HTTP 403 (access refused)"));
    assert_eq!(second.hashes, 1, "the last list is still used");

    let has = |bytes: &[u8]| bytes.windows(KEY.len()).any(|w| w == KEY.as_bytes());
    assert!(!has(&folder.everything()));
    assert!(!has(format!("{first:?}{second:?}{:?}", status(&folder.0)).as_bytes()));

    // No key at all, and a key that could change the address: neither is sent.
    server.requests();
    for key in [None, Some("../../other?x=1")] {
        let outcome = run(&folder.0, &targets, key, CAPS, harmless).unwrap();
        assert!(feed_of(&outcome, "abusech-malwarebazaar").error.as_deref().unwrap().contains("Auth-Key"));
        // Waiting for a key is not a failure; a key that cannot be one is.
        let state = &feed_of(&outcome, "abusech-malwarebazaar").state;
        assert_eq!(state, if key.is_none() { "needs key" } else { "failed" });
    }
    assert!(server.requests().iter().all(|r| r.starts_with("GET /forge")));
    let options = Options { auth_key: Some(KEY.into()), ..Options::default() };
    assert!(!format!("{options:?}").contains(KEY));
}

#[test]
fn custom_addresses_are_shown_without_their_secrets() {
    assert_eq!(shown("https://user:pass@example.com/a/list.txt?token=abc#x"), "https://example.com/a/list.txt");
    assert_eq!(shown("https://h.example/v2/files/exports/0123456789abcdef0123/recent.csv"), "https://h.example/v2/files/exports/.../recent.csv");
    let options = Options {
        custom_yara: vec!["https://example.com/a.zip".into(), "https://example.com/a.zip".into()],
        custom_hash: vec!["https://example.com/b.txt".into()],
        enabled: vec!["abusech-threatfox".into(), "no-such-feed".into()],
        ..Options::default()
    };
    let ids: Vec<String> = targets(&options).into_iter().map(|t| t.id).collect();
    assert_eq!(ids.len(), 4, "{ids:?}");
    assert!(ids[2].starts_with("custom-yara-") && ids[3].starts_with("custom-hash-"));
    let folder = Folder::new("with");
    let listed = status_with(&folder.0, &options);
    assert_eq!(listed.iter().filter(|f| f.enabled).count(), 4);
    assert_eq!(listed.iter().filter(|f| f.state == "disabled").count(), CATALOGUE.len() - 1);
}

#[test]
fn the_built_in_engines_still_work() {
    self_check().unwrap();
}

/// What real updates harmless files are checked against here: Windows' own, and RADO's
/// release programs when they are built. Not this test program, which is full of samples.
fn real_harmless_files() -> Vec<Fixture> {
    let own = std::env::current_exe().unwrap().display().to_string();
    let mut files: Vec<Fixture> = harmless_files().into_iter().filter(|f| f.path != own).collect();
    let release = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release");
    for name in ["rado.exe", "rado-svc.exe"] {
        if let Ok(bytes) = fs::read(release.join(name)) {
            files.push(Fixture { path: name.into(), bytes });
        }
    }
    files
}

/// Downloads the public rule archives (no Elastic, nothing from abuse.ch) into a
/// temporary folder, once per YARA Forge size, and reports what it measured.
#[test]
#[ignore = "downloads the public rule archives; run by hand with --ignored --nocapture"]
fn the_real_public_sources() {
    use std::time::Instant;
    let folder = Folder::new("real");
    println!("harmless files: {:?}", real_harmless_files().iter().map(|f| f.path.clone()).collect::<Vec<_>>());
    for profile in [Profile::Core, Profile::Extended, Profile::Full] {
        let options = Options {
            profile,
            enabled: vec!["neo23x0-yara".into(), "reversinglabs-yara".into()],
            ..Options::default()
        };
        let targets = targets(&options);
        println!("\n===== {} =====", profile.name());
        let started = Instant::now();
        let outcome = run(&folder.0, &targets, None, CAPS, real_harmless_files).unwrap();
        println!("whole update: {:.1}s", started.elapsed().as_secs_f32());
        println!("rules kept {} skipped {}", outcome.rules, outcome.skipped);
        for feed in &outcome.feeds {
            println!("  {}: {} kept {} skipped {} {:?}", feed.id, feed.state, feed.items, feed.skipped, feed.error);
        }
        for note in &outcome.dropped {
            println!("  note: {note}");
        }

        let state = load_state(&folder.0);
        let mut units = Vec::new();
        for target in &targets {
            let bytes = cached(&folder.0, &target.id, &state.feeds[&target.id]).expect("a kept copy");
            let mut zip = zip::ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
            let all: u64 = (0..zip.len()).map(|i| zip.by_index(i).unwrap().size()).sum();
            let files = unpack(&bytes, &["yar", "yara"], CAPS).unwrap();
            println!(
                "  {}: zip {} bytes, {} entries, {} unpacked in all; {} rule files, {} bytes, largest {}",
                target.id,
                bytes.len(),
                zip.len(),
                all,
                files.len(),
                files.iter().map(|(_, d)| d.len()).sum::<usize>(),
                files.iter().map(|(_, d)| d.len()).max().unwrap_or(0),
            );
            let Content::Rules { files, .. } = parse(target, &bytes, CAPS).unwrap() else { panic!("rules") };
            units.extend(files.into_iter().map(|(name, source)| Unit { namespace: target.id.clone(), name, source }));
        }
        let started = Instant::now();
        let compiled = definitions::compile_units(&units).unwrap();
        println!("compile: {:.1}s, {} of {} rules", started.elapsed().as_secs_f32(), compiled.kept, compiled.declared);
        let started = Instant::now();
        let hits = canary_hits(&compiled.rules, &real_harmless_files()).unwrap();
        println!("canary before dropping: {:.1}s, {} hits {hits:?}", started.elapsed().as_secs_f32(), hits.len());

        let size = fs::metadata(folder.0.join(definitions::FILE)).unwrap().len();
        let started = Instant::now();
        let live = Definitions::load(&folder.0).unwrap();
        println!("definitions.yrc: {size} bytes, {} rules, load {:.1}s", live.count, started.elapsed().as_secs_f32());
        for file in real_harmless_files() {
            let hits: Vec<String> = live.matches(&file.path, &file.bytes).into_iter().map(|h| h.name).collect();
            assert!(hits.is_empty(), "{}: {hits:?}", file.path);
        }
        println!("canary after: 0 hits");

        let started = Instant::now();
        let again = run(&folder.0, &targets, None, CAPS, real_harmless_files).unwrap();
        let states: Vec<&str> = again.feeds.iter().map(|f| f.state.as_str()).collect();
        println!("second update: {:.1}s, rebuilt {}, {states:?}", started.elapsed().as_secs_f32(), again.changed);
        let validators: Vec<(&str, bool, bool)> =
            state.feeds.iter().map(|(id, s)| (id.as_str(), s.etag.is_some(), s.modified.is_some())).collect();
        println!("validators (id, etag, last-modified): {validators:?}");
    }
}
