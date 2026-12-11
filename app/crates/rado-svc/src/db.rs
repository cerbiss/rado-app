//! The SQLite store: history, past scans, and the list of what is in quarantine.
//!
//! History lines are queued and written by a thread of their own: recording one never
//! waits for the disk or for a long query, so nothing behind it waits either. Reading,
//! clearing or pruning the history writes what is queued first.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rado_ipc::{ExportFormat, HistoryEntry, HistoryQuery, Level, QuarantineEntry, Report};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::now;

const SCHEMA_VERSION: i64 = 1;
/// The schema, also quoted in docs/ARCHITECTURE.md.
pub const SCHEMA: &str = "
CREATE TABLE events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      INTEGER NOT NULL,
    kind    TEXT    NOT NULL,
    subject TEXT    NOT NULL,
    detail  TEXT    NOT NULL
);
CREATE INDEX events_at   ON events(at);
CREATE INDEX events_kind ON events(kind, id);

CREATE TABLE scans (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    kind     TEXT    NOT NULL,
    origin   TEXT    NOT NULL,          -- user | scheduled
    started  INTEGER NOT NULL,
    finished INTEGER NOT NULL,
    scanned  INTEGER NOT NULL,
    threats  INTEGER NOT NULL,
    stopped  INTEGER NOT NULL,
    report   TEXT    NOT NULL           -- JSON
);

CREATE TABLE quarantine (
    id             TEXT PRIMARY KEY,
    origin         TEXT    NOT NULL,
    threat         TEXT    NOT NULL,
    level          TEXT    NOT NULL,
    quarantined_at INTEGER NOT NULL,
    size           INTEGER NOT NULL,
    sha256         TEXT    NOT NULL,
    nonce          BLOB    NOT NULL
);

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
";

/// History lines waiting to be written. A caller that finds it full writes them itself.
const QUEUE: usize = 4096;
/// Scans kept with their full report.
const KEEP_SCANS: i64 = 100;
const PAGE: u32 = 300;

struct Line {
    at: u64,
    kind: String,
    subject: String,
    detail: String,
}

#[derive(Default)]
struct Queue {
    lines: VecDeque<Line>,
    /// Dropped because writing kept failing and the queue overflowed; reported once it
    /// works again.
    lost: u64,
    closing: bool,
}

struct Store {
    connection: Mutex<Connection>,
    queue: Mutex<Queue>,
    wake: Condvar,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn insert(connection: &Connection, lines: &VecDeque<Line>, lost: u64) -> rusqlite::Result<()> {
    let transaction = connection.unchecked_transaction()?;
    {
        let mut statement =
            transaction.prepare_cached("INSERT INTO events (at, kind, subject, detail) VALUES (?1, ?2, ?3, ?4)")?;
        for line in lines {
            statement.execute(params![line.at as i64, line.kind, line.subject, line.detail])?;
        }
        if lost > 0 {
            statement.execute(params![now() as i64, "warned", "History", format!("{lost} events could not be saved")])?;
        }
    }
    transaction.commit()
}

impl Store {
    /// Writes what is queued. On failure the lines go back, oldest first.
    fn flush(&self) -> bool {
        // Held from before the lines are taken, so that batches land in order and a
        // reader that has flushed sees everything recorded before it.
        let connection = guard(&self.connection);
        let (mut lines, lost) = {
            let mut queue = guard(&self.queue);
            (std::mem::take(&mut queue.lines), std::mem::take(&mut queue.lost))
        };
        if (lines.is_empty() && lost == 0) || insert(&connection, &lines, lost).is_ok() {
            return true;
        }
        let mut queue = guard(&self.queue);
        lines.append(&mut queue.lines);
        let over = lines.len().saturating_sub(QUEUE);
        lines.drain(..over);
        queue.lines = lines;
        queue.lost += lost + over as u64;
        false
    }

    fn write_until_closed(&self) {
        loop {
            let closing = {
                let mut queue = guard(&self.queue);
                while queue.lines.is_empty() && !queue.closing {
                    queue = self.wake.wait(queue).unwrap_or_else(|e| e.into_inner());
                }
                queue.closing
            };
            let written = self.flush();
            if closing {
                return;
            }
            if !written {
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

pub struct Db {
    store: Arc<Store>,
    writer: Option<JoinHandle<()>>,
    path: PathBuf,
}

impl Drop for Db {
    fn drop(&mut self) {
        guard(&self.store.queue).closing = true;
        self.store.wake.notify_all();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if !self.flush() {
            // The database itself cannot say so: leave a line where the service logs.
            let unsaved = {
                let queue = guard(&self.store.queue);
                queue.lines.len() as u64 + queue.lost
            };
            let log = self.path.with_file_name("service.log");
            if let Ok(mut log) = std::fs::OpenOptions::new().create(true).append(true).open(log) {
                let _ = writeln!(log, "{} {unsaved} history events could not be saved", now());
            }
        }
    }
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::Clean => "clean",
        Level::Watch => "watch",
        Level::Likely => "likely",
        Level::Severe => "severe",
    }
}

fn level_from(name: &str) -> Level {
    match name {
        "severe" => Level::Severe,
        "likely" => Level::Likely,
        "watch" => Level::Watch,
        _ => Level::Clean,
    }
}

fn quarantine_row(row: &Row) -> rusqlite::Result<(QuarantineEntry, Vec<u8>)> {
    let level: String = row.get(3)?;
    let entry = QuarantineEntry {
        id: row.get(0)?,
        origin: row.get(1)?,
        threat: row.get(2)?,
        level: level_from(&level),
        quarantined_at: row.get::<_, i64>(4)? as u64,
        size: row.get::<_, i64>(5)? as u64,
        sha256: row.get(6)?,
    };
    Ok((entry, row.get(7)?))
}

const QUARANTINE_COLUMNS: &str = "id, origin, threat, level, quarantined_at, size, sha256, nonce";

fn csv(field: &str) -> String {
    // A leading =, +, - or @ is a formula to a spreadsheet, and file names are not trusted.
    let safe = if field.starts_with(['=', '+', '-', '@']) { format!("'{field}") } else { field.to_owned() };
    format!("\"{}\"", safe.replace('"', "\"\""))
}

fn cef_header(field: &str) -> String {
    field.replace('\\', r"\\").replace('|', r"\|").replace(['\r', '\n'], " ")
}

fn cef_value(field: &str) -> String {
    field.replace('\\', r"\\").replace('=', r"\=").replace('\r', "").replace('\n', r"\n")
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        // Readers never block the writer, and a crash cannot leave a half-written page.
        let _: String = connection.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        // With WAL, NORMAL cannot corrupt the database on a power cut, and a write does
        // not wait for the disk: telemetry must never hold up a driver verdict.
        connection.pragma_update(None, "synchronous", "NORMAL")?;
        connection.pragma_update(None, "wal_autocheckpoint", 1000i64)?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version == 0 {
            connection.execute_batch(&format!("BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"))?;
        } else if version != SCHEMA_VERSION {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "the database was written by another version of RADO (schema {version})"
            )));
        }
        let store =
            Arc::new(Store { connection: Mutex::new(connection), queue: Mutex::default(), wake: Condvar::new() });
        let writer = {
            let store = store.clone();
            thread::spawn(move || store.write_until_closed())
        };
        Ok(Self { store, writer: Some(writer), path: path.to_owned() })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        guard(&self.store.connection)
    }

    /// Writes every queued history line now; `false` if the database would not take them.
    pub fn flush(&self) -> bool {
        self.store.flush()
    }

    pub fn record(&self, kind: &str, subject: &str, detail: &str) {
        self.record_at(now(), kind, subject, detail);
    }

    pub fn record_at(&self, at: u64, kind: &str, subject: &str, detail: &str) {
        let line = Line { at, kind: kind.to_owned(), subject: subject.to_owned(), detail: detail.to_owned() };
        let full = {
            let mut queue = guard(&self.store.queue);
            queue.lines.push_back(line);
            queue.lines.len() >= QUEUE
        };
        self.store.wake.notify_one();
        // The writer is not keeping up: wait for it rather than drop anything.
        if full {
            self.flush();
        }
    }

    /// Newest first.
    pub fn history(&self, query: &HistoryQuery) -> rusqlite::Result<Vec<HistoryEntry>> {
        let limit = if query.limit == 0 { PAGE } else { query.limit.min(5000) };
        let like = query.search.as_deref().filter(|s| !s.is_empty()).map(|s| {
            format!("%{}%", s.replace('\\', r"\\").replace('%', r"\%").replace('_', r"\_"))
        });
        self.flush();
        let connection = self.lock();
        let mut statement = connection.prepare(
            "SELECT id, at, kind, subject, detail FROM events
             WHERE (?1 IS NULL OR subject LIKE ?1 ESCAPE '\\' OR detail LIKE ?1 ESCAPE '\\')
               AND (?2 IS NULL OR kind = ?2)
               AND (?3 IS NULL OR id < ?3)
             ORDER BY id DESC LIMIT ?4",
        )?;
        let rows = statement.query_map(params![like, query.kind, query.before, limit], |row| {
            Ok(HistoryEntry {
                id: row.get(0)?,
                at: row.get::<_, i64>(1)? as u64,
                kind: row.get(2)?,
                subject: row.get(3)?,
                detail: row.get(4)?,
            })
        })?;
        rows.collect()
    }

    /// The newest 20 000 events as text.
    pub fn export(&self, format: ExportFormat) -> rusqlite::Result<String> {
        let mut entries = Vec::new();
        let mut before = None;
        while entries.len() < 20_000 {
            let page = self.history(&HistoryQuery { before, limit: 5000, ..Default::default() })?;
            before = page.last().map(|e| e.id);
            let done = page.len() < 5000;
            entries.extend(page);
            if done {
                break;
            }
        }
        let version = env!("CARGO_PKG_VERSION");
        let mut out = String::new();
        if matches!(format, ExportFormat::Csv) {
            out.push_str("id,at,kind,subject,detail\r\n");
        }
        for e in entries.iter().rev() {
            match format {
                ExportFormat::Jsonl => {
                    out.push_str(&serde_json::to_string(e).unwrap_or_default());
                    out.push('\n');
                }
                ExportFormat::Csv => {
                    out.push_str(&format!("{},{},{},{},{}\r\n", e.id, e.at, csv(&e.kind), csv(&e.subject), csv(&e.detail)));
                }
                ExportFormat::Cef => {
                    let severity = match e.kind.as_str() {
                        "blocked" | "quarantined" => 8,
                        "detected" | "warned" => 6,
                        _ => 2,
                    };
                    out.push_str(&format!(
                        "CEF:0|RADO|Security Plus|{version}|{kind}|{kind}|{severity}|rt={} externalId={} fname={} msg={}\n",
                        e.at * 1000,
                        e.id,
                        cef_value(&e.subject),
                        cef_value(&e.detail),
                        kind = cef_header(&e.kind),
                    ));
                }
            }
        }
        Ok(out)
    }

    pub fn clear_history(&self) -> rusqlite::Result<()> {
        // Written first, so that what was recorded before the clearing is cleared too.
        self.flush();
        self.lock().execute_batch("DELETE FROM events; DELETE FROM scans;")
    }

    /// Drops what is older than the retention period or beyond the row limit.
    pub fn prune(&self, retention_days: u32, max_rows: u32) -> rusqlite::Result<()> {
        let oldest = now().saturating_sub(u64::from(retention_days) * 86_400) as i64;
        self.flush();
        let connection = self.lock();
        connection.execute("DELETE FROM events WHERE at < ?1", params![oldest])?;
        connection.execute(
            "DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            params![max_rows],
        )?;
        Ok(())
    }

    pub fn add_scan(&self, kind: &str, origin: &str, started: u64, report: &Report) -> rusqlite::Result<()> {
        let connection = self.lock();
        connection.execute(
            "INSERT INTO scans (kind, origin, started, finished, scanned, threats, stopped, report)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                kind,
                origin,
                started as i64,
                now() as i64,
                report.scanned as i64,
                report.detections.len() as i64,
                report.stopped,
                serde_json::to_string(report).unwrap_or_default(),
            ],
        )?;
        connection.execute("DELETE FROM scans WHERE id <= (SELECT MAX(id) FROM scans) - ?1", params![KEEP_SCANS])?;
        Ok(())
    }

    pub fn meta(&self, key: &str) -> Option<String> {
        let connection = self.lock();
        let statement = connection.prepare_cached("SELECT value FROM meta WHERE key = ?1");
        let found = statement.ok()?.query_row(params![key], |r| r.get(0)).optional().ok().flatten();
        found
    }

    pub fn set_meta(&self, key: &str, value: Option<&str>) -> rusqlite::Result<()> {
        let connection = self.lock();
        match value {
            Some(value) => {
                let mut statement = connection
                    .prepare_cached("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2")?;
                statement.execute(params![key, value])?;
            }
            None => {
                let mut statement = connection.prepare_cached("DELETE FROM meta WHERE key = ?1")?;
                statement.execute(params![key])?;
            }
        };
        Ok(())
    }

    pub fn add_quarantine(&self, entry: &QuarantineEntry, nonce: &[u8]) -> rusqlite::Result<()> {
        self.lock().execute(
            &format!("INSERT INTO quarantine ({QUARANTINE_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"),
            params![
                entry.id,
                entry.origin,
                entry.threat,
                level_name(entry.level),
                entry.quarantined_at as i64,
                entry.size as i64,
                entry.sha256,
                nonce
            ],
        )?;
        Ok(())
    }

    pub fn quarantine(&self) -> rusqlite::Result<Vec<QuarantineEntry>> {
        let connection = self.lock();
        let mut statement =
            connection.prepare(&format!("SELECT {QUARANTINE_COLUMNS} FROM quarantine ORDER BY quarantined_at DESC, id"))?;
        let rows = statement.query_map([], quarantine_row)?;
        rows.map(|r| r.map(|(entry, _)| entry)).collect()
    }

    pub fn quarantine_item(&self, id: &str) -> rusqlite::Result<Option<(QuarantineEntry, Vec<u8>)>> {
        self.lock()
            .query_row(&format!("SELECT {QUARANTINE_COLUMNS} FROM quarantine WHERE id = ?1"), params![id], quarantine_row)
            .optional()
    }

    pub fn remove_quarantine(&self, id: &str) -> rusqlite::Result<()> {
        self.lock().execute("DELETE FROM quarantine WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// How many items are held, and their total size in bytes.
    pub fn quarantine_totals(&self) -> (u64, u64) {
        self.lock()
            .query_row("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM quarantine", [], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })
            .unwrap_or((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory() -> Db {
        Db::open(Path::new(":memory:")).unwrap()
    }

    #[test]
    fn history_is_searchable_paged_and_pruned() {
        let db = memory();
        for i in 0..10 {
            db.record("scan", &format!("file{i}"), "50% done");
        }
        db.record_at(1, "detected", r"C:\a_b.exe", "old");

        let page = db.history(&HistoryQuery { limit: 3, ..Default::default() }).unwrap();
        assert_eq!(page.len(), 3);
        let next = db.history(&HistoryQuery { before: Some(page[2].id), limit: 3, ..Default::default() }).unwrap();
        assert!(next[0].id < page[2].id);

        // `%` and `_` are ordinary characters in a search.
        let found = |s: &str| db.history(&HistoryQuery { search: Some(s.into()), ..Default::default() }).unwrap().len();
        assert_eq!(found("a_b"), 1);
        assert_eq!(found("0% d"), 10);
        assert_eq!(found("a%b"), 0);

        db.prune(30, 100_000).unwrap();
        assert_eq!(db.history(&HistoryQuery::default()).unwrap().len(), 10);
        db.prune(30, 4).unwrap();
        assert_eq!(db.history(&HistoryQuery::default()).unwrap().len(), 4);
    }

    #[test]
    fn recording_does_not_wait_for_a_busy_database() {
        let db = memory();
        let busy = db.lock();
        let started = std::time::Instant::now();
        for i in 0..1000 {
            db.record("warned", &format!("file{i}"), "while a long query runs");
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(busy);
        assert_eq!(db.history(&HistoryQuery { limit: 5000, ..Default::default() }).unwrap().len(), 1000);
    }

    #[test]
    fn what_was_queued_is_there_after_a_restart() {
        let folder = std::env::temp_dir().join(format!("rado-db-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("rado.db");
        let db = Db::open(&path).unwrap();
        // More than the queue holds.
        for i in 0..QUEUE + 500 {
            db.record("scan", &format!("file{i}"), "");
        }
        drop(db);
        let db = Db::open(&path).unwrap();
        let newest = db.history(&HistoryQuery { limit: 5000, ..Default::default() }).unwrap();
        assert_eq!((newest.len(), newest[0].subject.as_str()), (QUEUE + 500, "file4595"));
        drop(db);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn exports_do_not_let_file_names_inject() {
        let db = memory();
        db.record("detected", "=cmd|' /C calc'!A0", "a=b\nCEF:0|fake");
        let csv = db.export(ExportFormat::Csv).unwrap();
        assert!(csv.contains("\"'=cmd"), "{csv}");
        let cef = db.export(ExportFormat::Cef).unwrap();
        assert_eq!(cef.lines().count(), 1, "{cef}");
        assert!(cef.contains(r"msg=a\=b\nCEF:0|fake"), "{cef}");
    }
}
