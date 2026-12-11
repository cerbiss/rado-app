# RADO Security Plus: architecture

State: **Phases 1 and 2** of 6 are written. Everything marked *planned* does not exist yet.
The file and network drivers have run on one test PC, test-signed; the early-launch driver
has never been loaded.

RADO is not a replacement for Microsoft Defender or a commercial antivirus: its drivers are
untested and unsigned, it has no cloud threat data and no independent testing, and Windows
does not register it as an antivirus.

## 1. Directory structure

`app/` is the Cargo workspace. It was kept where it is rather than renamed, so `app/src` plus
`app/src-tauri` play the role of `rado-ui`.

```
app/
├── Cargo.toml                 workspace
├── .cargo/config.toml         where the TypeScript types are generated
├── crates/
│   ├── rado-core/             detection engine: reads files, never runs them
│   ├── rado-ipc/              the contract: types, framing, pipe client
│   │   └── src/{lib,transport}.rs
│   └── rado-svc/              engine host and Windows service
│       └── src/
│           ├── main.rs        install | uninstall | status | console | run | request
│           ├── host.rs        every request; protection, scans, scheduler, upkeep
│           ├── server.rs      ACL-protected named pipe
│           ├── service.rs     Service Control Manager, install and uninstall
│           ├── elevate.rs     administrator prompt for protected requests
│           ├── config.rs      config.toml
│           ├── db.rs          SQLite
│           ├── vault.rs       encrypted quarantine
│           ├── schedule.rs    when scheduled scans are due
│           ├── win.rs         tokens, impersonation, DACLs, DPAPI, safe delete
│           └── kernel/        driver bridge: protocol, port, verdicts, document copies
├── rado-drivers/              C, Windows Driver Kit (see KERNEL_DEV_GUIDE.md)
│   ├── include/               wire protocol, matching, parsers (tested in user mode)
│   ├── rado_fs/  rado_wfp/  rado_elam/
│   ├── scripts/               build, sign, install, test
│   └── tests/
├── src/                       React screens (src/ipc is generated: do not edit)
├── src-tauri/                 window, tray icon, notifications
└── docs/
```

Planned, created with their phase: `crates/rado-sandbox/` (3), `rado-ext/` (4),
`rado-tests/` (6).

### Workspace

```toml
[workspace]
resolver = "2"
members = ["crates/rado-core", "crates/rado-ipc", "crates/rado-svc", "src-tauri"]

[profile.dev.package."*"]
opt-level = 2

[profile.dev.package.rado-core]
opt-level = 2

[profile.release]
lto = true
codegen-units = 1
strip = true
panic = "unwind"            # a process frozen by the guard is always released
```

## 2. Processes and privilege

```
 rado.exe (the signed-in user)                 rado-svc.exe (LocalSystem)
 window, tray, toasts  ── \\.\pipe\rado-svc-ipc ──▶  host: engine, vault, history, scheduler
        │
        └─ protected change: runs the installed rado-svc.exe elevated (UAC), which asks
           once more in words, then sends the request
```

Without the service, `rado.exe` runs the same `host` in-process (mode `local`). Protection
then lasts only while the app runs, and there is no privilege boundary or tamper PIN.

| Data folder | Mode |
|---|---|
| `%ProgramData%\RADO` (SYSTEM and Administrators only) | service |
| `%LOCALAPPDATA%\RADO` | local |

## 3. IPC contract

Defined in `crates/rado-ipc/src/lib.rs`; TypeScript twins in `src/ipc/`. Protocol version 1.

**Framing:** 4-byte little-endian length, then UTF-8 JSON, at most 16 MiB.

```jsonc
// client → service, one request per connection
{ "v": 1, "id": 7, "auth": "<token or PIN, optional>",
  "request": { "method": "scan_start", "params": { "target": { "kind": "quick" } } } }
// service → client
{ "v": 1, "id": 7, "result": { "Ok": { "type": "scan_started", "data": { "scan_id": 3 } } } }
{ "v": 1, "id": 7, "result": { "Err": { "code": "needs_admin", "message": "…" } } }
// after "subscribe", only events follow
{ "event": "scan_progress", "data": { "scanId": 3, "scanned": 120, "current": "C:\\…" } }
```

**Who may ask what.** *Read* and *User*: any signed-in user. *Admin*: an elevated
administrator, plus the tamper PIN when one is set.

| Method | Params | Reply | Who |
|---|---|---|---|
| `status` | | `status` | Read |
| `config_get` | | `config` | Read |
| `config_set` | `config` | `config` | User if only `general` changes, else Admin |
| `scan_start` | `target`: `quick`, `full`, `path` | `scan_started` | User |
| `scan_cancel` | | `done` | User |
| `check_text` | `source`, `kind` | `detection` | Read |
| `quarantine_list` | | `quarantine` | Read |
| `quarantine_add` | `path`, `threat` | `quarantined` | User |
| `quarantine_restore` | `id`, `exclude` | `restored` | Admin |
| `quarantine_delete` | `id` | `done` | Admin |
| `history` | `query` | `history` | Read |
| `history_export` | `format`: `jsonl`, `csv`, `cef` | `export` | Read |
| `history_clear` | | `done` | Admin |
| `protection_enable`, `protection_resume` | | `done` | User |
| `protection_disable` | | `done` | Admin |
| `protection_pause` | `minutes` or `null` (until restart) | `done` | Admin |
| `definitions_status` | | `definitions` | Read |
| `definitions_update` | | `definitions` | User |
| `kernel_status` | | `kernel` | Read |
| `tamper_pin_set` | `pin` or `null` | `done` | Admin |
| `authorize` | `pin`, `request` | `token` (one use, that request, 2 min) | Read |
| `subscribe` | | `done`, then events | Read |

**Events:** `scan_progress`, `scan_finished`, `scan_failed`, `detection`, `launch`,
`protection`, `config_changed`.

**Error codes:** `bad_request`, `unsupported_version`, `needs_admin`, `needs_pin`,
`wrong_pin`, `busy`, `not_found`, `protected`, `failed`.

## 4. SQLite schema (`rado.db`, `user_version` 1)

```sql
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

CREATE TABLE meta (                     -- tamper PIN (Argon2), last scans, import flag
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
```

## 5. `config.toml` (schema 1, defaults)

Unknown keys and out-of-range values are refused; a broken file is reported and left in
place while defaults apply. Edits are picked up within seconds. Every key is enforced.

```toml
schema = 1

[general]
language = "auto"                # auto | en | fr
moving_background = true
notifications = "threats"        # all | threats | silent

[realtime]
enabled = false
watch_files = true
guard_processes = true
extra_folders = []

[scan]
max_file_mb = 200                # 1–2048
max_archive_depth = 2            # 1–10
max_archive_entries = 2000
max_unpacked_mb = 256
sensitivity = "balanced"         # low | balanced | aggressive
low_priority = true              # scheduled scans
pause_on_low_battery = true      # scheduled scans, below 20 %

[quarantine]
auto = "off"                     # off | severe | likely  (real-time catches only)
max_vault_mb = 2048
purge_after_days = 0             # 0 = never

[updates]
community_rules = "daily"        # daily | weekly | manual; fetched by itself, the first time too
rule_set = "extended"            # core | extended | full (YARA Forge)
feeds = [...]                    # every online source, on by default (Elastic License 2.0 too)

[schedule.quick]
enabled = true
at = "12:00"

[schedule.full]
enabled = false
day = "sunday"
at = "13:00"

[logging]
retention_days = 365
max_rows = 100000

[exclusions]
folders = []
extensions = []
hashes = []                      # SHA-256

[kernel]                         # no effect unless the drivers are installed
enabled = true
verdict_timeout_ms = 3000        # 500–30000
block_on_timeout = false         # false: fail open
scan_on_execute = true
block_level = "severe"           # severe | likely
clean_cache = true
process_guard = true
protect_documents = true
protected_folders = []           # besides every Desktop, Documents and Pictures
shadow_max_gb = 5
shadow_keep_days = 7
driver_blocklist = "audit"       # off | audit | block
registry_guard = "monitor"       # off | monitor | block
self_protection = true
network_filter = true
network_isolation = false
```

## 5a. Kernel bridge

```
 rado_fs.sys  ── \RadoPort (SYSTEM only) ──▶ rado-svc: 4 workers → verdict → reply
 rado_wfp.sys ◀─ \\.\RadoWfp (SYSTEM only) ── rules and names; blocked connections back
```

The wire format is `rado-drivers/include/rado_protocol.h`; its Rust twin is checked against
the header's sizes by a test. Decisions live in `kernel/verdict.rs`, which has no kernel
calls and is tested with made-up events.

## 6. Security properties, and their limits

- The pipe admits SYSTEM, Administrators and interactive users, rejects remote clients,
  and only the service may create instances. The client refuses a pipe that SYSTEM or
  Administrators do not own.
- A request is judged by the caller's token. A caller's scans and file removals run while
  impersonating them, so the service cannot be used to reach what they could not.
- Quarantine holds the file open from reading to deletion, deletes that handle, and refuses
  links and system folders.
- Vault items are AES-256-GCM encrypted; origin, hash and size are authenticated with them.
  The key is sealed with DPAPI.
- Scheduled scans report and never move files. Only real-time catches are auto-quarantined,
  and only if you choose to.
- The service is installed into Program Files, never run from a user-writable folder.
- **Limits:** without the drivers there is no blocking before a file is changed or run, and
  an administrator or malware with administrator rights can stop the service. With them,
  the limits in KERNEL_DEV_GUIDE.md §7 apply.

## 7. Running it

```powershell
# the app alone (local mode)
npm start
# install the service: from an administrator terminal, in app/
cargo build --release -p rado-svc
.\target\release\rado-svc.exe install
.\target\release\rado-svc.exe status
# develop against a service without installing it (debug builds only)
$env:RADO_PIPE = '\\.\pipe\rado-dev'
cargo run -p rado-svc -- console --pipe $env:RADO_PIPE
# tests, and regenerate src/ipc
cargo test --workspace
```

## 8. Tested and not tested

Tested: privilege and PIN rules, a real pipe, AES quarantine round trip and tampering,
DPAPI, import of the old quarantine and history, schedule arithmetic, and the app against a
service run in a terminal. Since then, on one test PC: `install`, and the service under the
Service Control Manager as SYSTEM. **Not yet checked:** `uninstall`, the UAC prompt,
notifications, the tray menu, and a scheduled scan firing.

Phase 2, tested: the driver matching and parsing code in user mode with AddressSanitizer,
the three builds with static analysis, INF validation, the verdict logic, wire sizes, the
service with no drivers present, and unsigned packaging. On one test PC: test signing,
install, and `rado_fs` and `rado_wfp` loaded with the service connected. **Not run:**
`rado_elam`, the VM test script, Driver Verifier, and a systematic test of network
blocking.

## 9. Phases still to come

3. ETW behaviour engine, MITRE ATT&CK correlation, ransomware canaries and rollback,
   sandbox, local ML.
4. Firewall (WFP), DNS filtering, LAN inspector, browser extension, e-mail, SafePay.
5. USB, camera and microphone, keylogger and clipboard guards, shredder, auditors, rescue
   media, playbooks and SIEM export.
6. Full screen set and settings hub, machine-wide installer, verification suite, documents.
