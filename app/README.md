# RADO for Windows

An early Rust antivirus project. It reads files and never runs them. It does not replace
Microsoft Defender or a commercial antivirus.

```
npm install
npm start                            # run the app with live reload
cargo test --workspace               # every test; also regenerates src/ipc
npm run tauri build                  # NSIS installer in target/release/bundle/nsis
npm run tauri build -- --no-bundle   # target/release/rado.exe
```

`rado.exe <file or folder>` scans that path on start.

## The background service

The app works on its own. For protection that continues with the window closed or nobody
signed in, install the service from an administrator terminal:

```
cargo build --release -p rado-svc
target\release\rado-svc.exe install      # copies itself to Program Files and starts
target\release\rado-svc.exe status
target\release\rado-svc.exe uninstall
```

The installer does not do this yet. To install or update both the service and the app
(into Program Files), build them and run `scripts\Install-Rado.ps1` as administrator:

```
npm run tauri build -- --no-bundle
cargo build --release -p rado-svc
powershell -ExecutionPolicy Bypass -File scripts\Install-Rado.ps1
```

Release builds of the app run as administrator: Windows asks once when it starts, and
changing settings asks nothing more. "Start with Windows" then uses a scheduled task.

## Kernel drivers

`rado-drivers/` holds a file-system minifilter, a network (WFP) driver and an early-launch
driver. The first two have run on one test PC; the early-launch driver has never been loaded.
All are signed with a test certificate, so Windows needs test signing on, and games with
kernel anti-cheat (Roblox, for one) then refuse to start. They have not been through Driver
Verifier: try them in a virtual machine. Start with
[docs/KERNEL_DEV_GUIDE.md](docs/KERNEL_DEV_GUIDE.md).

## Where things are

| Folder | What is in it |
| --- | --- |
| `crates/rado-core` | The engine: rules, script analysis, scanning. No UI code |
| `crates/rado-core/rules.json` | Every detection rule. Edit it to change detection |
| `crates/rado-ipc` | The contract between the app and the service |
| `crates/rado-svc` | The Windows service: protection, scans, quarantine, history, driver bridge |
| `rado-drivers` | The Windows kernel drivers and their scripts |
| `src-tauri` | Window, tray icon, notifications |
| `src` | The interface (React, Tailwind) |

Data (`config.toml`, `rado.db`, the encrypted `vault\`) is in `%ProgramData%\RADO` with the
service, `%LOCALAPPDATA%\RADO` without it. An optional `signatures.txt` there holds one
`sha256;ThreatName` per line. `RADO_DATA_DIR` moves the app's folder.

Layout, schemas, configuration keys, the IPC contract and what is still missing:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Detection

Rules live in `crates/rado-core`: `rules.json`, `rules-more.toml` (more techniques, tagged
with MITRE ATT&CK IDs) and `rules.yar` (RADO's own YARA rules). They are scrambled into the
program at build time, so RADO's files do not carry the plain text it hunts for. A
technique is an attack recognised by several signs together, such as "encrypts", "walks
folders" and "removes the originals". The community rules come from YARA Forge, in the size
chosen under Settings (core, extended or full), and from the other sources listed there. The
service downloads them by itself a minute after it starts, then once a day. All sources are
on by default, including Elastic's, which is under the Elastic License 2.0; the abuse.ch
lists wait until a free Auth-Key is entered.

`cargo test -p rado-core --test more` checks each added rule against a harmless imitation.
`cargo run -p rado-core --example measure -- report.tsv <folders>` counts what is flagged
among real files, to watch for false alarms.

`cargo test -p rado-core --test techniques -- --nocapture` scores the engine on harmless
text that imitates attacks (`tests/techniques.json`, `tests/unseen.json`) and on ordinary
scripts that must not be flagged. When the second list was first written it was new to the
rules, which caught 17 of 24 and wrongly flagged 4 of 24. These lists were written for
RADO: they say nothing about how it compares with a commercial antivirus.

**It still raises false alarms**, notably on some batch scripts and developer files. Leave
automatic quarantine off unless you are ready to restore things.

Only one signature is built in (the EICAR test file).

## Licence

GPL-3.0: see [LICENSE](../LICENSE). Material from other projects is listed in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
