//! The window and tray icon around RADO's engine host.
//!
//! When the background service is installed, every request goes to it over the named pipe.
//! Otherwise the same host runs inside this process, and protects only while it runs.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rado_core::autoruns;
use rado_ipc::transport;
use rado_ipc::{ErrorCode, Event, IpcError, Mode, Notifications, Protection, Reply, Request};
use rado_svc::elevate;
use rado_svc::host::Host;
use rado_svc::win::Caller;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_notification::NotificationExt;

const TRAY: &str = "rado";

#[derive(Clone)]
enum Link {
    Service(String),
    Local(Arc<Host>),
}

impl Link {
    /// The service if one answers, else a host of our own.
    fn open() -> Result<Self, String> {
        let pipe = transport::pipe_name();
        if transport::call(&pipe, Request::Status, None).is_ok() {
            return Ok(Self::Service(pipe));
        }
        Host::open(&rado_core::data_dir(), Mode::Local).map(Self::Local)
    }

    fn call(&self, request: Request, auth: Option<&str>) -> Result<Reply, IpcError> {
        match self {
            Self::Service(pipe) => transport::call(pipe, request, auth.map(str::to_owned)),
            Self::Local(host) => host.handle(&Caller::local(), request, auth),
        }
    }

    /// Sends a request, going through Windows' administrator prompt if the service asks
    /// for it.
    fn send(&self, request: Request, pin: Option<String>) -> Result<Reply, IpcError> {
        match self.call(request.clone(), None) {
            Err(refused) if refused.code == ErrorCode::NeedsAdmin && matches!(self, Self::Service(_)) => {
                let pin_set = matches!(self.call(Request::Status, None), Ok(Reply::Status(s)) if s.tamper_pin_set);
                let token = match (pin_set, pin) {
                    (false, _) => None,
                    (true, None) => return Err(IpcError::new(ErrorCode::NeedsPin, "Enter the tamper PIN")),
                    (true, Some(pin)) => {
                        match self.call(Request::Authorize { pin, request: Box::new(request.clone()) }, None)? {
                            Reply::Token { token } => Some(token),
                            _ => return Err(IpcError::new(ErrorCode::Failed, "Unexpected reply")),
                        }
                    }
                };
                elevate::run_elevated(&request, token.as_deref()).map(|()| Reply::Done)
            }
            other => other,
        }
    }
}

struct App {
    link: Link,
    /// Kept up to date from events, for decisions made on the window's own thread.
    protecting: AtomicBool,
}

#[tauri::command]
async fn rpc(app: State<'_, App>, request: Request, pin: Option<String>) -> Result<Reply, IpcError> {
    if request == Request::Subscribe {
        return Err(IpcError::new(ErrorCode::BadRequest, "The app is already listening"));
    }
    let link = app.link.clone();
    tauri::async_runtime::spawn_blocking(move || link.send(request, pin))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Failed, e.to_string()))?
}

/// A file or folder given on the command line, scanned straight away.
#[tauri::command]
fn opened_with() -> Option<PathBuf> {
    std::env::args_os().nth(1).map(PathBuf::from).filter(|p| p.exists())
}

/// Opt-in: asks VirusTotal about a file by hash. The file itself is never sent.
#[tauri::command(async)]
fn virustotal_check(path: PathBuf) -> Result<Option<rado_core::virustotal::Verdict>, String> {
    let hash = rado_core::virustotal::sha256_file(&path)?;
    rado_core::virustotal::lookup(&hash)
}

/// Read-only kernel and driver integrity audit. Nothing on the machine is changed.
#[tauri::command(async)]
fn kernel_audit() -> rado_core::kernel::Audit {
    rado_core::kernel::audit()
}

#[tauri::command(async)]
fn startup_get() -> bool {
    autoruns::starts_with_windows()
}

#[tauri::command(async)]
fn startup_set(on: bool) -> Result<(), String> {
    let text = |e: std::io::Error| e.to_string();
    let program = if on { Some(std::env::current_exe().map_err(text)?) } else { None };
    if rado_svc::win::is_admin(None) {
        // An administrator program starts from a task; drop any older Run entry.
        autoruns::set_start_with_windows(None).map_err(text)?;
        autoruns::set_start_task(program.as_deref()).map_err(text)
    } else {
        autoruns::set_start_with_windows(program.as_deref()).map_err(text)
    }
}

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Ends the app. An in-process engine is stopped first, so no process is left frozen; the
/// service, when installed, carries on.
fn quit(app: &AppHandle) {
    if let Some(Link::Local(host)) = app.try_state::<App>().map(|state| state.link.clone()) {
        host.shutdown();
    }
    app.exit(0);
}

/// The app icon with a status dot: green protected, amber paused, red off.
fn status_icon(app: &AppHandle, protection: &Protection) -> Option<Image<'static>> {
    let base = app.default_window_icon()?;
    let (width, height) = (base.width(), base.height());
    let mut pixels = base.rgba().to_vec();
    let colour: [u8; 3] = if protection.active {
        [46, 204, 113]
    } else if protection.enabled {
        [241, 196, 15]
    } else {
        [231, 76, 60]
    };
    let radius = (i64::from(width.min(height)) * 3) / 10;
    let (cx, cy) = (i64::from(width) - radius - 1, i64::from(height) - radius - 1);
    for (index, pixel) in pixels.chunks_exact_mut(4).enumerate() {
        let (x, y) = ((index as u32 % width) as i64, (index as u32 / width) as i64);
        let distance = (x - cx).pow(2) + (y - cy).pow(2);
        if distance <= radius * radius {
            // A dark rim keeps the dot visible on the icon itself.
            let [r, g, b] = if distance > (radius - 2).pow(2) { [15, 16, 18] } else { colour };
            pixel.copy_from_slice(&[r, g, b, 255]);
        }
    }
    Some(Image::new_owned(pixels, width, height))
}

fn show_protection(app: &AppHandle, protection: &Protection) {
    if let Some(state) = app.try_state::<App>() {
        state.protecting.store(protection.enabled, Ordering::SeqCst);
    }
    if let Some(tray) = app.tray_by_id(TRAY) {
        let _ = tray.set_icon(status_icon(app, protection));
        let text = if protection.active {
            "RADO — protected / protégé"
        } else if protection.enabled {
            "RADO — paused / en pause"
        } else {
            "RADO — protection off / désactivée"
        };
        let _ = tray.set_tooltip(Some(text));
    }
}

fn toast(app: &AppHandle, link: &Link, threat: bool, title: &str, body: &str) {
    let verbosity = match link.call(Request::ConfigGet, None) {
        Ok(Reply::Config(config)) => config.general.notifications,
        _ => Notifications::Threats,
    };
    if verbosity == Notifications::All || (verbosity == Notifications::Threats && threat) {
        let _ = app.notification().builder().title(title).body(body).show();
    }
}

fn on_event(app: &AppHandle, link: &Link, event: Event) {
    match &event {
        Event::Protection(protection) => show_protection(app, protection),
        Event::Detection { quarantined, detection } => {
            let title = if *quarantined { "Threat quarantined / Menace isolée" } else { "Threat found / Menace détectée" };
            toast(app, link, true, title, &format!("{}\n{}", detection.name, detection.path));
        }
        Event::Launch { blocked, detection, command } => {
            let title = if *blocked { "Command blocked / Commande bloquée" } else { "Suspicious command / Commande suspecte" };
            toast(app, link, true, title, &format!("{}\n{command}", detection.name));
        }
        Event::ScanFinished { report, .. } => {
            let hidden = app.get_webview_window("main").is_some_and(|w| !w.is_visible().unwrap_or(true));
            if hidden {
                let body = format!("{} files / fichiers, {} threats / menaces", report.scanned, report.detections.len());
                toast(app, link, !report.detections.is_empty(), "Scan finished / Analyse terminée", &body);
            }
        }
        _ => {}
    }
    let _ = app.emit("rado-event", &event);
}

/// Forwards the engine's events to the window, the tray icon and notifications.
fn listen(app: AppHandle, link: Link) {
    // Subscribe before the window can ask for anything, so no event is missed.
    let local = match &link {
        Link::Local(host) => Some(host.subscribe()),
        Link::Service(_) => None,
    };
    std::thread::spawn(move || {
        let refresh = || {
            if let Ok(Reply::Status(status)) = link.call(Request::Status, None) {
                show_protection(&app, &status.protection);
            }
        };
        refresh();
        if let Some(events) = local {
            for event in events {
                on_event(&app, &link, event);
            }
        } else if let Link::Service(pipe) = &link {
            // The service may be restarted or upgraded while the app stays open.
            loop {
                let _ = transport::subscribe(pipe, |event| on_event(&app, &link, event));
                std::thread::sleep(Duration::from_secs(2));
                refresh();
            }
        }
    });
}

fn tray_request(app: &AppHandle, request: Request) {
    let Some(link) = app.try_state::<App>().map(|state| state.link.clone()) else { return };
    let app = app.clone();
    std::thread::spawn(move || {
        if let Err(e) = link.send(request, None) {
            // A PIN is asked for in the window.
            if e.code == ErrorCode::NeedsPin {
                show_window(&app);
            }
            let _ = app.notification().builder().title("RADO").body(&e.message).show();
        }
    });
}

/// The icon by the clock.
fn tray(app: &AppHandle) -> tauri::Result<TrayIcon> {
    let item = |id: &str, text: &str| MenuItem::with_id(app, id, text, true, None::<&str>);
    let menu = Menu::with_items(
        app,
        &[
            &item("open", "Open RADO / Ouvrir")?,
            &item("quick", "Quick scan / Analyse rapide")?,
            &PredefinedMenuItem::separator(app)?,
            &item("pause15", "Pause 15 min")?,
            &item("pause60", "Pause 1 h")?,
            &item("pauseboot", "Pause until restart / jusqu’au redémarrage")?,
            &item("resume", "Resume protection / Reprendre")?,
            &PredefinedMenuItem::separator(app)?,
            &item("quit", "Quit / Quitter")?,
        ],
    )?;
    let mut builder = TrayIconBuilder::with_id(TRAY)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("RADO")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_window(app),
            "quick" => {
                show_window(app);
                let _ = app.emit("tray-quick-scan", ());
            }
            "pause15" => tray_request(app, Request::ProtectionPause { minutes: Some(15) }),
            "pause60" => tray_request(app, Request::ProtectionPause { minutes: Some(60) }),
            "pauseboot" => tray_request(app, Request::ProtectionPause { minutes: None }),
            "resume" => tray_request(app, Request::ProtectionResume),
            "quit" => quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)
}

pub fn run() {
    #[allow(unused_mut)]
    let mut builder = tauri::Builder::default();
    // A second launch brings the first window forward instead of watching everything twice.
    // Left out of development builds, so one can run beside an installed RADO.
    #[cfg(not(debug_assertions))]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _| {
            show_window(app);
            if let Some(path) = args.get(1).filter(|p| std::path::Path::new(p).exists()) {
                let _ = app.emit("open-path", path);
            }
        }));
    }
    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let link = Link::open()?;
            app.manage(App { link: link.clone(), protecting: AtomicBool::new(false) });
            // Without a tray icon there is no way back to a hidden window, so show it then.
            let in_tray = tray(app.handle()).is_ok();
            listen(app.handle().clone(), link);
            if !(in_tray && std::env::args().any(|a| a == "--background")) {
                show_window(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // With protection on, closing the window leaves RADO by the clock.
                if window.try_state::<App>().is_some_and(|state| state.protecting.load(Ordering::SeqCst)) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            rpc,
            opened_with,
            virustotal_check,
            kernel_audit,
            startup_get,
            startup_set
        ])
        .run(tauri::generate_context!())
        .expect("error while running RADO");
}
