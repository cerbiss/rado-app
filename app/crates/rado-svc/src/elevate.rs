//! Requests that need an administrator: the app starts the installed service program
//! elevated (Windows asks first), which asks once more in words, then sends the request.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rado_ipc::transport::{self, wide};
use rado_ipc::{ErrorCode, IpcError, Request};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_YESNO, SW_HIDE,
};

use crate::{install_dir, win};

const DONE: u32 = 0;
const DECLINED: u32 = 2;
const FAILED: u32 = 3;

#[derive(Serialize, Deserialize)]
struct Order {
    request: Request,
    auth: Option<String>,
}

/// What the user is asked to confirm, in both languages.
pub fn describe(request: &Request) -> (String, String) {
    let (en, fr) = match request {
        Request::ProtectionDisable => ("Turn real-time protection OFF", "Désactiver la protection en temps réel"),
        Request::ProtectionPause { .. } => ("Pause real-time protection", "Suspendre la protection en temps réel"),
        Request::QuarantineRestore { .. } => ("Restore a file from quarantine", "Restaurer un fichier en quarantaine"),
        Request::QuarantineDelete { .. } => ("Delete a quarantined file for good", "Supprimer définitivement un fichier en quarantaine"),
        Request::HistoryClear => ("Erase the history", "Effacer l’historique"),
        Request::TamperPinSet { .. } => ("Change the tamper PIN", "Modifier le code anti-sabotage"),
        Request::FeedKeySet { .. } => ("Change the abuse.ch key", "Modifier la clé abuse.ch"),
        Request::ConfigSet { .. } => ("Change protection settings", "Modifier les réglages de protection"),
        _ => ("Perform a protected action", "Effectuer une action protégée"),
    };
    (en.into(), fr.into())
}

fn failed(message: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::Failed, message)
}

/// Used by the app. Blocks until the elevated helper has finished.
pub fn run_elevated(request: &Request, auth: Option<&str>) -> Result<(), IpcError> {
    // Only ever the installed copy: elevating a program a user can overwrite would hand
    // administrator rights to whoever overwrote it.
    let program = install_dir().join("rado-svc.exe");
    if !program.is_file() {
        return Err(failed("The RADO service program is not installed"));
    }
    let order = Order { request: request.clone(), auth: auth.map(str::to_owned) };
    let payload = STANDARD.encode(serde_json::to_vec(&order).map_err(|e| failed(e.to_string()))?);
    if payload.len() > 30_000 {
        return Err(failed("Too much to change at once: edit config.toml as administrator"));
    }
    let verb = wide("runas");
    let file = wide(&program.to_string_lossy());
    let parameters = wide(&format!("request {payload}"));
    // SAFETY: the strings outlive the call, and the process handle is closed once.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            let error = std::io::Error::last_os_error();
            return Err(match error.raw_os_error() {
                Some(code) if code == ERROR_CANCELLED as i32 => failed("Cancelled"),
                _ => failed(error.to_string()),
            });
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = FAILED;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        match code {
            DONE => Ok(()),
            DECLINED => Err(failed("Cancelled")),
            _ => Err(failed("The change was not made")),
        }
    }
}

fn message_box(text: &str, style: u32) -> i32 {
    let (text, title) = (wide(text), wide("RADO Security Plus"));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), style | MB_SETFOREGROUND) }
}

/// The elevated side. Returns the process exit code.
pub fn carry_out(payload: &str) -> u32 {
    let order: Option<Order> = STANDARD.decode(payload).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let Some(order) = order else { return FAILED };
    if !win::is_admin(None) {
        return FAILED;
    }
    let (en, fr) = describe(&order.request);
    // Whatever started this, the person at the keyboard sees what it will do.
    let question = format!("{en}?\n{fr} ?");
    if message_box(&question, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES {
        return DECLINED;
    }
    match transport::call(&transport::pipe_name(), order.request, order.auth) {
        Ok(_) => DONE,
        Err(e) => {
            message_box(&e.message, MB_OK | MB_ICONERROR);
            FAILED
        }
    }
}
