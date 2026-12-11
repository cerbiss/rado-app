//! Running as a Windows service, and putting it there.

use std::ffi::OsString;
use std::io::Write;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rado_ipc::{Mode, PIPE_NAME, SERVICE_NAME};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::db::Db;
use crate::host::Host;
use crate::server::Server;
use crate::{install_dir, machine_data_dir, win};

define_windows_service!(service_entry, service_main);

/// Called by the Service Control Manager only.
pub fn dispatch() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, service_entry).map_err(|e| e.to_string())
}

fn note(message: &str) {
    let path = machine_data_dir().join("service.log");
    if let Ok(mut log) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(log, "{} {message}", crate::now());
    }
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run() {
        note(&e);
    }
}

fn status(state: ServiceState, failed: bool) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: if failed { ServiceExitCode::ServiceSpecific(1) } else { ServiceExitCode::Win32(0) },
        checkpoint: 0,
        wait_hint: if matches!(state, ServiceState::StartPending | ServiceState::StopPending) {
            Duration::from_secs(60)
        } else {
            Duration::default()
        },
        process_id: None,
    }
}

fn run() -> Result<(), String> {
    let (stop, stopped) = mpsc::channel();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| e.to_string())?;
    let report = |state, failed| handle.set_service_status(status(state, failed)).map_err(|e| e.to_string());
    report(ServiceState::StartPending, false)?;

    let started = (|| {
        let data = machine_data_dir();
        win::lock_down(&data).map_err(|e| format!("data folder: {e}"))?;
        let host = Host::open(&data, Mode::Service)?;
        let server = Server::start(host.clone(), PIPE_NAME, true).map_err(|e| format!("pipe: {e}"))?;
        Ok::<_, String>((host, server))
    })();
    let (host, server) = match started {
        Ok(parts) => parts,
        Err(e) => {
            report(ServiceState::Stopped, true)?;
            return Err(e);
        }
    };

    report(ServiceState::Running, false)?;
    let _ = stopped.recv();
    report(ServiceState::StopPending, false)?;
    drop(server);
    host.shutdown();
    report(ServiceState::Stopped, false)
}

fn need_admin() -> Result<(), String> {
    win::is_admin(None).then_some(()).ok_or_else(|| "Run this from a terminal opened as administrator".into())
}

/// Stops the service if it is running, and waits for it.
fn stop_existing(manager: &ServiceManager) {
    let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;
    let Ok(service) = manager.open_service(SERVICE_NAME, access) else { return };
    let _ = service.stop();
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(30)
        && service.query_status().is_ok_and(|s| s.current_state != ServiceState::Stopped)
    {
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Copies this program into Program Files and registers it to start with Windows.
pub fn install() -> Result<(), String> {
    need_admin()?;
    let text = |e: windows_service::Error| match e {
        windows_service::Error::Winapi(inner) => inner.to_string(),
        other => other.to_string(),
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(text)?;
    stop_existing(&manager);

    // SYSTEM only ever runs the copy that ordinary users cannot change.
    let folder = install_dir();
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let program = folder.join("rado-svc.exe");
    let this = std::env::current_exe().map_err(|e| e.to_string())?;
    if this != program {
        std::fs::copy(&this, &program).map_err(|e| format!("copy to {}: {e}", program.display()))?;
    }

    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "RADO Security Plus".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: program,
        launch_arguments: vec!["run".into()],
        dependencies: Vec::new(),
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(existing) => {
            existing.change_config(&info).map_err(text)?;
            existing
        }
        Err(_) => manager.create_service(&info, access).map_err(text)?,
    };
    service.set_description("RADO real-time protection, scans and quarantine.").map_err(text)?;
    let restart = |seconds| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(seconds) };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(30), restart(120)]),
        })
        .map_err(text)?;
    service.start::<&str>(&[]).map_err(text)
}

/// Removes the service. The data folder, with the quarantine, is left for the user.
pub fn uninstall(pin: Option<&str>) -> Result<(), String> {
    need_admin()?;
    let database = machine_data_dir().join("rado.db");
    if database.is_file() {
        let stored = Db::open(&database).map_err(|e| e.to_string())?.meta("tamper_pin");
        if let Some(stored) = stored {
            let pin = pin.ok_or("A tamper PIN is set: add --pin <PIN>")?;
            if !crate::host::pin_matches(&stored, pin) {
                return Err("Wrong PIN".into());
            }
        }
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(|e| e.to_string())?;
    stop_existing(&manager);
    manager
        .open_service(SERVICE_NAME, ServiceAccess::DELETE)
        .and_then(|service| service.delete())
        .map_err(|e| e.to_string())
}
