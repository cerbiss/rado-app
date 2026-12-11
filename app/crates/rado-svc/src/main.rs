//! `rado-svc`: the service itself, and the commands that manage it.

use std::path::PathBuf;
use std::process::ExitCode;

use rado_ipc::{transport, Mode, Reply, Request, PIPE_NAME};
use rado_svc::host::Host;
use rado_svc::server::Server;
use rado_svc::{elevate, service};

const USAGE: &str = "rado-svc — RADO Security Plus background service

  install                     copy to Program Files, register and start (administrator)
  uninstall [--pin PIN]       stop and remove the service (administrator)
  status                      ask the running service how it is
  console [--data DIR] [--pipe NAME]
                              run in this terminal, for development (Ctrl+C stops)
  run                         used by Windows to start the service";

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn console(args: &[String]) -> Result<(), String> {
    let data = option(args, "--data").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("RADO-console")
    });
    let name = option(args, "--pipe").unwrap_or(PIPE_NAME);
    let host = Host::open(&data, Mode::Service)?;
    let _server = Server::start(host, name, false).map_err(|e| format!("pipe: {e}"))?;
    println!("serving {name}\ndata in {}", data.display());
    loop {
        std::thread::park();
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => service::dispatch(),
        Some("install") => service::install().map(|()| println!("RADO service installed and started")),
        Some("uninstall") => service::uninstall(option(&args, "--pin")).map(|()| println!("RADO service removed")),
        Some("status") => match transport::call(&transport::pipe_name(), Request::Status, None) {
            Ok(Reply::Status(status)) => {
                println!("{}", serde_json::to_string_pretty(&status).unwrap_or_default());
                if let Ok(Reply::Kernel(kernel)) = transport::call(&transport::pipe_name(), Request::KernelStatus, None) {
                    println!("drivers: {}", serde_json::to_string_pretty(&kernel).unwrap_or_default());
                }
                Ok(())
            }
            Ok(_) => Err("unexpected reply".into()),
            Err(e) => Err(e.message),
        },
        Some("console") => console(&args),
        Some("request") => return ExitCode::from(args.get(1).map_or(3, |payload| elevate::carry_out(payload)) as u8),
        _ => {
            println!("{USAGE}");
            return ExitCode::from(1);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rado-svc: {e}");
            ExitCode::FAILURE
        }
    }
}
