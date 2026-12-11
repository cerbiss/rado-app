//! The server end of the pipe.
//!
//! Only SYSTEM, Administrators and signed-in (interactive) users may open it, never anyone
//! over the network, and nobody but the service may create another instance of it. Each
//! request is judged against the token of whoever sent it.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rado_ipc::transport::{read_frame, wide, write_frame};
use rado_ipc::{ClientMessage, ErrorCode, IpcError, Reply, Request, ServerMessage, PROTOCOL_VERSION};
use windows_sys::Win32::Foundation::{ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PeekNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::host::Host;
use crate::win::{self, Caller, Descriptor};

/// Connections served at once; more wait.
const MAX_CLIENTS: usize = 48;
const MAX_SUBSCRIBERS: usize = 16;
/// A client that connects and says nothing is dropped.
const PATIENCE: Duration = Duration::from_secs(10);

/// Interactive users get read and write without "create pipe instance" (0x12019b).
fn security(as_service: bool) -> io::Result<Descriptor> {
    let sddl = if as_service {
        "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)".to_owned()
    } else {
        // Run from a terminal: this account must be able to create the next instance.
        format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})(A;;0x12019b;;;IU)", win::current_user_sid()?)
    };
    Descriptor::parse(&sddl)
}

fn instance(name: &str, descriptor: &Descriptor, first: bool) -> io::Result<File> {
    let path = wide(name);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // Refusing to join an existing pipe of this name defeats a squatter.
    let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    // SAFETY: the name and attributes outlive the call.
    let handle = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Bytes waiting to be read; an error once the client is gone.
fn waiting(pipe: &File) -> io::Result<u32> {
    let mut available = 0;
    // SAFETY: only the count is asked for.
    let ok = unsafe {
        PeekNamedPipe(pipe.as_raw_handle(), std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut available, std::ptr::null_mut())
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(available)
    }
}

fn reply(pipe: &mut File, id: u64, result: Result<Reply, IpcError>) -> io::Result<()> {
    write_frame(pipe, &ServerMessage { v: PROTOCOL_VERSION, id, result })?;
    // SAFETY: waits until the client has read the reply, before the handle closes.
    unsafe { FlushFileBuffers(pipe.as_raw_handle()) };
    Ok(())
}

fn serve_client(host: Arc<Host>, mut pipe: File, subscribers: Arc<AtomicUsize>) -> io::Result<()> {
    let started = Instant::now();
    while waiting(&pipe)? == 0 {
        if started.elapsed() > PATIENCE {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(5));
    }
    let message: ClientMessage = read_frame(&mut pipe)?;
    let id = message.id;
    if message.v != PROTOCOL_VERSION {
        let error = IpcError::new(ErrorCode::UnsupportedVersion, "The app and the service are different versions");
        return reply(&mut pipe, id, Err(error));
    }
    // Windows allows asking who the client is once something was read from it.
    let caller = match Caller::of_pipe(&pipe) {
        Ok(caller) => caller,
        Err(e) => return reply(&mut pipe, id, Err(IpcError::new(ErrorCode::Failed, e.to_string()))),
    };

    if message.request == Request::Subscribe {
        if subscribers.fetch_add(1, Ordering::SeqCst) >= MAX_SUBSCRIBERS {
            subscribers.fetch_sub(1, Ordering::SeqCst);
            return reply(&mut pipe, id, Err(IpcError::new(ErrorCode::Busy, "Too many listeners")));
        }
        let events = host.subscribe();
        // The host is not kept alive by someone merely listening.
        drop(host);
        let result = reply(&mut pipe, id, Ok(Reply::Done)).and_then(|()| loop {
            match events.recv_timeout(Duration::from_secs(5)) {
                Ok(event) => write_frame(&mut pipe, &event)?,
                // Notice a listener that left while nothing was happening.
                Err(RecvTimeoutError::Timeout) => {
                    waiting(&pipe)?;
                }
                Err(RecvTimeoutError::Disconnected) => break Ok(()),
            }
        });
        subscribers.fetch_sub(1, Ordering::SeqCst);
        return result;
    }

    let result = catch_unwind(AssertUnwindSafe(|| host.handle(&caller, message.request, message.auth.as_deref())))
        .unwrap_or_else(|_| Err(IpcError::new(ErrorCode::Failed, "The request stopped unexpectedly")));
    reply(&mut pipe, id, result)
}

pub struct Server {
    stop: Arc<AtomicBool>,
    name: String,
    thread: Option<thread::JoinHandle<()>>,
}

impl Server {
    /// Fails if the pipe name is already taken.
    pub fn start(host: Arc<Host>, name: &str, as_service: bool) -> io::Result<Self> {
        let descriptor = security(as_service)?;
        let mut next = instance(name, &descriptor, true)?;
        drop(descriptor);
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, pipe_name) = (stop.clone(), name.to_owned());
        let thread = thread::spawn(move || {
            let Ok(descriptor) = security(as_service) else { return };
            let clients = Arc::new(AtomicUsize::new(0));
            let subscribers = Arc::new(AtomicUsize::new(0));
            loop {
                // SAFETY: a pipe instance waiting for its client.
                let connected = unsafe { ConnectNamedPipe(next.as_raw_handle(), std::ptr::null_mut()) } != 0
                    || io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32);
                if flag.load(Ordering::SeqCst) {
                    return;
                }
                // The next instance exists before this one is handed off, so the name is
                // never free for someone else to take.
                let following = match instance(&pipe_name, &descriptor, false) {
                    Ok(pipe) => pipe,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                };
                let pipe = std::mem::replace(&mut next, following);
                if !connected || clients.load(Ordering::SeqCst) >= MAX_CLIENTS {
                    continue;
                }
                clients.fetch_add(1, Ordering::SeqCst);
                let (host, clients, subscribers) = (host.clone(), clients.clone(), subscribers.clone());
                thread::spawn(move || {
                    // A broken connection concerns only its own client.
                    let _ = serve_client(host, pipe, subscribers);
                    clients.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(Self { stop, name: name.to_owned(), thread: Some(thread) })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the waiting instance so that the thread sees the flag.
        let woken = std::fs::OpenOptions::new().read(true).write(true).open(&self.name).is_ok();
        if let (true, Some(thread)) = (woken, self.thread.take()) {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rado_ipc::transport::{call, connect, subscribe};
    use rado_ipc::{Event, Mode};

    #[test]
    fn requests_and_events_cross_a_real_pipe() {
        let dir = std::env::temp_dir().join(format!("rado-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let host = Host::open(&dir, Mode::Service).unwrap();
        let name = format!(r"\\.\pipe\rado-test-{}", std::process::id());
        let server = Server::start(host.clone(), &name, false).unwrap();

        // Nobody else can take the name while the service holds it.
        assert!(Server::start(host.clone(), &name, false).is_err());

        let Reply::Status(status) = call(&name, Request::Status, None).unwrap() else { panic!() };
        assert_eq!((status.protocol, status.mode), (PROTOCOL_VERSION, Mode::Service));

        // This test runs without elevation, and the pipe knows it.
        if !win::is_admin(None) {
            assert_eq!(call(&name, Request::ProtectionDisable, None).unwrap_err().code, ErrorCode::NeedsAdmin);
            assert_eq!(call(&name, Request::HistoryClear, None).unwrap_err().code, ErrorCode::NeedsAdmin);
        }

        // A client that speaks another version is told so.
        let mut pipe = connect(&name).unwrap();
        write_frame(&mut pipe, &ClientMessage { v: 99, id: 3, auth: None, request: Request::Status }).unwrap();
        let answer: ServerMessage = read_frame(&mut pipe).unwrap();
        assert_eq!((answer.id, answer.result.unwrap_err().code), (3, ErrorCode::UnsupportedVersion));
        drop(pipe);

        let (send, receive) = std::sync::mpsc::channel();
        let listener = name.clone();
        thread::spawn(move || {
            let _ = subscribe(&listener, |event| {
                let _ = send.send(event);
            });
        });
        // Change a harmless setting until the listener is connected and hears of it.
        let heard = (0..100).any(|i| {
            let mut config = host.config();
            config.general.moving_background = i % 2 == 0;
            call(&name, Request::ConfigSet { config }, None).unwrap();
            matches!(receive.recv_timeout(Duration::from_millis(100)), Ok(Event::ConfigChanged))
        });
        assert!(heard);

        drop(server);
        host.shutdown();
        let _ = std::fs::remove_dir_all(dir);
    }
}
