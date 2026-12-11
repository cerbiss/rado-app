//! The named pipe itself: framing, and the client end.
//!
//! The client refuses to talk to a pipe that SYSTEM or Administrators do not own, so a
//! program that creates the pipe name first cannot pose as the service.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};

use windows_sys::Win32::Foundation::{LocalFree, ERROR_PIPE_BUSY, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSID};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, OPEN_EXISTING,
    SECURITY_IMPERSONATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

use crate::{ClientMessage, ErrorCode, Event, IpcError, Reply, Request, ServerMessage, MAX_MESSAGE, PIPE_NAME, PROTOCOL_VERSION};

/// Read and write, but not "create another instance of this pipe", which is what plain
/// write access would also ask for.
pub const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

pub fn write_frame<T: serde::Serialize>(to: &mut impl Write, value: &T) -> io::Result<()> {
    let body = serde_json::to_vec(value)?;
    if body.len() > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    to.write_all(&frame)?;
    to.flush()
}

pub fn read_frame<T: serde::de::DeserializeOwned>(from: &mut impl Read) -> io::Result<T> {
    let mut length = [0u8; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// The pipe to use. Only development builds let the environment point somewhere else.
pub fn pipe_name() -> String {
    #[cfg(debug_assertions)]
    if let Ok(name) = std::env::var("RADO_PIPE") {
        return name;
    }
    PIPE_NAME.into()
}

fn owned_by_the_system(pipe: &File) -> bool {
    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: the handle is open, and the out pointers live across the call.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    // SAFETY: `owner` points into `descriptor`, which is freed after the checks.
    unsafe {
        let trusted = IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
        LocalFree(descriptor);
        trusted
    }
}

/// Opens one connection to the service.
pub fn connect(name: &str) -> io::Result<File> {
    let path = wide(name);
    for _ in 0..20 {
        // SAFETY: `path` is a NUL-terminated string that outlives the call.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                CLIENT_ACCESS,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: a fresh handle that nothing else owns.
            let pipe = unsafe { File::from_raw_handle(handle) };
            let development = cfg!(debug_assertions) && name != PIPE_NAME;
            if !development && !owned_by_the_system(&pipe) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the pipe is not owned by the system"));
            }
            return Ok(pipe);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(error);
        }
        // Every instance is taken: wait for the next one.
        // SAFETY: as above.
        unsafe { WaitNamedPipeW(path.as_ptr(), 250) };
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "the service is busy"))
}

fn failed(error: impl std::fmt::Display) -> IpcError {
    IpcError::new(ErrorCode::Failed, format!("The RADO service did not answer: {error}"))
}

/// One request, one reply, on its own connection.
pub fn call(name: &str, request: Request, auth: Option<String>) -> Result<Reply, IpcError> {
    let mut pipe = connect(name).map_err(failed)?;
    write_frame(&mut pipe, &ClientMessage { v: PROTOCOL_VERSION, id: 1, auth, request }).map_err(failed)?;
    read_frame::<ServerMessage>(&mut pipe).map_err(failed)?.result
}

/// Calls `on_event` for every event until the service goes away.
pub fn subscribe(name: &str, mut on_event: impl FnMut(Event)) -> Result<(), IpcError> {
    let mut pipe = connect(name).map_err(failed)?;
    write_frame(&mut pipe, &ClientMessage { v: PROTOCOL_VERSION, id: 1, auth: None, request: Request::Subscribe })
        .map_err(failed)?;
    read_frame::<ServerMessage>(&mut pipe).map_err(failed)?.result?;
    loop {
        on_event(read_frame(&mut pipe).map_err(failed)?);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_oversize_is_refused() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &Request::Status).unwrap();
        assert_eq!(read_frame::<Request>(&mut buffer.as_slice()).unwrap(), Request::Status);

        let huge = ((MAX_MESSAGE + 1) as u32).to_le_bytes();
        assert!(read_frame::<Request>(&mut huge.as_slice()).is_err());
    }
}
