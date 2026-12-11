//! The two doors into the drivers: the minifilter's communication port and the network
//! driver's device. All reads are overlapped, so that stopping never has to wait for the
//! kernel to say something.

use std::io;
use std::mem::{size_of, size_of_val};

use rado_ipc::transport::wide;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING};
use windows_sys::Win32::Storage::InstallableFileSystems::{
    FilterConnectCommunicationPort, FilterGetMessage, FilterReplyMessage, FilterSendMessage, FILTER_MESSAGE_HEADER,
    FILTER_REPLY_HEADER,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};

use super::protocol::{self, Command, NetEvent, RawEvent, RawNetEvent, Reply, Stats};

/// A Windows event: set once to tell waiting threads to stop.
pub struct Signal(HANDLE);

// SAFETY: event handles may be set and waited on from any thread.
unsafe impl Send for Signal {}
unsafe impl Sync for Signal {}

impl Signal {
    /// `manual` stays set until closed; otherwise it resets once a wait has seen it.
    pub fn new(manual: bool) -> io::Result<Self> {
        // SAFETY: no name or attributes.
        let handle = unsafe { CreateEventW(std::ptr::null(), i32::from(manual), 0, std::ptr::null()) };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    pub fn set(&self) {
        // SAFETY: the handle is open for as long as `self`.
        unsafe { SetEvent(self.0) };
    }

    /// Whether it was set within `milliseconds`.
    pub fn wait(&self, milliseconds: u32) -> bool {
        // SAFETY: the handle is open for as long as `self`.
        unsafe { WaitForSingleObject(self.0, milliseconds) == WAIT_OBJECT_0 }
    }
}

impl Drop for Signal {
    fn drop(&mut self) {
        // SAFETY: owned and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn from_result(result: i32) -> io::Result<()> {
    if result >= 0 {
        return Ok(());
    }
    // An HRESULT carrying a Win32 code gives back that code, for a readable message.
    let code = if (result as u32) >> 16 == 0x8007 { result & 0xFFFF } else { result };
    Err(io::Error::from_raw_os_error(code))
}

fn pending(result: i32) -> bool {
    result as u32 == 0x8007_0000 | ERROR_IO_PENDING
}

/// Waits for an overlapped operation or for `stop`; `None` means stop. Either way the
/// operation has ended when this returns, so its buffers may be freed.
fn finish(handle: HANDLE, overlapped: &mut OVERLAPPED, stop: &Signal) -> io::Result<Option<u32>> {
    let handles = [overlapped.hEvent, stop.0];
    // SAFETY: both handles are open.
    let woke = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
    let mut bytes = 0;
    if woke != WAIT_OBJECT_0 {
        // SAFETY: cancels exactly this operation, then waits until the kernel lets go.
        unsafe {
            CancelIoEx(handle, overlapped);
            GetOverlappedResult(handle, overlapped, &mut bytes, 1);
        }
        return Ok(None);
    }
    // SAFETY: the operation has completed.
    if unsafe { GetOverlappedResult(handle, overlapped, &mut bytes, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(bytes))
}

fn overlapped_with(done: &Signal) -> OVERLAPPED {
    OVERLAPPED { hEvent: done.0, ..Default::default() }
}

#[repr(C)]
struct Message {
    header: FILTER_MESSAGE_HEADER,
    event: RawEvent,
}

#[repr(C)]
struct Answer {
    header: FILTER_REPLY_HEADER,
    reply: Reply,
}

/// The connection to rado_fs.
pub struct Port {
    handle: HANDLE,
    pub stop: Signal,
}

// SAFETY: the filter manager allows concurrent calls on a port handle.
unsafe impl Send for Port {}
unsafe impl Sync for Port {}

impl Drop for Port {
    fn drop(&mut self) {
        // SAFETY: owned and closed once. The driver forgets its settings when it closes.
        unsafe { CloseHandle(self.handle) };
    }
}

impl Port {
    pub fn connect() -> io::Result<Self> {
        let stop = Signal::new(true)?;
        let mut handle = INVALID_HANDLE_VALUE;
        // SAFETY: the name is NUL-terminated; no context is passed.
        from_result(unsafe {
            FilterConnectCommunicationPort(
                wide(protocol::PORT_NAME).as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut handle,
            )
        })?;
        Ok(Self { handle, stop })
    }

    pub fn send(&self, command: &Command) -> io::Result<()> {
        let mut returned = 0;
        // SAFETY: the structure and its size are passed together.
        from_result(unsafe {
            FilterSendMessage(
                self.handle,
                std::ptr::from_ref(command).cast(),
                size_of::<Command>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
            )
        })
    }

    pub fn stats(&self) -> io::Result<Stats> {
        let command = Command::new(protocol::COMMAND_GET_STATS);
        let mut stats = Stats::default();
        let mut returned = 0;
        // SAFETY: input and output are passed with their sizes.
        from_result(unsafe {
            FilterSendMessage(
                self.handle,
                std::ptr::from_ref(&command).cast(),
                size_of::<Command>() as u32,
                std::ptr::from_mut(&mut stats).cast(),
                size_of::<Stats>() as u32,
                &mut returned,
            )
        })?;
        Ok(stats)
    }

    /// The next event and its message number, or `None` once `stop` is set.
    pub fn receive(&self) -> io::Result<Option<(u64, RawEvent)>> {
        let done = Signal::new(false)?;
        let mut overlapped = overlapped_with(&done);
        // SAFETY: all fields are plain numbers, for which zero is a value.
        let mut message: Box<Message> = unsafe { Box::new(std::mem::zeroed()) };
        // SAFETY: the buffer outlives the operation, which `finish` sees to its end.
        let started = unsafe {
            FilterGetMessage(self.handle, &mut message.header, size_of::<Message>() as u32, &mut overlapped)
        };
        if !pending(started) {
            from_result(started)?;
        } else if finish(self.handle, &mut overlapped, &self.stop)?.is_none() {
            return Ok(None);
        }
        Ok(Some((message.header.MessageId, message.event)))
    }

    pub fn reply(&self, message: u64, reply: Reply) -> io::Result<()> {
        let mut answer = Answer { header: FILTER_REPLY_HEADER::default(), reply };
        answer.header.MessageId = message;
        // SAFETY: header and body are laid out as the filter manager expects.
        from_result(unsafe { FilterReplyMessage(self.handle, &answer.header, size_of_val(&answer) as u32) })
    }
}

/// The connection to rado_wfp.
pub struct Device {
    handle: HANDLE,
    pub stop: Signal,
}

// SAFETY: a device handle may be used from any thread.
unsafe impl Send for Device {}
unsafe impl Sync for Device {}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: owned and closed once. The driver then permits everything again.
        unsafe { CloseHandle(self.handle) };
    }
}

impl Device {
    pub fn open() -> io::Result<Self> {
        let stop = Signal::new(true)?;
        // SAFETY: the name is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                wide(protocol::WFP_DEVICE).as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle, stop })
    }

    /// Starts an IOCTL and waits for it, or for `stop`.
    fn control(&self, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<Option<u32>> {
        let done = Signal::new(false)?;
        let mut overlapped = overlapped_with(&done);
        // SAFETY: both buffers are passed with their lengths and outlive the operation.
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output.len() as u32,
                std::ptr::null_mut(),
                &mut overlapped,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
        }
        finish(self.handle, &mut overlapped, &self.stop)
    }

    pub fn set(&self, code: u32, input: &[u8]) -> io::Result<()> {
        self.control(code, input, &mut []).map(drop)
    }

    /// The next connection report, or `None` once `stop` is set.
    pub fn next_event(&self) -> io::Result<Option<Option<NetEvent>>> {
        let mut buffer = vec![0u8; size_of::<RawNetEvent>()];
        let Some(bytes) = self.control(protocol::IOCTL_GET_EVENT, &[], &mut buffer)? else { return Ok(None) };
        if (bytes as usize) < buffer.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a short event from the network driver"));
        }
        // SAFETY: the buffer is as long as the structure, whose fields accept any bytes.
        let raw = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<RawNetEvent>()) };
        Ok(Some(raw.read()))
    }
}
