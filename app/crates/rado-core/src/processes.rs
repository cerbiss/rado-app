//! The few process operations the real-time guard needs.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
}

/// ProcessCommandLineInformation
const COMMAND_LINE: i32 = 60;

pub struct Process {
    pub pid: u32,
    pub parent: u32,
    /// Lowercase executable name, such as `cmd.exe`.
    pub name: String,
}

struct Handle(HANDLE);

impl Handle {
    fn open(pid: u32, access: u32) -> Option<Self> {
        let handle = unsafe { OpenProcess(access, 0, pid) };
        (!handle.is_null()).then_some(Self(handle))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub fn list() -> Vec<Process> {
    let mut found = Vec::new();
    list_into(&mut found);
    found
}

/// Fills `found` with this moment's processes, reusing its strings and capacity. The
/// real-time guard calls this twenty times a second; enumerating should not churn the
/// allocator or rebuild a fresh snapshot each tick.
pub fn list_into(found: &mut Vec<Process>) {
    let mut used = 0usize;
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            found.truncate(0);
            return;
        }
        let snapshot = Handle(snapshot);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot.0, &mut entry);
        while more != 0 {
            let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            if used == found.len() {
                found.push(Process { pid: 0, parent: 0, name: String::new() });
            }
            let slot = &mut found[used];
            slot.pid = entry.th32ProcessID;
            slot.parent = entry.th32ParentProcessID;
            slot.name.clear();
            // Lower case as it is copied: no intermediate String per process per tick.
            slot.name.extend(
                char::decode_utf16(entry.szExeFile[..end].iter().copied())
                    .map(|unit| unit.unwrap_or('\u{fffd}'))
                    .flat_map(char::to_lowercase),
            );
            used += 1;
            more = Process32NextW(snapshot.0, &mut entry);
        }
    }
    found.truncate(used);
}

/// When the process started, to tell apart two that reuse the same id.
pub fn started_at(pid: u32) -> u64 {
    let Some(handle) = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else { return 0 };
    unsafe {
        let mut created: FILETIME = std::mem::zeroed();
        let (mut exit, mut kernel, mut user) = (created, created, created);
        if GetProcessTimes(handle.0, &mut created, &mut exit, &mut kernel, &mut user) == 0 {
            return 0;
        }
        (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)
    }
}

pub fn image_path(pid: u32) -> Option<PathBuf> {
    let handle = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut buffer = vec![0u16; 32768];
    let mut length = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut length) };
    (ok != 0).then(|| PathBuf::from(OsString::from_wide(&buffer[..length as usize])))
}

pub fn command_line(pid: u32) -> Option<String> {
    let handle = Handle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    // u64 storage keeps the UNICODE_STRING at the front correctly aligned.
    let mut buffer = vec![0u64; 9000];
    let bytes = (buffer.len() * 8) as u32;
    let mut needed = 0;
    unsafe {
        if NtQueryInformationProcess(handle.0, COMMAND_LINE, buffer.as_mut_ptr().cast(), bytes, &mut needed) < 0 {
            return None;
        }
        let text = &*buffer.as_ptr().cast::<UNICODE_STRING>();
        if text.Buffer.is_null() {
            return None;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(text.Buffer, usize::from(text.Length) / 2)))
    }
}

/// A frozen process. It runs again when this value is dropped, whatever happens.
pub struct Frozen(Handle);

pub fn freeze(pid: u32) -> Option<Frozen> {
    let handle = Handle::open(pid, PROCESS_SUSPEND_RESUME)?;
    (unsafe { NtSuspendProcess(handle.0) } >= 0).then_some(Frozen(handle))
}

impl Drop for Frozen {
    fn drop(&mut self) {
        unsafe { NtResumeProcess(self.0 .0) };
    }
}

fn kill(pid: u32) -> bool {
    Handle::open(pid, PROCESS_TERMINATE).is_some_and(|h| unsafe { TerminateProcess(h.0, 1) } != 0)
}

/// Ends a process and everything it started.
pub fn kill_tree(pid: u32) -> bool {
    let born = started_at(pid);
    let all = list();
    let mut family = vec![pid];
    let mut at = 0;
    while at < family.len() {
        let parent = family[at];
        for child in all.iter().filter(|p| p.parent == parent && p.pid != parent) {
            // A child cannot be older than the process we are ending: that would be a reused id.
            if !family.contains(&child.pid) && started_at(child.pid) >= born {
                family.push(child.pid);
            }
        }
        at += 1;
    }
    let ended = kill(pid);
    family.iter().skip(1).for_each(|&child| {
        kill(child);
    });
    ended
}
