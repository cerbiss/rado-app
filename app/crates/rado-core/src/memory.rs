//! What running programs hold in memory with no file behind it: where injected and
//! "fileless" malware lives, out of reach of a file scan.
//!
//! Only reads. Only memory that is private to the process and can be run is looked at:
//! code loaded from files is already judged as files. Finds are reported, never moved: the
//! program on disk is the one that was broken into, not the intruder.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rayon::prelude::*;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use crate::processes;
use crate::scan::{Detection, Engine, Scanner};
use crate::script::{Level, Reason};

const MAX_REGION: usize = 8 << 20;
const MAX_PROCESS: usize = 64 << 20;

struct Process(HANDLE);

impl Drop for Process {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// A whole program header, not just two letters that happen to start a block.
fn is_program(data: &[u8]) -> bool {
    let at = data.get(0x3C..0x40).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    data.starts_with(b"MZ") && at.is_some_and(|at| at < 4096 && data.get(at..at + 4) == Some(b"PE\0\0"))
}

/// Calls `visit` with each block of private memory that can be run.
fn runnable_regions(pid: u32, cancel: &AtomicBool, mut visit: impl FnMut(&[u8])) -> bool {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let process = Process(handle);
    let mut address = 0usize;
    let mut total = 0usize;
    let mut buffer = Vec::new();
    while total < MAX_PROCESS && !cancel.load(Ordering::Relaxed) {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let size = size_of::<MEMORY_BASIC_INFORMATION>();
        if unsafe { VirtualQueryEx(process.0, address as *const _, &mut info, size) } == 0 {
            break;
        }
        let Some(next) = (info.BaseAddress as usize).checked_add(info.RegionSize) else { break };
        let runs = info.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY) != 0;
        if info.State == MEM_COMMIT && info.Type == MEM_PRIVATE && runs && info.Protect & PAGE_GUARD == 0 {
            let length = info.RegionSize.min(MAX_REGION).min(MAX_PROCESS - total);
            buffer.resize(length, 0);
            let mut read = 0;
            // A page freed since it was listed makes the read stop short: take what came.
            unsafe { ReadProcessMemory(process.0, info.BaseAddress, buffer.as_mut_ptr().cast(), length, &mut read) };
            if read > 0 {
                total += read;
                visit(&buffer[..read]);
            }
        }
        if next <= address {
            break;
        }
        address = next;
    }
    true
}

/// Whether one process could be read, and what stood out in it.
fn inspect(scanner: &Scanner, pid: u32, name: &str, cancel: &AtomicBool) -> (bool, Option<Detection>) {
    let mut level = Level::Watch;
    let mut label = None;
    let mut reasons: Vec<Reason> = Vec::new();
    let mut note = |found: Level, found_name: String, why: Reason| {
        if found as u8 > level as u8 || label.is_none() {
            level = found;
            label = Some(found_name);
        }
        if !reasons.iter().any(|r| r.en == why.en) {
            reasons.push(why);
        }
    };
    let read = runnable_regions(pid, cancel, |data| {
        if is_program(data) {
            let why = Reason {
                points: 6,
                fr: "Un programme est chargé en mémoire sans fichier sur le disque".into(),
                en: "A program is loaded in memory with no file on disk".into(),
            };
            note(Level::Likely, "Memory.HiddenProgram".into(), why);
        }
        for hit in scanner.memory_hits(data) {
            let why = Reason {
                points: if hit.level == Level::Severe { 12 } else { 7 },
                fr: format!("Règle YARA dans la mémoire : {}", hit.name),
                en: format!("YARA rule found in memory: {}", hit.name),
            };
            note(hit.level, format!("Memory.{}", hit.name), why);
        }
    });
    let Some(name_of_find) = label else { return (read, None) };
    let path = processes::image_path(pid).unwrap_or_else(|| PathBuf::from(name));
    reasons.push(Reason {
        points: 0,
        fr: format!("Dans la mémoire du processus {pid} ({name}) : son fichier n’est pas déplacé"),
        en: format!("In the memory of process {pid} ({name}): its file is not moved"),
    });
    (read, Some(Detection { path, name: name_of_find, level, engines: vec![Engine::Behaviour], reasons, protected: true }))
}

/// Every other process Windows lets us read. Returns how many were, and what stood out.
pub fn check(scanner: &Scanner, cancel: &AtomicBool, on_item: impl Fn(&str) + Sync) -> (usize, Vec<Detection>) {
    let me = std::process::id();
    let read = AtomicUsize::new(0);
    let found = processes::list()
        .into_par_iter()
        .filter(|p| p.pid > 4 && p.pid != me)
        .filter_map(|process| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            on_item(&process.name);
            let (opened, found) = inspect(scanner, process.pid, &process.name, cancel);
            read.fetch_add(usize::from(opened), Ordering::Relaxed);
            found
        })
        .collect();
    (read.into_inner(), found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::{VirtualAlloc, VirtualFree, MEM_RELEASE, MEM_RESERVE};

    /// A header with nothing behind it, placed in this process's own memory. Nothing runs.
    #[test]
    fn a_program_without_a_file_is_seen_in_memory() {
        let mut header = vec![0u8; 4096];
        header[..2].copy_from_slice(b"MZ");
        header[0x3C] = 0x80;
        header[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(is_program(&header));
        assert!(!is_program(b"MZ and then ordinary words"));

        let place = unsafe { VirtualAlloc(std::ptr::null(), header.len(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) };
        assert!(!place.is_null());
        unsafe { std::ptr::copy_nonoverlapping(header.as_ptr(), place.cast(), header.len()) };
        let scanner = Scanner::new(&std::env::temp_dir().join("rado-no-data")).without_antivirus();
        let (read, found) = inspect(&scanner, std::process::id(), "self", &AtomicBool::new(false));
        unsafe { VirtualFree(place, 0, MEM_RELEASE) };
        assert!(read);
        let found = found.expect("the planted header");
        assert!(found.protected, "never moved");
        assert!(found.reasons.iter().any(|r| r.en.contains("no file on disk")));
    }
}
