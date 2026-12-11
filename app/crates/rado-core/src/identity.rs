//! The identity of one version of a file. A verdict remembered against it can never be
//! applied to content that was not judged: a write, a rename or a metadata change makes
//! a different identity.
//!
//! Size and times are not proof: whoever can write a file can also put its times back,
//! the change time included. The number the NTFS change journal gives the file cannot be
//! set by anyone and only grows. Where there is no such number (FAT and exFAT sticks,
//! network shares, a volume without a journal) there is no identity, and nothing is
//! remembered: the file is judged again every time. The drivers' own cache, which sees
//! writes in the kernel, still spares most of those.

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx, BY_HANDLE_FILE_INFORMATION,
    FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};

const FSCTL_READ_FILE_USN_DATA: u32 = 0x0009_00EB;
const FSCTL_WRITE_USN_CLOSE_RECORD: u32 = 0x0009_00EF;
/// Versions of files known to be sealed; forgetting them only costs a journal record.
const MAX_SEALED: usize = 16_384;

// windows-sys gates this behind a feature this crate does not enable.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn DeviceIoControl(
        device: HANDLE,
        code: u32,
        input: *const c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
}

/// One immutable version of a file, as Windows itself numbers it: the volume it lives on,
/// its file id, its size, the times Windows updates when anything about it changes, and
/// its change journal number. A new alternate data stream (Mark-of-the-Web) moves the
/// last two, so a cached verdict is not reused after one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identity {
    pub volume: u64,
    pub index: u64,
    pub size: u64,
    /// Last write and change times, as Windows keeps them (100 ns since 1601).
    pub modified: i64,
    pub changed: i64,
    /// The last record the change journal wrote for this file.
    pub usn: i64,
}

static SEALED: LazyLock<Mutex<HashSet<Identity>>> = LazyLock::new(Mutex::default);

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn stamp(time: FILETIME) -> i64 {
    (((u64::from(time.dwHighDateTime)) << 32) | u64::from(time.dwLowDateTime)) as i64
}

fn open(path: &Path, access: u32, share: u32) -> Option<Handle> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the name is NUL-terminated and outlives the call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    (!handle.is_null() && handle != INVALID_HANDLE_VALUE).then(|| Handle(handle))
}

/// One synchronous control call; the number of bytes written to `output`.
fn control<I: ?Sized, O: ?Sized>(handle: &Handle, code: u32, input: Option<&I>, output: &mut O) -> Option<u32> {
    let (input, input_size) = input.map_or((std::ptr::null(), 0), |i| (std::ptr::from_ref(i).cast(), size_of_val(i)));
    let mut returned = 0;
    // SAFETY: both buffers are passed with their own sizes, and the handle is synchronous.
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            code,
            input,
            input_size as u32,
            std::ptr::from_mut(output).cast(),
            size_of_val(output) as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(returned)
}

/// The file's change journal number, or `None` where the volume keeps none.
fn journal_number(handle: &Handle) -> Option<i64> {
    // The record versions understood here: NTFS and ReFS differ in the size of a file id.
    let versions: [u16; 2] = [2, 3];
    let mut record = [0u64; 128];
    let returned = control(handle, FSCTL_READ_FILE_USN_DATA, Some(&versions), &mut record)?;
    // Where the number sits in each version, in 8-byte words.
    let at = match (record[0] >> 32) as u16 {
        2 => 3,
        3 => 5,
        _ => return None,
    };
    if (returned as usize) < (at + 1) * size_of::<u64>() {
        return None;
    }
    let number = record[at] as i64;
    // Zero is what a volume without a journal says of every file.
    (number > 0).then_some(number)
}

fn read(handle: &Handle) -> Option<Identity> {
    // SAFETY: plain structures, for which zero is a value, passed with their sizes.
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(handle.0, &mut info) == 0 {
            return None;
        }
        let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
        let read = GetFileInformationByHandleEx(
            handle.0,
            FileBasicInfo,
            (&mut basic as *mut FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        );
        if read == 0 {
            return None;
        }
        Some(Identity {
            volume: u64::from(info.dwVolumeSerialNumber),
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
            modified: stamp(info.ftLastWriteTime),
            changed: basic.ChangeTime,
            usn: journal_number(handle)?,
        })
    }
}

/// Reads the identity of `path`, or `None` when it cannot be had. For looking up an
/// answer; before judging a file whose answer will be remembered, use [`sealed`].
pub fn of(path: &Path) -> Option<Identity> {
    read(&open(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)?)
}

/// The identity of a version that every later change is certain to move. Take it before
/// judging, and remember the answer only if [`of`] still gives the same one afterwards.
///
/// The journal notes each kind of change once for as long as a file stays open somewhere:
/// a second write through the same handle, or through a later one while anyone kept the
/// file open, would leave the number as it was. Writing a close record ends that round.
/// `None` while someone holds the file open for writing or mapped for writing, since
/// those can change it without opening it again.
pub fn sealed(path: &Path) -> Option<Identity> {
    // Sharing no writes is what makes Windows refuse this while there is a writer.
    let handle = open(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE)?;
    let identity = read(&handle)?;
    let known = || SEALED.lock().unwrap_or_else(|e| e.into_inner());
    // The same number as when it was last sealed: nothing happened since, and another
    // record would change the number under whoever else is judging this file.
    if known().contains(&identity) {
        return Some(identity);
    }
    let mut written = 0u64;
    control::<(), _>(&handle, FSCTL_WRITE_USN_CLOSE_RECORD, None, &mut written)?;
    let identity = read(&handle)?;
    let mut sealed = known();
    if sealed.len() >= MAX_SEALED {
        sealed.clear();
    }
    sealed.insert(identity);
    Some(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Seek, Write};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::SetFileInformationByHandle;

    fn scratch(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("rado-identity-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    /// Writes over the file in place through `file`, keeping its length.
    fn overwrite(file: &mut std::fs::File, content: &[u8]) {
        file.rewind().unwrap();
        file.write_all(content).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn a_new_version_is_a_new_identity() {
        let folder = scratch("version");
        let file = folder.join("sample.txt");
        std::fs::write(&file, "one").unwrap();
        let first = sealed(&file).expect("identity (the temporary folder needs an NTFS change journal)");
        // Same content, same identity, and sealing again writes nothing new.
        assert_eq!(Some(first), of(&file));
        assert_eq!(Some(first), sealed(&file));
        std::fs::write(&file, "a different length").unwrap();
        let second = of(&file).expect("identity after write");
        assert_ne!(first, second);
        assert_eq!((first.volume, first.index), (second.volume, second.index), "the same file");
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn putting_every_time_back_does_not_bring_the_identity_back() {
        let folder = scratch("times");
        let file = folder.join("sample.ps1");
        std::fs::write(&file, "good").unwrap();
        let before = sealed(&file).unwrap();

        let mut writer = OpenOptions::new().read(true).write(true).open(&file).unwrap();
        // SAFETY: a plain structure, read and written with its own size.
        unsafe {
            let mut times: FILE_BASIC_INFO = std::mem::zeroed();
            let size = size_of::<FILE_BASIC_INFO>() as u32;
            let handle = writer.as_raw_handle();
            assert_ne!(GetFileInformationByHandleEx(handle, FileBasicInfo, std::ptr::from_mut(&mut times).cast(), size), 0);
            overwrite(&mut writer, b"evil");
            assert_ne!(SetFileInformationByHandle(handle, FileBasicInfo, std::ptr::from_ref(&times).cast(), size), 0);
        }
        drop(writer);

        let after = of(&file).unwrap();
        assert_eq!((after.size, after.modified, after.changed), (before.size, before.modified, before.changed));
        assert_ne!(after.usn, before.usn, "only the journal number tells them apart");
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn a_handle_kept_open_does_not_hide_a_later_write() {
        let folder = scratch("open");
        let file = folder.join("sample.ps1");
        std::fs::write(&file, "good").unwrap();
        // Someone keeps reading while the file is written twice, then once more.
        let reader = std::fs::File::open(&file).unwrap();
        let write = |content: &[u8]| overwrite(&mut OpenOptions::new().write(true).open(&file).unwrap(), content);
        write(b"one!");
        let before = sealed(&file).unwrap();
        write(b"two!");
        assert_ne!(of(&file).unwrap().usn, before.usn);
        drop(reader);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn a_file_still_open_for_writing_is_never_sealed() {
        let folder = scratch("writer");
        let file = folder.join("sample.txt");
        std::fs::write(&file, "text").unwrap();
        let writer = OpenOptions::new().write(true).open(&file).unwrap();
        assert!(sealed(&file).is_none());
        assert!(of(&file).is_some(), "looking it up is still allowed");
        drop(writer);
        assert!(sealed(&file).is_some());
        // A program that is running is not being written.
        assert!(sealed(&std::env::current_exe().unwrap()).is_some());
        let _ = std::fs::remove_dir_all(folder);
    }
}
