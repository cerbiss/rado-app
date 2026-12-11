//! The Windows security calls: who is calling, acting as them, locking down our folder,
//! protecting the vault key.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rado_ipc::transport::wide;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation,
    ImpersonateLoggedOnUser, RevertToSelf, TokenUser, WinBuiltinAdministratorsSid, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW, SetFileInformationByHandle,
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadPriority, THREAD_PRIORITY_LOWEST,
};

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether a token (or, with `None`, this thread) holds an enabled Administrators group.
/// An administrator who has not elevated does not.
pub fn is_admin(token: Option<&OwnedHandle>) -> bool {
    let mut sid = [0u64; 12];
    let mut size = std::mem::size_of_val(&sid) as u32;
    let mut member = 0;
    // SAFETY: the buffer is large enough for any SID and aligned for it.
    unsafe {
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) == 0 {
            return false;
        }
        let token = token.map_or(std::ptr::null_mut(), |t| t.as_raw_handle());
        CheckTokenMembership(token, sid.as_mut_ptr().cast(), &mut member) != 0 && member != 0
    }
}

/// Whoever sent a request. The app running the engine itself has no token: it already has
/// exactly its user's rights.
#[derive(Clone)]
pub struct Caller {
    pub admin: bool,
    token: Option<Arc<OwnedHandle>>,
}

impl Caller {
    /// The engine's own work, or the app using the engine in-process.
    pub fn local() -> Self {
        Self { admin: true, token: None }
    }

    /// Who is at the other end of a pipe instance. Call after reading from it.
    pub fn of_pipe(pipe: &File) -> io::Result<Self> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pipe is open; the impersonation is undone before returning.
        unsafe {
            check(ImpersonateNamedPipeClient(pipe.as_raw_handle()))?;
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, 1, &mut token);
            let error = io::Error::last_os_error();
            if RevertToSelf() == 0 {
                // Carrying on as someone else would be worse than stopping.
                std::process::abort();
            }
            if opened == 0 {
                return Err(error);
            }
            let token = OwnedHandle::from_raw_handle(token);
            Ok(Self { admin: is_admin(Some(&token)), token: Some(Arc::new(token)) })
        }
    }

    /// Makes the current thread act as the caller until the guard is dropped.
    pub fn impersonate(&self) -> io::Result<Impersonation> {
        let Some(token) = &self.token else { return Ok(Impersonation(false)) };
        // SAFETY: the token is open and has impersonation access.
        check(unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) })?;
        Ok(Impersonation(true))
    }

    /// Runs `work` with the caller's rights, so the service can never be talked into
    /// touching what the caller could not touch.
    pub fn run_as<T>(&self, work: impl FnOnce() -> T) -> io::Result<T> {
        let _guard = self.impersonate()?;
        Ok(work())
    }

    /// A thread pool whose workers all act as the caller. `quiet` also lowers their priority
    /// and uses fewer of them.
    pub fn pool(&self, quiet: bool) -> Result<rayon::ThreadPool, String> {
        let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
        let threads = if quiet { (cores / 4).max(1) } else { cores };
        let caller = self.clone();
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .start_handler(move |_| {
                if quiet {
                    // SAFETY: a pseudo-handle to the current thread.
                    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST) };
                }
                match caller.impersonate() {
                    // The worker keeps the identity for its whole life.
                    Ok(guard) => std::mem::forget(guard),
                    // Never fall back to the service's own rights.
                    Err(_) => panic!("could not act as the caller"),
                }
            })
            .build()
            .map_err(|e| e.to_string())
    }
}

pub struct Impersonation(bool);

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: no arguments; only undoes this thread's impersonation.
        if self.0 && unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// A security descriptor built from SDDL text.
pub struct Descriptor(pub PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub fn parse(sddl: &str) -> io::Result<Self> {
        let text = wide(sddl);
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: `text` is NUL-terminated; the result is freed by `Drop`.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut descriptor, std::ptr::null_mut())
        })?;
        Ok(Self(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion above.
        unsafe { LocalFree(self.0) };
    }
}

/// The SID of the account running this process, as text.
pub fn current_user_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    let mut buffer = [0u64; 32];
    let mut needed = 0;
    // SAFETY: the buffer is aligned and large enough for a TOKEN_USER and its SID.
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
        let token = OwnedHandle::from_raw_handle(token);
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut needed,
        ))?;
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut text = std::ptr::null_mut();
        check(ConvertSidToStringSidW(user.User.Sid, &mut text))?;
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}

fn is_link(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Creates the service's data folder so that only SYSTEM and Administrators can enter it.
/// Any user may create folders under ProgramData, so an existing one is taken over, and a
/// link planted there is refused.
pub fn lock_down(folder: &Path) -> io::Result<()> {
    if is_link(folder) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the data folder is a link"));
    }
    std::fs::create_dir_all(folder)?;
    let descriptor = Descriptor::parse("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    let name = wide(&folder.to_string_lossy());
    let (mut owner, mut dacl) = (std::ptr::null_mut(), std::ptr::null_mut());
    let (mut defaulted, mut present) = (0, 0);
    // SAFETY: `owner` and `dacl` point into `descriptor`, which outlives the call.
    unsafe {
        check(GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted))?;
        check(GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted))?;
        let status = SetNamedSecurityInfoW(
            name.as_ptr().cast_mut(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}

fn dpapi(data: &[u8], machine: bool, protect: bool) -> io::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let flags = CRYPTPROTECT_UI_FORBIDDEN | if machine { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
    // SAFETY: the input is only read; the output is copied then freed.
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), flags, &mut output)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), flags, &mut output)
        };
        check(ok)?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}

/// Encrypts with Windows' data protection: tied to this PC, and to this user unless `machine`.
pub fn protect(data: &[u8], machine: bool) -> io::Result<Vec<u8>> {
    dpapi(data, machine, true)
}

pub fn unprotect(data: &[u8], machine: bool) -> io::Result<Vec<u8>> {
    dpapi(data, machine, false)
}

/// A file held open so that it cannot change or be swapped while it is judged and removed.
pub struct Held {
    pub file: File,
    /// Where the open file really is, whatever links the requested path went through.
    pub real_path: PathBuf,
    pub size: u64,
}

/// Opens a regular file for reading and deletion. Links are opened as links and refused.
pub fn hold(path: &Path) -> io::Result<Held> {
    let name = wide(&path.to_string_lossy());
    // SAFETY: `name` is NUL-terminated; the handle is wrapped at once.
    let file = unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_READ | DELETE,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        File::from_raw_handle(handle)
    };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: an open handle and a correctly sized out structure.
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) })?;
    if information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "only regular files can be quarantined"));
    }
    let mut buffer = vec![0u16; 32768];
    // SAFETY: the buffer length is passed with the buffer.
    let length = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buffer.as_mut_ptr(), buffer.len() as u32, 0) };
    if length == 0 || length as usize >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let text = String::from_utf16_lossy(&buffer[..length as usize]);
    let plain = match text.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned(),
    };
    let size = (u64::from(information.nFileSizeHigh) << 32) | u64::from(information.nFileSizeLow);
    Ok(Held { file, real_path: PathBuf::from(plain), size })
}

impl Held {
    /// Marks exactly this open file for deletion; it goes when the handle closes.
    pub fn delete(self) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: the handle has DELETE access and `info` matches the class given.
        check(unsafe {
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        })
    }
}

pub fn battery_is_low() -> bool {
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: a correctly sized out structure.
    let ok = unsafe { GetSystemPowerStatus(&mut status) };
    ok != 0 && status.ACLineStatus == 0 && status.BatteryLifePercent < 20
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn dpapi_round_trips() {
        let secret = b"vault key";
        let sealed = protect(secret, false).unwrap();
        assert_ne!(sealed, secret);
        assert_eq!(unprotect(&sealed, false).unwrap(), secret);
    }

    #[test]
    fn a_held_file_is_read_then_deleted_and_folders_are_refused() {
        let folder = std::env::temp_dir().join(format!("rado-hold-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("victim.bin");
        std::fs::write(&path, b"payload").unwrap();

        let mut held = hold(&path).unwrap();
        assert_eq!(held.size, 7);
        // Nobody can rewrite it while it is held.
        assert!(std::fs::write(&path, b"swapped").is_err());
        let mut content = Vec::new();
        held.file.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"payload");
        held.delete().unwrap();
        assert!(!path.exists());

        assert!(hold(&folder).is_err());
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn this_account_has_a_sid() {
        assert!(current_user_sid().unwrap().starts_with("S-1-"));
    }
}
