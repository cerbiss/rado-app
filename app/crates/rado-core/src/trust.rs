//! Authenticode inspection: is this program signed, by whom, and is the
//! certificate table itself trustworthy?
//!
//! Everything here is static: the file is read as bytes and handed to the
//! Windows trust APIs, it is never loaded or executed.

#![allow(dead_code)]

use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::identity::{self, Identity};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
    CertGetNameStringW, CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO,
    CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CERT_SHA1_HASH_PROP_ID,
    CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

// The catalog lookup entry points. windows-sys gates its Catalog module behind
// a feature this crate does not enable, but wintrust.dll exports these anyway;
// declaring them here follows the same pattern as processes.rs with ntdll.
#[link(name = "wintrust")]
unsafe extern "system" {
    fn CryptCATAdminAcquireContext2(
        phcatadmin: *mut isize,
        pgsubsystem: *const windows_sys::core::GUID,
        pwszhashalgorithm: *const u16,
        pstronghashpolicy: *const core::ffi::c_void,
        dwflags: u32,
    ) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle2(
        hcatadmin: isize,
        hfile: HANDLE,
        pcbhash: *mut u32,
        pbhash: *mut u8,
        dwflags: u32,
    ) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(
        hcatadmin: isize,
        pbhash: *const u8,
        cbhash: u32,
        dwflags: u32,
        phprevcatinfo: *mut isize,
    ) -> isize;
    fn CryptCATCatalogInfoFromContext(hcatinfo: isize, pscatinfo: *mut CatalogInfo, dwflags: u32) -> i32;
    fn CryptCATAdminReleaseCatalogContext(hcatadmin: isize, hcatinfo: isize, dwflags: u32) -> i32;
    fn CryptCATAdminReleaseContext(hcatadmin: isize, dwflags: u32) -> i32;
}

/// CATALOG_INFO: the path of the catalog file holding a member entry.
#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

/// What Authenticode had to say about a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No Authenticode signature (embedded or catalog) covers the file.
    Unsigned,
    /// A signature covers the file and chains to a trusted root.
    Verified,
    /// A signature is present but the chain, policy or digest is not trusted.
    Untrusted,
    /// The signing certificate has expired and the signature is not timestamped.
    Expired,
    /// The signing certificate was revoked.
    Revoked,
    /// Verification could not reach a conclusion (missing file, offline chain, ...).
    Unknown,
}

/// Everything Authenticode inspection learned about one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Result of the trust verification.
    pub status: Status,
    /// Subject name of the signing certificate, as Windows displays it.
    pub signer: Option<String>,
    /// Issuer name of the signing certificate.
    pub issuer: Option<String>,
    /// Start of the signing certificate validity, as Unix seconds.
    pub not_before: Option<i64>,
    /// End of the signing certificate validity, as Unix seconds.
    pub not_after: Option<i64>,
    /// Whether the signature carries a countersignature timestamp.
    pub timestamped: bool,
    /// Whether trust comes from a catalog file rather than the PE itself.
    pub catalog: bool,
    /// Whether the PE certificate table shows padding or size abuse.
    pub table_anomaly: bool,
    /// Thumbprint of the signing certificate, as certificate blocklists name it.
    pub thumbprint: Option<Thumbprint>,
}

/// The two fingerprints of one certificate: the hashes of its encoded form. Windows and
/// older lists use SHA-1; abuse.ch's blocklist publishes SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thumbprint {
    pub sha1: [u8; 20],
    pub sha256: [u8; 32],
}

impl Default for Signature {
    fn default() -> Self {
        Self {
            status: Status::Unsigned,
            signer: None,
            issuer: None,
            not_before: None,
            not_after: None,
            timestamped: false,
            catalog: false,
            table_anomaly: false,
            thumbprint: None,
        }
    }
}

/// How much the rest of the engine may relax its heuristics for a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    /// Verified signature from a high-trust publisher and a clean table.
    Strong,
    /// Verified signature from any other publisher and a clean table.
    ThirdParty,
    /// Unsigned, unverifiable or suspect: no relaxation.
    Weak,
}

/// Names (CN fragments, lowercase) whose verified signatures earn full trust.
const HIGH_TRUST_SIGNERS: &[&str] = &["microsoft", "windows publisher"];

/// Maps a signature to the amount of heuristic relaxation it allows.
pub fn trust_level(sig: &Signature) -> TrustLevel {
    if sig.status != Status::Verified || sig.table_anomaly {
        return TrustLevel::Weak;
    }
    match sig.signer.as_deref() {
        Some(name) if HIGH_TRUST_SIGNERS.iter().any(|p| name.to_lowercase().contains(p)) => TrustLevel::Strong,
        Some(_) => TrustLevel::ThirdParty,
        None => TrustLevel::Weak,
    }
}

/// Checks the signature embedded in the file, without going online.
/// Windows' own catalogue-signed files read as unsigned; they live in folders where
/// the program heuristics are not applied.
pub fn is_signed(path: &Path) -> bool {
    verify_file(&wide(path)) == 0
}

// ---------------------------------------------------------------------------
// Memory of recent answers
// ---------------------------------------------------------------------------

/// WinVerifyTrust is one of the slowest calls in a scan: it parses the signature,
/// builds a certificate chain and may consult the local catalogues. The same file is
/// asked about again and again (watcher, driver, manual scan, exclusions), so recent
/// answers are kept. They belong to one version of one file (see [`identity`]), which
/// costs a few system calls to name instead of a read of the whole file, and expire so
/// that a later revocation is not ignored forever.
const CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const CACHE_MAX: usize = 2048;

/// The path counts too: Windows picks how to verify a file partly from its name.
type Version = (Identity, String);

#[derive(Default)]
struct Remembered {
    at: Option<Instant>,
    signed: Option<bool>,
    /// `Some(None)` means "asked, and there is no signer certificate".
    thumbprint: Option<Option<Thumbprint>>,
    full: Option<Signature>,
}

impl Remembered {
    fn fresh(&self) -> bool {
        self.at.is_some_and(|at| at.elapsed() < CACHE_TTL)
    }
}

static CACHE: LazyLock<Mutex<HashMap<Version, Remembered>>> = LazyLock::new(Mutex::default);

fn version(path: &Path, identity: Identity) -> Version {
    (identity, path.to_string_lossy().to_lowercase())
}

/// Adds to the entry for `key`, keeping the table bounded.
fn remember(key: Version, update: impl FnOnce(&mut Remembered)) {
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = cache.entry(key).or_default();
    if !entry.fresh() {
        // The age is that of the oldest answer kept: adding one must not renew the rest.
        *entry = Remembered { at: Some(Instant::now()), ..Remembered::default() };
    }
    update(entry);
    if cache.len() > CACHE_MAX {
        cache.retain(|_, e| e.fresh());
        if cache.len() > CACHE_MAX {
            cache.clear();
        }
    }
}

/// The answer `known` finds for this version of the file, or else a new one from `ask`,
/// which is kept only if the file was the same version before and after being read.
fn cached<T: Clone>(
    path: &Path,
    known: impl Fn(&Remembered) -> Option<T>,
    keep: impl FnOnce(&mut Remembered, T),
    ask: impl FnOnce() -> T,
) -> T {
    if let Some(identity) = identity::of(path) {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = cache.get(&version(path, identity)).filter(|e| e.fresh()).and_then(&known) {
            return found;
        }
    }
    let before = identity::sealed(path);
    let answer = ask();
    if let Some(identity) = before.filter(|&id| identity::of(path) == Some(id)) {
        remember(version(path, identity), |entry| keep(entry, answer.clone()));
    }
    answer
}

/// [`is_signed`], remembered. The digest some callers have is of bytes read earlier,
/// which says nothing about the file as it is verified now, so it is not used.
pub fn is_signed_cached(path: &Path, _digest: Option<[u8; 32]>) -> bool {
    cached(path, |e| e.signed, |e, signed| e.signed = Some(signed), || is_signed(path))
}

/// [`inspect`], remembered the same way.
pub fn inspect_cached(path: &Path, _digest: Option<[u8; 32]>) -> Signature {
    cached(path, |e| e.full.clone(), |e, sig| e.full = Some(sig), || inspect(path))
}

/// Thumbprints of the signer certificate, from the embedded signature only: no
/// chain building and no catalogue lookup. Remembered, it is what the certificate
/// blocklist is checked against without paying for a full verification.
pub fn signer_thumbprint(path: &Path, _digest: Option<[u8; 32]>) -> Option<Thumbprint> {
    cached(
        path,
        |e| e.full.as_ref().map(|full| full.thumbprint).or(e.thumbprint),
        |e, thumbprint| e.thumbprint = Some(thumbprint),
        || signer_details(&wide(path)).thumbprint,
    )
}

/// Full Authenticode inspection of `path`, including the certificate table.
pub fn inspect(path: &Path) -> Signature {
    let mut sig = Signature {
        table_anomaly: cert_table_anomaly(path),
        ..Signature::default()
    };
    let path_wide = wide(path);

    // 1. Verify the signature embedded in the PE (or in its overlay).
    let embedded = status_from(verify_file(&path_wide));

    // 2. If there is none, Windows may still trust the file through a catalog.
    let mut source: Option<Vec<u16>> = None;
    match embedded {
        Status::Unsigned => {
            if let Some(hit) = CatalogHit::find(path) {
                sig.catalog = true;
                sig.status = status_from(hit.verify());
                source = Some(hit.catalog_wide.clone());
            } else {
                sig.status = Status::Unsigned;
            }
        }
        status => {
            sig.status = status;
            source = Some(path_wide);
        }
    }

    // 3. Extract signer identity and validity dates from the PKCS#7 blob.
    if let Some(source) = source {
        let details = signer_details(&source);
        sig.signer = details.signer;
        sig.issuer = details.issuer;
        sig.not_before = details.not_before;
        sig.not_after = details.not_after;
        sig.timestamped = details.timestamped;
        sig.thumbprint = details.thumbprint;
    }

    sig
}

/// Wide, NUL-terminated form of a path for the Win32 APIs.
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// Runs WinVerifyTrust over the embedded signature of `wide` and closes its state.
fn verify_file(wide: &[u16]) -> u32 {
    // All fields start as zero; only the ones below matter.
    unsafe {
        let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = wide.as_ptr();

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(std::ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        status as u32
    }
}

// Windows status codes (winerror.h), compared as u32.
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
const TRUST_E_SUBJECT_NOT_TRUSTED: u32 = 0x800B_0004;
const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0103;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
const CERT_E_EXPIRED: u32 = 0x800B_0101;
const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
const CERT_E_UNTRUSTEDTESTROOT: u32 = 0x800B_010D;
const CERT_E_CHAINING: u32 = 0x800B_010A;
const CERT_E_PURPOSE: u32 = 0x800B_0106;
const CERT_E_REVOKED: u32 = 0x800B_010C;
const CERT_E_WRONG_USAGE: u32 = 0x800B_0110;

/// Turns a WinVerifyTrust HRESULT into a [`Status`].
fn status_from(code: u32) -> Status {
    match code {
        0 => Status::Verified,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Status::Unsigned,
        CERT_E_EXPIRED => Status::Expired,
        CERT_E_REVOKED => Status::Revoked,
        TRUST_E_EXPLICIT_DISTRUST
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | TRUST_E_BAD_DIGEST
        | CERT_E_UNTRUSTEDROOT
        | CERT_E_UNTRUSTEDTESTROOT
        | CERT_E_CHAINING
        | CERT_E_PURPOSE
        | CERT_E_WRONG_USAGE => Status::Untrusted,
        _ => Status::Unknown,
    }
}

/// Details pulled out of a PKCS#7 signature blob.
#[derive(Default)]
struct SignerDetails {
    signer: Option<String>,
    issuer: Option<String>,
    not_before: Option<i64>,
    not_after: Option<i64>,
    timestamped: bool,
    thumbprint: Option<Thumbprint>,
}

/// Store and message handles of an opened PKCS#7 blob, closed on drop.
struct Pkcs7 {
    store: HCERTSTORE,
    msg: *mut core::ffi::c_void,
}

impl Drop for Pkcs7 {
    fn drop(&mut self) {
        unsafe {
            if !self.msg.is_null() {
                CryptMsgClose(self.msg);
            }
            if !self.store.is_null() {
                CertCloseStore(self.store, 0);
            }
        }
    }
}

/// Opens the PKCS#7 SignedData embedded in `wide` (a PE or a catalog file).
unsafe fn open_pkcs7(wide: &[u16]) -> Option<Pkcs7> {
    let mut encoding = 0u32;
    let mut content = 0u32;
    let mut format = 0u32;
    let mut store: HCERTSTORE = std::ptr::null_mut();
    let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();
    let ok = CryptQueryObject(
        CERT_QUERY_OBJECT_FILE,
        wide.as_ptr().cast(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
        CERT_QUERY_FORMAT_FLAG_BINARY,
        0,
        &mut encoding,
        &mut content,
        &mut format,
        &mut store,
        &mut msg,
        std::ptr::null_mut(),
    );
    if ok == 0 {
        // Defensive: the API may have filled some handles even on failure.
        if !msg.is_null() {
            CryptMsgClose(msg);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
        return None;
    }
    Some(Pkcs7 { store, msg })
}

/// Reads the first signer's name, issuer and validity from the PKCS#7 in `wide`.
fn signer_details(wide: &[u16]) -> SignerDetails {
    let mut out = SignerDetails::default();
    unsafe {
        let Some(pkcs7) = open_pkcs7(wide) else {
            return out;
        };

        let mut needed = 0u32;
        if CryptMsgGetParam(pkcs7.msg, CMSG_SIGNER_INFO_PARAM, 0, std::ptr::null_mut(), &mut needed) == 0
            || (needed as usize) < size_of::<CMSG_SIGNER_INFO>()
        {
            return out;
        }
        // crypt32 reports the size of the whole signer blob, not just the
        // fixed structure, so it must be read into a buffer that big.
        let mut buf = vec![0u8; needed as usize];
        let mut written = needed;
        if CryptMsgGetParam(pkcs7.msg, CMSG_SIGNER_INFO_PARAM, 0, buf.as_mut_ptr().cast(), &mut written) == 0
            || (written as usize) < size_of::<CMSG_SIGNER_INFO>()
        {
            return out;
        }
        let signer: CMSG_SIGNER_INFO = std::ptr::read_unaligned(buf.as_ptr() as *const CMSG_SIGNER_INFO);

        out.timestamped = has_timestamp(&signer);

        // Find the signer certificate by its issuer and serial number.
        let mut find: CERT_INFO = std::mem::zeroed();
        find.Issuer = signer.Issuer;
        find.SerialNumber = signer.SerialNumber;
        let cert = CertFindCertificateInStore(
            pkcs7.store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            (&find as *const CERT_INFO).cast(),
            std::ptr::null(),
        );
        if cert.is_null() {
            return out;
        }

        out.signer = cert_name(cert, false);
        out.issuer = cert_name(cert, true);
        out.thumbprint = cert_thumbprint(cert);
        if !(*cert).pCertInfo.is_null() {
            let info = &*(*cert).pCertInfo;
            out.not_before = Some(filetime_to_unix(info.NotBefore));
            out.not_after = Some(filetime_to_unix(info.NotAfter));
        }
        CertFreeCertificateContext(cert);
    }
    out
}

/// Whether the signer info carries an Authenticode or RFC 3161 timestamp.
unsafe fn has_timestamp(signer: &CMSG_SIGNER_INFO) -> bool {
    let attrs = signer.UnauthAttrs;
    if attrs.rgAttr.is_null() {
        return false;
    }
    for i in 0..attrs.cAttr as usize {
        let attr = &*attrs.rgAttr.add(i);
        if attr.pszObjId.is_null() {
            continue;
        }
        let oid = CStr::from_ptr(attr.pszObjId.cast()).to_string_lossy();
        // Legacy Authenticode countersignature, RFC 3161 token, timestamp token.
        if matches!(
            oid.as_ref(),
            "1.2.840.113549.1.9.6" | "1.3.6.1.4.1.311.3.3.1" | "1.2.840.113549.1.9.16.2.14"
        ) {
            return true;
        }
    }
    false
}

/// The thumbprints of a certificate: the identities a certificate blocklist lists.
unsafe fn cert_thumbprint(cert: *const CERT_CONTEXT) -> Option<Thumbprint> {
    let mut size = 0u32;
    if CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, std::ptr::null_mut(), &mut size) == 0 || size != 20 {
        return None;
    }
    let mut hash = [0u8; 20];
    if CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, hash.as_mut_ptr().cast(), &mut size) == 0 {
        return None;
    }
    let (encoded, length) = ((*cert).pbCertEncoded, (*cert).cbCertEncoded as usize);
    if encoded.is_null() {
        return None;
    }
    let sha256 = Sha256::digest(std::slice::from_raw_parts(encoded, length)).into();
    Some(Thumbprint { sha1: hash, sha256 })
}

/// Subject (or issuer) display name of a certificate.
unsafe fn cert_name(cert: *const CERT_CONTEXT, issuer: bool) -> Option<String> {
    let flags = if issuer { CERT_NAME_ISSUER_FLAG } else { 0 };
    let len = CertGetNameStringW(
        cert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        flags,
        std::ptr::null(),
        std::ptr::null_mut(),
        0,
    );
    if len <= 1 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    let written = CertGetNameStringW(
        cert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        flags,
        std::ptr::null(),
        buf.as_mut_ptr(),
        len,
    );
    if written == 0 {
        return None;
    }
    let end = (written as usize).saturating_sub(1);
    Some(String::from_utf16_lossy(&buf[..end.min(buf.len())]))
}

/// Converts a FILETIME (100 ns ticks since 1601) to Unix seconds.
fn filetime_to_unix(ft: FILETIME) -> i64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    (ticks / 10_000_000) as i64 - 11_644_473_600
}

/// A file's entry in a Windows catalog, held while the catalog is verified.
struct CatalogHit {
    admin: isize,
    info: isize,
    file: HANDLE,
    /// Wide path of the catalog file, NUL-terminated.
    catalog_wide: Vec<u16>,
    /// Wide uppercase-hex member tag, NUL-terminated.
    member_tag_wide: Vec<u16>,
    /// Wide path of the member file, NUL-terminated.
    member_path_wide: Vec<u16>,
    /// Hash of the member file, as computed by the catalog admin context.
    hash: Vec<u8>,
}

impl CatalogHit {
    /// Looks the file up in the local catalogs by its hash.
    fn find(path: &Path) -> Option<Self> {
        let member_path_wide = wide(path);
        unsafe {
            let file = CreateFileW(
                member_path_wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            );
            if file.is_null() || file == INVALID_HANDLE_VALUE {
                return None;
            }

            let mut admin: isize = 0;
            let sha256: Vec<u16> = "SHA256\0".encode_utf16().collect();
            if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), sha256.as_ptr(), std::ptr::null(), 0) == 0
                || admin == 0
            {
                CloseHandle(file);
                return None;
            }

            let mut hash_len = 0u32;
            // A NULL buffer asks for the size of the hash.
            CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut hash_len, std::ptr::null_mut(), 0);
            if hash_len == 0 || hash_len > 4096 {
                CryptCATAdminReleaseContext(admin, 0);
                CloseHandle(file);
                return None;
            }
            let mut hash = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut hash_len, hash.as_mut_ptr(), 0) == 0 {
                CryptCATAdminReleaseContext(admin, 0);
                CloseHandle(file);
                return None;
            }
            hash.truncate(hash_len as usize);

            let info = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), hash_len, 0, std::ptr::null_mut());
            if info == 0 {
                CryptCATAdminReleaseContext(admin, 0);
                CloseHandle(file);
                return None;
            }

            let mut catalog: CatalogInfo = std::mem::zeroed();
            catalog.cb_struct = size_of::<CatalogInfo>() as u32;
            if CryptCATCatalogInfoFromContext(info, &mut catalog, 0) == 0 {
                CryptCATAdminReleaseCatalogContext(admin, info, 0);
                CryptCATAdminReleaseContext(admin, 0);
                CloseHandle(file);
                return None;
            }
            let end = catalog
                .wsz_catalog_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(catalog.wsz_catalog_file.len());
            let catalog_wide: Vec<u16> = catalog.wsz_catalog_file[..end].iter().copied().chain([0]).collect();
            let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
            let member_tag_wide: Vec<u16> = tag.encode_utf16().chain([0]).collect();

            Some(Self {
                admin,
                info,
                file,
                catalog_wide,
                member_tag_wide,
                member_path_wide,
                hash,
            })
        }
    }

    /// Verifies that this catalog entry is signed by a trusted publisher.
    fn verify(&self) -> u32 {
        unsafe {
            let mut cat: WINTRUST_CATALOG_INFO = std::mem::zeroed();
            cat.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
            cat.pcwszCatalogFilePath = self.catalog_wide.as_ptr();
            cat.pcwszMemberTag = self.member_tag_wide.as_ptr();
            cat.pcwszMemberFilePath = self.member_path_wide.as_ptr();
            cat.hMemberFile = self.file;
            cat.pbCalculatedFileHash = self.hash.as_ptr() as *mut u8;
            cat.cbCalculatedFileHash = self.hash.len() as u32;
            cat.pcCatalogContext = std::ptr::null_mut();
            cat.hCatAdmin = self.admin;

            let mut data: WINTRUST_DATA = std::mem::zeroed();
            data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.Anonymous.pCatalog = &mut cat;
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(std::ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(std::ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
            status as u32
        }
    }
}

impl Drop for CatalogHit {
    fn drop(&mut self) {
        unsafe {
            if self.info != 0 {
                CryptCATAdminReleaseCatalogContext(self.admin, self.info, 0);
            }
            if self.admin != 0 {
                CryptCATAdminReleaseContext(self.admin, 0);
            }
            if !self.file.is_null() && self.file != INVALID_HANDLE_VALUE {
                CloseHandle(self.file);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PE certificate table analysis
// ---------------------------------------------------------------------------

/// Only the PE headers are needed to find the certificate table.
const MAX_CERT_TABLE: usize = 16 * 1024 * 1024;
/// WIN_CERTIFICATE.dwLength counts this header.
const WIN_CERT_HEADER: usize = 8;
const WIN_CERT_REVISION_1_0: u16 = 0x0100;
const WIN_CERT_REVISION_2_0: u16 = 0x0200;

/// Whether the PE certificate table of `path` shows padding or size abuse.
fn cert_table_anomaly(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return false;
    };
    let Some((offset, size)) = security_directory(&mut file) else {
        return false;
    };
    analyze_security_directory(&mut file, offset, size, len)
}

/// Finds IMAGE_DIRECTORY_ENTRY_SECURITY by reading the PE headers only.
fn security_directory<R: Read + Seek>(reader: &mut R) -> Option<(u32, u32)> {
    // DOS header, up to e_lfanew.
    let mut dos = [0u8; 0x40];
    read_exact_at(reader, 0, &mut dos).ok()?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let pe = u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?) as u64;

    // PE signature, COFF header and the optional header through its data directories.
    let mut head = [0u8; 4 + 20 + 112];
    read_exact_at(reader, pe, &mut head).ok()?;
    if &head[..4] != b"PE\0\0" {
        return None;
    }
    let opt = 4 + 20;
    let magic = u16::from_le_bytes(head[opt..opt + 2].try_into().ok()?);
    // Location of NumberOfRvaAndSizes and of the data directories.
    let (count_at, dirs_at) = match magic {
        0x10b => (opt + 92, opt + 96),
        0x20b => (opt + 108, opt + 112),
        _ => return None,
    };
    let count = u32::from_le_bytes(head[count_at..count_at + 4].try_into().ok()?);
    if count <= 4 {
        return None;
    }

    // IMAGE_DIRECTORY_ENTRY_SECURITY is entry 4: a file offset and a size.
    let mut entry = [0u8; 8];
    read_exact_at(reader, pe + dirs_at as u64 + 4 * 8, &mut entry).ok()?;
    let offset = u32::from_le_bytes(entry[..4].try_into().ok()?);
    let size = u32::from_le_bytes(entry[4..].try_into().ok()?);
    (size != 0).then_some((offset, size))
}

/// Reads exactly `buf.len()` bytes at `offset`.
fn read_exact_at<R: Read + Seek>(reader: &mut R, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(buf)
}

/// Reads the certificate table and decides whether it is suspicious.
fn analyze_security_directory<R: Read + Seek>(reader: &mut R, offset: u32, size: u32, file_len: u64) -> bool {
    // The security directory is a file offset, not an RVA; offset 0 would
    // overlap the DOS header, which no real signer does.
    if offset == 0 {
        return true;
    }
    let start = offset as u64;
    let Some(end) = start.checked_add(size as u64) else {
        return true;
    };
    if end > file_len {
        return true;
    }
    let size = size as usize;
    if size > MAX_CERT_TABLE {
        // Too big to be a signature and too big to validate in bounded memory.
        return true;
    }
    if reader.seek(SeekFrom::Start(start)).is_err() {
        return true;
    }
    let mut table = vec![0u8; size];
    if reader.read_exact(&mut table).is_err() {
        return true;
    }
    table_has_anomaly(&table)
}

/// Walks the WIN_CERTIFICATE entries and flags malformed or padded tables.
fn table_has_anomaly(table: &[u8]) -> bool {
    let mut cursor = 0usize;
    while cursor + WIN_CERT_HEADER <= table.len() {
        let length = u32::from_le_bytes(match table[cursor..cursor + 4].try_into() {
            Ok(v) => v,
            Err(_) => return true,
        }) as usize;
        let revision = u16::from_le_bytes([table[cursor + 4], table[cursor + 5]]);
        let cert_type = u16::from_le_bytes([table[cursor + 6], table[cursor + 7]]);
        let known_revision = revision == WIN_CERT_REVISION_1_0 || revision == WIN_CERT_REVISION_2_0;
        let known_type = (1..=4).contains(&cert_type);
        let Some(padded) = length.checked_add(7).map(|v| v & !7) else {
            return true;
        };
        if length < WIN_CERT_HEADER || padded < WIN_CERT_HEADER || cursor + padded > table.len() || !known_revision || !known_type {
            return true;
        }
        cursor += padded;
    }

    let trailing = &table[cursor..];
    if trailing.is_empty() {
        return false;
    }
    // Alignment padding is at most 7 zero bytes. Anything longer, non-zero or
    // high-entropy is data smuggled behind a validly signed entry.
    trailing.len() >= 8 || trailing.iter().any(|&b| b != 0) || high_entropy(trailing)
}

/// Shannon entropy heuristic for packed or encrypted bytes.
fn high_entropy(bytes: &[u8]) -> bool {
    if bytes.len() < 128 {
        return false;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum();
    entropy >= 6.5
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(length: u32, revision: u16, cert_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&revision.to_le_bytes());
        out.extend_from_slice(&cert_type.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// A well-formed PKCS#7-shaped entry whose dwLength matches the payload.
    fn pkcs7_entry(payload_len: usize) -> Vec<u8> {
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        fixture((WIN_CERT_HEADER + payload.len()) as u32, WIN_CERT_REVISION_2_0, 2, &payload)
    }

    fn pad_to_8(mut bytes: Vec<u8>) -> Vec<u8> {
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        bytes
    }

    /// Deterministic pseudo-random bytes, standing in for packed payloads.
    fn noise(len: usize) -> Vec<u8> {
        let mut state = 0x1234_5678u32;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    /// A minimal PE image with the given security directory entry.
    fn pe_image(magic: u16, count: u32, offset: u32, size: u32) -> Vec<u8> {
        let pe = 0x80usize;
        let mut image = vec![0u8; 0x200];
        image[..2].copy_from_slice(b"MZ");
        image[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        image[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let opt = pe + 24;
        image[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        let (count_at, dirs_at) = match magic {
            0x10b => (opt + 92, opt + 96),
            _ => (opt + 108, opt + 112),
        };
        image[count_at..count_at + 4].copy_from_slice(&count.to_le_bytes());
        image[dirs_at + 32..dirs_at + 36].copy_from_slice(&offset.to_le_bytes());
        image[dirs_at + 36..dirs_at + 40].copy_from_slice(&size.to_le_bytes());
        image
    }

    #[test]
    fn security_directory_is_read_from_both_pe_kinds() {
        for magic in [0x10b, 0x20b] {
            let image = pe_image(magic, 16, 0x180, 24);
            assert_eq!(
                security_directory(&mut std::io::Cursor::new(image)),
                Some((0x180, 24)),
                "magic {magic:#x}"
            );
        }
    }

    #[test]
    fn security_directory_absent_when_not_advertised() {
        let cases = [
            pe_image(0x20b, 0, 0x180, 24),  // no data directories at all
            pe_image(0x20b, 4, 0x180, 24),  // no slot for the security entry
            pe_image(0x20b, 16, 0x180, 0),  // empty security directory
        ];
        for image in cases {
            assert_eq!(security_directory(&mut std::io::Cursor::new(image)), None);
        }
        assert_eq!(security_directory(&mut std::io::Cursor::new(vec![0u8; 64])), None);
    }

    #[test]
    fn security_directory_table_is_analyzed_end_to_end() {
        let entry = pad_to_8(pkcs7_entry(16));
        let len = entry.len() as u32;
        let mut image = pe_image(0x20b, 16, 0x180, len);
        image[0x180..0x180 + entry.len()].copy_from_slice(&entry);
        let file_len = image.len() as u64;
        assert!(!analyze_security_directory(&mut std::io::Cursor::new(image.clone()), 0x180, len, file_len));
        // Directory size larger than the entries: padding abuse.
        assert!(analyze_security_directory(&mut std::io::Cursor::new(image.clone()), 0x180, len + 32, file_len));
        // Directory points past the end of the file.
        assert!(analyze_security_directory(&mut std::io::Cursor::new(image), 0x180, 4096, file_len));
    }

    #[test]
    fn unsigned_executable_is_weak() {
        let path = std::env::current_exe().expect("test executable path");
        let sig = inspect(&path);
        assert_eq!(sig.status, Status::Unsigned, "{sig:?}");
        assert_eq!(trust_level(&sig), TrustLevel::Weak);
        assert!(sig.signer.is_none());
        assert!(!sig.catalog);
    }

    #[test]
    fn notepad_is_microsoft_strong() {
        let path = Path::new(r"C:\Windows\System32\notepad.exe");
        if !path.exists() {
            return;
        }
        let sig = inspect(path);
        assert_eq!(sig.status, Status::Verified, "{sig:?}");
        assert!(!sig.table_anomaly);
        let signer = sig.signer.clone().expect("signer name");
        assert!(signer.contains("Microsoft"), "signer was {signer}");
        assert_eq!(trust_level(&sig), TrustLevel::Strong);
        assert!(sig.not_before.is_some() && sig.not_after.is_some());
        assert!(sig.not_before < sig.not_after);
    }

    fn remembered(path: &Path) -> bool {
        let Some(identity) = identity::of(path) else { return false };
        CACHE.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&version(path, identity))
    }

    /// Opens a file for writing, waiting out a real-time antivirus that is scanning the
    /// fresh copy (a sharing violation is momentary, not a verdict about the file).
    fn open_writer(path: &Path) -> std::fs::File {
        for _ in 0..100 {
            match std::fs::OpenOptions::new().write(true).open(path) {
                Ok(file) => return file,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        panic!("another program kept {} open", path.display());
    }

    #[test]
    fn a_swapped_file_does_not_inherit_the_signature() {
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        if !notepad.exists() {
            return;
        }
        // Not under the temporary folder: a RADO already running on this PC watches that one.
        let folder = Path::new(&std::env::var_os("LOCALAPPDATA").unwrap()).join(format!("rado-trust-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let program = folder.join("tool.exe");
        std::fs::copy(notepad, &program).unwrap();
        // While someone can still write it, nothing about it is kept.
        let writer = open_writer(&program);
        // (Windows may not even verify it then.)
        inspect_cached(&program, None);
        assert!(!remembered(&program));
        drop(writer);
        assert_eq!(inspect_cached(&program, None).status, Status::Verified);
        assert!(remembered(&program));
        // New content of the same length under the same name, with its old times.
        let times = std::fs::metadata(&program).unwrap().modified().unwrap();
        let mut bytes = std::fs::read(&program).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x5A;
        std::fs::write(&program, &bytes).unwrap();
        let handle = open_writer(&program);
        for _ in 0..100 {
            if handle.set_modified(times).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_ne!(inspect_cached(&program, Some([0; 32])).status, Status::Verified);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn single_well_formed_entry_has_no_anomaly() {
        let table = pad_to_8(pkcs7_entry(120));
        assert_eq!(table.len() % 8, 0);
        assert!(!table_has_anomaly(&table));
    }

    #[test]
    fn dual_signature_is_well_formed() {
        let mut table = pad_to_8(pkcs7_entry(64));
        table.extend(pad_to_8(pkcs7_entry(200)));
        assert!(!table_has_anomaly(&table));
    }

    #[test]
    fn short_zero_alignment_padding_is_benign() {
        let mut table = pad_to_8(pkcs7_entry(60));
        table.extend_from_slice(&[0u8; 4]);
        assert!(!table_has_anomaly(&table));
    }

    #[test]
    fn directory_longer_than_entries_is_flagged() {
        let mut table = pad_to_8(pkcs7_entry(60));
        table.extend_from_slice(&[0u8; 32]);
        assert!(table_has_anomaly(&table));
    }

    #[test]
    fn high_entropy_trailing_payload_is_flagged() {
        let mut table = pad_to_8(pkcs7_entry(60));
        table.extend_from_slice(&noise(512));
        assert!(table_has_anomaly(&table));
    }

    #[test]
    fn low_entropy_trailing_text_is_flagged() {
        let mut table = pad_to_8(pkcs7_entry(60));
        table.extend_from_slice(b"malware config: c2=example.invalid");
        assert!(table_has_anomaly(&table));
    }

    #[test]
    fn zero_length_entry_is_flagged() {
        let mut table = fixture(0, WIN_CERT_REVISION_2_0, 2, &[]);
        table.resize(16, 0);
        assert!(table_has_anomaly(&table));
    }

    #[test]
    fn entry_past_directory_end_is_flagged() {
        let mut table = fixture(64, WIN_CERT_REVISION_2_0, 2, &[0u8; 8]);
        table.resize(16, 0);
        assert!(table_has_anomaly(&table));
    }

    #[test]
    fn unknown_revision_or_type_is_flagged() {
        let mut bad_revision = fixture(16, 0x0300, 2, &[0u8; 8]);
        bad_revision.resize(16, 0);
        assert!(table_has_anomaly(&bad_revision));

        let mut bad_type = fixture(16, WIN_CERT_REVISION_2_0, 9, &[0u8; 8]);
        bad_type.resize(16, 0);
        assert!(table_has_anomaly(&bad_type));
    }

    fn signature(status: Status, signer: Option<&str>, table_anomaly: bool) -> Signature {
        Signature {
            status,
            signer: signer.map(str::to_string),
            table_anomaly,
            ..Signature::default()
        }
    }

    #[test]
    fn policy_matrix() {
        let microsoft = Some("Microsoft Corporation");
        assert_eq!(
            trust_level(&signature(Status::Verified, microsoft, false)),
            TrustLevel::Strong
        );
        assert_eq!(
            trust_level(&signature(Status::Verified, Some("Contoso Ltd"), false)),
            TrustLevel::ThirdParty
        );
        // Suspect tables never earn strong relaxation.
        assert_eq!(
            trust_level(&signature(Status::Verified, microsoft, true)),
            TrustLevel::Weak
        );
        // Expired, revoked, untrusted or unknown signatures never do either.
        for status in [Status::Expired, Status::Revoked, Status::Untrusted, Status::Unknown, Status::Unsigned] {
            assert_eq!(trust_level(&signature(status, microsoft, false)), TrustLevel::Weak, "{status:?}");
        }
        // A verified signature without a signer name cannot be attributed.
        assert_eq!(trust_level(&signature(Status::Verified, None, false)), TrustLevel::Weak);
        // Signer matching is case-insensitive.
        assert_eq!(
            trust_level(&signature(Status::Verified, Some("MICROSOFT WINDOWS"), false)),
            TrustLevel::Strong
        );
    }

    #[test]
    fn filetime_conversion() {
        // 2020-01-01T00:00:00Z as FILETIME.
        let unix = 1_577_836_800i64;
        let ticks = (unix + 11_644_473_600) as u64 * 10_000_000;
        let ft = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        assert_eq!(filetime_to_unix(ft), unix);
    }

    #[test]
    fn status_mapping() {
        assert_eq!(status_from(0), Status::Verified);
        assert_eq!(status_from(TRUST_E_NOSIGNATURE), Status::Unsigned);
        assert_eq!(status_from(TRUST_E_SUBJECT_FORM_UNKNOWN), Status::Unsigned);
        assert_eq!(status_from(CERT_E_EXPIRED), Status::Expired);
        assert_eq!(status_from(CERT_E_REVOKED), Status::Revoked);
        assert_eq!(status_from(TRUST_E_BAD_DIGEST), Status::Untrusted);
        assert_eq!(status_from(CERT_E_UNTRUSTEDROOT), Status::Untrusted);
        assert_eq!(status_from(0x8007_0002), Status::Unknown);
    }
}
