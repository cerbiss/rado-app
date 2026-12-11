//! The Antimalware Scan Interface: Windows hands our content to the installed antivirus
//! engine (Microsoft Defender unless another one is registered) and returns its verdict.

use std::ptr::null_mut;

use windows_sys::Win32::System::Antimalware::{
    AmsiInitialize, AmsiScanBuffer, AmsiUninitialize, AMSI_RESULT, AMSI_RESULT_DETECTED, HAMSICONTEXT,
};

struct Context(HAMSICONTEXT);

impl Context {
    fn open() -> Option<Self> {
        let name: Vec<u16> = "RADO Security\0".encode_utf16().collect();
        let mut context: HAMSICONTEXT = null_mut();
        let ok = unsafe { AmsiInitialize(name.as_ptr(), &mut context) } >= 0;
        (ok && !context.is_null()).then_some(Self(context))
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        unsafe { AmsiUninitialize(self.0) }
    }
}

thread_local! {
    // One context per thread, so parallel scans never share one.
    static CONTEXT: Option<Context> = Context::open();
}

/// `Some(true)` if the system's antivirus calls this malware, `None` if it cannot be asked.
pub fn scan(content_name: &str, data: &[u8]) -> Option<bool> {
    let length = u32::try_from(data.len()).ok()?;
    if length == 0 {
        return Some(false);
    }
    let name: Vec<u16> = content_name.encode_utf16().chain([0]).collect();
    CONTEXT
        .try_with(|context| {
            let context = context.as_ref()?;
            let mut result: AMSI_RESULT = 0;
            let status = unsafe { AmsiScanBuffer(context.0, data.as_ptr().cast(), length, name.as_ptr(), null_mut(), &mut result) };
            (status >= 0).then_some(result >= AMSI_RESULT_DETECTED)
        })
        .ok()
        .flatten()
}

/// Whether an engine really answers, checked with Microsoft's harmless AMSI test sample.
pub fn works() -> bool {
    // Assembled at run time so that RADO's own program file does not carry the sample.
    let sample = ["AMSI Test ", "Sample: 7e72c3ce-861b-", "4339-8740-0ac1484c1386"].concat();
    scan("rado-selftest", sample.as_bytes()) == Some(true)
}
