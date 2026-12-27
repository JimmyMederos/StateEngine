//! Raw facts of a retained process.
use std::{io, mem::zeroed};
use windows_sys::Win32::{
    Foundation::{FILETIME, HANDLE},
    System::Threading::GetProcessTimes,
};

/// The process creation clock, in 100-nanosecond FILETIME units.
///
/// # Safety
/// `process` must be a valid query-capable Windows process handle (or current-process pseudo handle).
pub unsafe fn creation_filetime(process: HANDLE) -> io::Result<u64> {
    // SAFETY: FILETIME is native POD; all outputs are initialized before use.
    let (mut created, mut exit, mut kernel, mut user): (FILETIME, FILETIME, FILETIME, FILETIME) =
        unsafe { zeroed() };
    // SAFETY: retained process query handle and four aligned writable outputs.
    if unsafe { GetProcessTimes(process, &mut created, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let value = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if value == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native process creation clock is zero",
        ));
    }
    Ok(value)
}
