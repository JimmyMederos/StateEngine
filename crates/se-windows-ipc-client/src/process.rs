//! Owner, birth and kernel-verified image of a retained process.
use crate::{Error, ErrorKind, nt, security::TokenSid};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    mem::zeroed,
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, GENERIC_READ, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Storage::FileSystem::{FILE_EXECUTE, FILE_SHARE_DELETE, FILE_SHARE_READ, SYNCHRONIZE},
    System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, PROCESS_NAME_WIN32,
        QueryFullProcessImageNameW, WaitForSingleObject,
    },
};

type Result<T> = std::result::Result<T, Error>;

/// What was proved about one process while its handle was held.
#[derive(Debug)]
pub(crate) struct ProcessFacts {
    pub(crate) owner_sid: String,
    pub(crate) pid: u32,
    pub(crate) creation_filetime: u64,
    pub(crate) image_path_utf16: Vec<u16>,
    pub(crate) image_file: File,
}

/// Observe `process` (whose ID is `pid`): it must run as the current user,
/// and its image path must name the very file the kernel mapped to start it.
///
/// # Safety
/// `process` must be a valid process handle with query rights, or the current
/// process pseudo handle, retained by the caller for this call.
pub(crate) unsafe fn observe(process: HANDLE, pid: u32) -> Result<ProcessFacts> {
    // SAFETY: the caller retains a query-capable process handle.
    let owner = unsafe { TokenSid::of(process) }?;
    if !owner.same_user(&TokenSid::current()?) {
        return Err(Error::new(
            ErrorKind::SecurityRefusal,
            "the process runs as another user",
        ));
    }
    // SAFETY: the caller retains a query-capable process handle.
    let creation_filetime = unsafe { creation(process) }?;
    // SAFETY: the caller retains a query-capable process handle.
    let image_path_utf16 = unsafe { image_path(process) }?;
    let image_file = OpenOptions::new()
        .read(true)
        .access_mode(GENERIC_READ | FILE_EXECUTE | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(OsString::from_wide(&image_path_utf16))
        .map_err(|e| Error::with_source(ErrorKind::Unreadable, "open process image", e))?;
    // SAFETY: the caller retains a query-capable process handle.
    if !unsafe { nt::maps_image(process, &image_file) }? {
        return Err(Error::new(
            ErrorKind::Changed,
            "the process image path no longer names the file the process started from",
        ));
    }
    Ok(ProcessFacts {
        owner_sid: owner.text()?,
        pid,
        creation_filetime,
        image_path_utf16,
        image_file,
    })
}

/// # Safety
/// `process` must be a valid query-capable process handle retained by the caller.
unsafe fn creation(process: HANDLE) -> Result<u64> {
    const OPERATION: &str = "read process creation time";
    // SAFETY: FILETIME is plain data; every output is written before use.
    let (mut created, mut exited, mut kernel, mut user): (FILETIME, FILETIME, FILETIME, FILETIME) =
        unsafe { zeroed() };
    // SAFETY: retained process handle and four aligned writable outputs.
    if unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(crate::security::last(ErrorKind::Unreadable, OPERATION));
    }
    let value = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if value == 0 {
        return Err(Error::new(ErrorKind::Unreadable, OPERATION));
    }
    Ok(value)
}

/// # Safety
/// `process` must be a valid query-capable process handle retained by the caller.
unsafe fn image_path(process: HANDLE) -> Result<Vec<u16>> {
    let mut image = vec![0u16; 32768];
    let mut length = image.len() as u32;
    // SAFETY: retained process handle, writable buffer and its exact capacity.
    if unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, image.as_mut_ptr(), &mut length)
    } == 0
    {
        return Err(crate::security::last(
            ErrorKind::Unreadable,
            "read process image path",
        ));
    }
    image.truncate(length as usize);
    Ok(image)
}

/// Whether `process` is still running. Only a signalled handle is exit.
///
/// # Safety
/// `process` must be a valid process handle with `SYNCHRONIZE` rights retained
/// by the caller.
pub(crate) unsafe fn is_live(process: HANDLE) -> Result<bool> {
    // SAFETY: retained synchronize-capable handle; a zero timeout never blocks.
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_TIMEOUT => Ok(true),
        WAIT_OBJECT_0 => Ok(false),
        _ => Err(crate::security::last(
            ErrorKind::Unreadable,
            "observe process liveness",
        )),
    }
}

/// This process's owner, birth and kernel-verified executable image.
#[derive(Debug)]
pub struct SelfProcessObservation {
    facts: ProcessFacts,
}

/// Observe the calling process: its owner SID, process ID, exact creation
/// time, image path, and an open handle to the very executable file the
/// kernel mapped to start it.
pub fn observe_self_process() -> Result<SelfProcessObservation> {
    // SAFETY: both calls only return facts about the calling process; the
    // pseudo handle needs no ownership.
    let (process, pid) = unsafe { (GetCurrentProcess(), GetCurrentProcessId()) };
    // SAFETY: the current-process pseudo handle is always valid and query-capable.
    let facts = unsafe { observe(process, pid) }?;
    Ok(SelfProcessObservation { facts })
}

impl SelfProcessObservation {
    /// The owner's SID, in `S-1-...` form.
    pub fn owner_sid(&self) -> &str {
        &self.facts.owner_sid
    }
    /// The process ID.
    pub fn pid(&self) -> u32 {
        self.facts.pid
    }
    /// The exact creation time, in 100-nanosecond FILETIME units.
    pub fn creation_filetime(&self) -> u64 {
        self.facts.creation_filetime
    }
    /// The full image path in UTF-16, without a terminating NUL.
    pub fn image_path_utf16(&self) -> &[u16] {
        &self.facts.image_path_utf16
    }
    /// The open executable file the kernel mapped to start this process.
    pub fn image_file(&self) -> &File {
        &self.facts.image_file
    }
    /// Take the open, mapping-verified executable file.
    pub fn into_image_file(self) -> File {
        self.facts.image_file
    }
}
