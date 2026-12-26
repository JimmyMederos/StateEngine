//! Shared Windows process-query primitives. Callers retain their handles/token buffers;
//! typed adapters add their own operation context without copying native walks.
use se_native_path::windows::sid::{ProcessUser, ProcessUserError};
pub use se_native_path::windows::{acl, allocation};
pub use se_state_files::windows_attributes::{self as attributes, Error};
mod creation;
mod parent;
mod process_query;
pub use creation::creation_order;
pub use parent::parent;
pub use process_query::{Query, check_mapped_executable, maps_executable, query};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    Storage::FileSystem::{FILE_EXECUTE, FILE_SHARE_DELETE, FILE_SHARE_READ, SYNCHRONIZE},
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

type Result<T> = std::result::Result<T, Error>;
fn last(operation: &'static str) -> Error {
    Error {
        operation,
        source: io::Error::last_os_error(),
    }
}
fn invalid(operation: &'static str, reason: &'static str) -> Error {
    Error {
        operation,
        source: io::Error::new(io::ErrorKind::InvalidData, reason),
    }
}
/// # Safety
/// `raw` must be null, `INVALID_HANDLE_VALUE`, or a handle whose sole ownership is
/// transferred to this call: newly created/opened, or an inherited entry the
/// caller sealed.
pub unsafe fn handle(raw: HANDLE, operation: &'static str) -> Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(last(operation));
    }
    // SAFETY: successful native creation/open transfers exactly one new reference.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
/// # Safety
/// `sid` must point to a valid Windows SID whose backing buffer remains alive for this call.
pub unsafe fn sid_text(sid: PSID) -> Result<String> {
    // SAFETY: callers retain the native token or descriptor that owns this SID.
    unsafe { se_native_path::windows::sid::text(sid) }.map_err(|source| Error {
        operation: "encode native SID",
        source,
    })
}
/// # Safety
/// `process` must be a valid query-capable Windows process handle (or current-process pseudo handle).
pub unsafe fn process_sid(process: HANDLE) -> Result<String> {
    // SAFETY: this function's safety contract covers the token query.
    unsafe { ProcessUser::of(process) }
        .map(|user| user.text().to_owned())
        .map_err(user_error)
}
/// This process's own user SID, read from its token once.
pub fn current_sid() -> Result<&'static str> {
    ProcessUser::current()
        .map(ProcessUser::text)
        .map_err(user_error)
}
fn user_error(cause: ProcessUserError) -> Error {
    Error {
        operation: cause.operation,
        source: cause.source,
    }
}
/// # Safety
/// `process` must be a valid query-capable Windows process handle (or current-process pseudo handle).
pub unsafe fn process_start(process: HANDLE) -> Result<u64> {
    // SAFETY: this function's safety contract covers the clock query.
    unsafe { se_native_path::windows::process::creation_filetime(process) }.map_err(|source| {
        Error {
            operation: "read native process start",
            source,
        }
    })
}
pub fn parents() -> Result<BTreeMap<u32, u32>> {
    // SAFETY: CreateToolhelp32Snapshot transfers a newly opened snapshot handle on success.
    let snapshot = unsafe {
        handle(
            CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0),
            "snapshot native ancestry",
        )
    }?;
    // SAFETY: process-entry POD is initialized and its size is set before enumeration.
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: retained snapshot and exact aligned process-entry output.
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return Err(last("read native ancestry snapshot"));
    }
    let mut result = BTreeMap::new();
    loop {
        if result.len() == 65536 {
            return Err(invalid(
                "read native ancestry",
                "process snapshot exceeds 65536 entries",
            ));
        }
        if result
            .insert(entry.th32ProcessID, entry.th32ParentProcessID)
            .is_some()
        {
            return Err(invalid(
                "read native ancestry",
                "duplicate native process ID",
            ));
        }
        // SAFETY: retained snapshot and initialized writable process-entry output.
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } == 0 {
            let cause = io::Error::last_os_error();
            if cause.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(Error {
                    operation: "finish native ancestry snapshot",
                    source: cause,
                });
            }
            break;
        }
    }
    Ok(result)
}

/// # Safety
/// `process` must be a valid query-capable Windows process handle.
pub unsafe fn process_image_path(process: HANDLE) -> Result<PathBuf> {
    let mut image = vec![0u16; 32768];
    let mut length = image.len() as u32;
    // SAFETY: caller guarantees `process` is a valid query-capable handle and `image` is writable.
    if unsafe { QueryFullProcessImageNameW(process, 0, image.as_mut_ptr(), &mut length) } == 0 {
        return Err(last("read IPC peer executable"));
    }
    image.truncate(length as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&image)))
}

/// Open a Windows executable with the read/execute/synchronize rights required
/// for `ProcessImageFileMapping` verification.
pub fn open_executable(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .access_mode(GENERIC_READ | FILE_EXECUTE | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path)
}

/// Open `path` and verify it is mapped as the live `process`'s executable section.
/// Returns `Ok(Some(file))` when mapped, `Ok(None)` when the path does not match
/// the mapped executable, or `Err` on an OS open/query error.
///
/// # Safety
/// `process` must be a valid Windows process handle with `PROCESS_QUERY_INFORMATION`.
pub unsafe fn open_mapped_executable(process: HANDLE, path: &Path) -> Result<Option<File>> {
    let file = open_executable(path).map_err(|source| Error {
        operation: "pin IPC peer executable",
        source,
    })?;
    // SAFETY: caller guarantees `process` is a valid PROCESS_QUERY_INFORMATION handle.
    let mapped = unsafe { check_mapped_executable(process, &file) }.map_err(|status| Error {
        operation: "verify IPC peer executable mapping",
        source: io::Error::from_raw_os_error(status),
    })?;
    Ok(mapped.then_some(file))
}

/// Open a Windows process handle with `PROCESS_QUERY_INFORMATION | SYNCHRONIZE`.
pub fn open_query_process(pid: u32, operation: &'static str) -> Result<OwnedHandle> {
    // SAFETY: query/synchronize-only process pin, no inherited handle or mutation.
    unsafe {
        handle(
            OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, 0, pid),
            operation,
        )
    }
}

/// Returns `Ok(true)` if the process is live, `Ok(false)` if it has exited.
///
/// # Safety
/// `process` must be a valid Windows process handle with `SYNCHRONIZE` rights.
pub unsafe fn process_is_live(process: HANDLE) -> Result<bool> {
    // SAFETY: caller guarantees a retained SYNCHRONIZE handle; zero timeout never blocks.
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_TIMEOUT => Ok(true),
        WAIT_OBJECT_0 => Ok(false),
        _ => Err(last("reobserve IPC peer liveness")),
    }
}
