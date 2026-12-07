//! Aligned token buffers and LocalFree-owned descriptor/SID allocations stay
//! alive for every native call that borrows them. Handles are never inherited.
use super::*;
use crate::windows_process::allocation::Allocation;
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    System::Threading::*,
};

/// # Safety
/// `sid` must point to a valid Windows SID whose backing buffer remains alive for this call.
unsafe fn sid_text(sid: PSID) -> IpcNativeResult<String> {
    // SAFETY: this function's safety contract guarantees `sid`'s precondition.
    unsafe { crate::windows_process::sid_text(sid) }.map_err(|e| error(e.operation, e.source))
}
pub(super) fn current_sid() -> IpcNativeResult<String> {
    // SAFETY: GetCurrentProcess returns the documented borrowed pseudo handle, not an owned allocation.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the current-process pseudo handle is the documented query-capable handle.
    unsafe { process_sid(process) }
}
/// # Safety
/// `process` must be a valid query-capable process handle (or the current-process pseudo
/// handle), retained by the caller for this call.
pub(super) unsafe fn process_sid(process: HANDLE) -> IpcNativeResult<String> {
    // SAFETY: this function's safety contract guarantees `process`'s precondition.
    unsafe { crate::windows_process::process_sid(process) }
        .map_err(|e| error(e.operation, e.source))
}
pub(super) fn descriptor() -> IpcNativeResult<Allocation> {
    let sid = current_sid()?;
    let text = format!("O:{sid}D:P(A;;GA;;;{sid})");
    let wide: Vec<u16> = OsStr::new(&text).encode_wide().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    // SAFETY: retained NUL-terminated SDDL, exact revision and writable LocalFree-owned descriptor output.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut raw,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(last("create owner-only IPC descriptor"));
    }
    // SAFETY: the native API returned a unique LocalFree allocation.
    Ok(unsafe { Allocation::from_raw(raw) })
}
pub(super) fn verify(handle: HANDLE) -> IpcNativeResult<()> {
    // SAFETY: the caller retains the native handle throughout this query.
    let descriptor = unsafe {
        crate::windows_process::acl::SecurityDescriptor::query(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        )
    }
    .map_err(|e| error("read IPC pipe protection", e))?;
    let current = current_sid()?;
    let control = descriptor
        .control()
        .map_err(|e| error("read IPC DACL control", e))?;
    let owner_matches = if descriptor.owner.is_null() {
        false
    } else {
        // SAFETY: the queried descriptor owns this SID buffer for the duration of the call.
        unsafe { sid_text(descriptor.owner) }? == current
    };
    if !owner_matches || control & SE_DACL_PROTECTED == 0 {
        return Err(refuse(
            IpcNativeErrorCode::UnsafeEndpoint,
            "protected current-user IPC DACL required",
        ));
    }
    let dacl = descriptor.dacl().ok_or_else(|| {
        refuse(
            IpcNativeErrorCode::UnsafeEndpoint,
            "protected current-user IPC DACL required",
        )
    })?;
    if dacl.is_empty() {
        return Err(refuse(
            IpcNativeErrorCode::UnsafeEndpoint,
            "IPC DACL has no owner grant",
        ));
    }
    for index in 0..dacl.len() {
        let entry = dacl
            .ace(index)
            .map_err(|e| error("read IPC protection ACE", e))?;
        let ace = entry
            .allowed()
            .filter(|_| u32::from(entry.header().AceFlags) & INHERITED_ACE == 0)
            .ok_or_else(|| {
                refuse(
                    IpcNativeErrorCode::UnsafeEndpoint,
                    "unexpected IPC protection ACE",
                )
            })?;
        // SAFETY: `ace.sid()` is a whole SID inside the queried descriptor,
        // which outlives the call.
        let entry_matches = unsafe { sid_text(ace.sid()) }? == current;
        if !entry_matches {
            return Err(refuse(
                IpcNativeErrorCode::UnsafeEndpoint,
                "IPC DACL grants another user access",
            ));
        }
    }
    Ok(())
}

/// Diagnostic only; a named owner read grants no pipe/client authority. ACLs
/// can refuse READ_CONTROL, in which case the caller retains that exact cause.
pub(super) fn named_owner(name: &[u16]) -> IpcNativeResult<String> {
    // SAFETY: the pipe-name adapter passes its NUL-terminated UTF-16 buffer.
    let descriptor = unsafe { crate::windows_process::acl::SecurityDescriptor::named_owner(name) }
        .map_err(|e| error("read existing pipe owner SID", e))?;
    // SAFETY: the queried descriptor owns this SID buffer for the duration of the call.
    unsafe { sid_text(descriptor.owner) }
}
