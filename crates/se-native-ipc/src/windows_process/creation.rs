//! Query a retained process's place in this boot's creation order.
use super::{Result, process_query::query, process_start};
use crate::creation_order::CreationOrder;
use std::mem::size_of;
use windows_sys::Win32::Foundation::HANDLE;

/// # Safety
/// `process` must be a valid query-capable Windows process handle (or current-process pseudo handle).
pub unsafe fn creation_order(process: HANDLE) -> Result<CreationOrder> {
    Ok(CreationOrder {
        // SAFETY: the caller's contract covers this query.
        filetime: unsafe { process_start(process) }?,
        // SAFETY: the caller's contract covers this query.
        sequence: unsafe { sequence(process) },
    })
}

/// None where this Windows release or handle does not report a number.
///
/// # Safety
/// `process` must be a valid query-capable Windows process handle (or current-process pseudo handle).
unsafe fn sequence(process: HANDLE) -> Option<u64> {
    /// `ProcessSequenceNumber`: one ULONGLONG the kernel increments per creation.
    const PROCESS_SEQUENCE_NUMBER: i32 = 92;
    let query = query()?;
    let mut number = 0u64;
    let mut returned = 0;
    // SAFETY: the caller retains the process handle; the output is one aligned
    // u64 of exactly the stated size, with writable length storage.
    let status = unsafe {
        query(
            process,
            PROCESS_SEQUENCE_NUMBER,
            (&raw mut number).cast(),
            size_of::<u64>() as u32,
            &mut returned,
        )
    };
    (status == 0 && returned as usize == size_of::<u64>() && number != 0).then_some(number)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsRawHandle;

    #[test]
    fn the_kernel_numbers_a_child_after_its_creator() -> std::result::Result<(), String> {
        let text = |e: super::super::Error| format!("{}: {}", e.operation, e.source);
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .map_err(|e| e.to_string())?;
        // SAFETY: `child` retains its process handle, even after exit.
        let created = unsafe { creation_order(child.as_raw_handle()) }.map_err(text)?;
        child.wait().map_err(|e| e.to_string())?;
        // SAFETY: `child` still retains its exited process handle.
        let exited = unsafe { creation_order(child.as_raw_handle()) }.map_err(text)?;
        // SAFETY: the current-process pseudo handle is always query-capable.
        let own =
            unsafe { creation_order(windows_sys::Win32::System::Threading::GetCurrentProcess()) }
                .map_err(text)?;
        assert!(own.sequence.is_some(), "no kernel creation number");
        assert!(own.sequence < created.sequence, "{own:?} {created:?}");
        assert!(own.precedes(created) && !created.precedes(own));
        assert_eq!(exited, created);
        Ok(())
    }
}
