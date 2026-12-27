//! Raw conversion of a retained native SID to text, and process user SIDs.
use super::allocation::Allocation;
use std::{
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::OnceLock,
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, IsValidSid, PSID, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// A failed process-user read and the native step that failed.
#[derive(Debug)]
pub struct ProcessUserError {
    pub operation: &'static str,
    pub source: io::Error,
}
fn failed(operation: &'static str, source: io::Error) -> ProcessUserError {
    ProcessUserError { operation, source }
}

/// The user SID of a process token, inside the aligned buffer that owns it.
pub struct ProcessUser {
    storage: Vec<usize>,
    text: String,
}
impl ProcessUser {
    /// This process's own user. Windows fixes a process token's user when the
    /// process starts, so one successful read serves the process lifetime; a
    /// failed read is returned and never cached.
    pub fn current() -> Result<&'static Self, ProcessUserError> {
        static CURRENT: OnceLock<ProcessUser> = OnceLock::new();
        if let Some(user) = CURRENT.get() {
            return Ok(user);
        }
        // SAFETY: the current-process pseudo handle is always valid and query-capable.
        let user = unsafe { Self::of(GetCurrentProcess()) }?;
        Ok(CURRENT.get_or_init(|| user))
    }

    /// # Safety
    /// `process` must be a valid query-capable Windows process handle (or current-process pseudo handle).
    pub unsafe fn of(process: HANDLE) -> Result<Self, ProcessUserError> {
        const READ: &str = "read native process owner";
        let invalid =
            |reason: &'static str| failed(READ, io::Error::new(io::ErrorKind::InvalidData, reason));
        let mut raw = ptr::null_mut();
        // SAFETY: retained query-capable process and writable owned-token output.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
            let cause = io::Error::last_os_error();
            return Err(failed("open native process owner token", cause));
        }
        // SAFETY: OpenProcessToken transferred sole ownership of `raw` on success.
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut bytes = 0;
        // SAFETY: documented sizing call with null buffer and writable length output.
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                ptr::null_mut(),
                0,
                &mut bytes,
            );
        }
        if bytes < size_of::<TOKEN_USER>() as u32 || bytes > 65536 {
            return Err(invalid("native token-user size exceeds bounds"));
        }
        let capacity = bytes;
        let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        // SAFETY: retained token and aligned initialized buffer of the exact queried capacity.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                storage.as_mut_ptr().cast(),
                capacity,
                &mut bytes,
            )
        } == 0
        {
            return Err(failed(READ, io::Error::last_os_error()));
        }
        if bytes < size_of::<TOKEN_USER>() as u32 || bytes > capacity {
            return Err(invalid("native token-user size changed"));
        }
        let mut user = Self {
            storage,
            text: String::new(),
        };
        // SAFETY: `user` retains the successful TOKEN_USER output that owns this SID.
        user.text =
            unsafe { text(user.sid()) }.map_err(|source| failed("encode native SID", source))?;
        Ok(user)
    }

    /// The SID, valid while `self` is retained.
    pub fn sid(&self) -> PSID {
        // SAFETY: `of` proved an aligned successful TOKEN_USER output, retained
        // and never written again; its embedded SID lies inside that buffer.
        unsafe { (*self.storage.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The SID in `S-1-...` form.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// # Safety
/// A non-null SID must point into a retained native token or security descriptor.
pub unsafe fn text(sid: PSID) -> io::Result<String> {
    // SAFETY: callers retain the successful native token/security buffer containing this SID.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid native SID",
        ));
    }
    let mut raw = ptr::null_mut();
    // SAFETY: validated retained SID and writable LocalFree-owned output.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the native API returned a unique LocalFree allocation.
    let _text = unsafe { Allocation::from_raw(raw.cast()) };
    let mut length = 0;
    // SAFETY: successful native conversion supplies a terminated SID string;
    // the allocation remains retained for this bounded scan and copy.
    while length < 256 && unsafe { *raw.add(length) } != 0 {
        length += 1;
    }
    if length == 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native SID text exceeds 256 units",
        ));
    }
    // SAFETY: measured extent belongs to the retained native allocation.
    String::from_utf16(unsafe { std::slice::from_raw_parts(raw, length) }).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "native SID text is invalid UTF-16",
        )
    })
}
