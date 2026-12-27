//! Owner and DACL policy for private state objects and owner-only pipes. Every
//! SID and ACE pointer comes from a retained aligned token buffer or a
//! LocalFree-owned descriptor, never from caller bytes.
use crate::{Error, ErrorKind};
use std::{
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::OnceLock,
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, HANDLE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, Authorization::*, CONTAINER_INHERIT_ACE,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        GetTokenInformation, INHERIT_ONLY_ACE, INHERITED_ACE, IsValidAcl, IsValidSid,
        OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    System::{SystemServices::ACCESS_ALLOWED_ACE_TYPE, Threading::OpenProcessToken},
};

type Result<T> = std::result::Result<T, Error>;

pub(crate) fn last(kind: ErrorKind, operation: &'static str) -> Error {
    Error::with_source(kind, operation, io::Error::last_os_error())
}

pub(crate) fn refuse(operation: &'static str, reason: &'static str) -> Error {
    Error::with_source(
        ErrorKind::SecurityRefusal,
        operation,
        io::Error::new(io::ErrorKind::PermissionDenied, reason),
    )
}

/// One uniquely owned LocalFree-family allocation, or null.
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this exact allocation was transferred by a LocalFree-family API.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// The user SID of a process token, in an aligned buffer that owns it.
pub(crate) struct TokenSid {
    storage: Vec<usize>,
}
impl TokenSid {
    /// # Safety
    /// `process` must be a valid query-capable process handle, or the current
    /// process pseudo handle, retained by the caller for this call.
    pub(crate) unsafe fn of(process: HANDLE) -> Result<Self> {
        const READ: &str = "read process owner";
        let mut raw = ptr::null_mut();
        // SAFETY: caller retains the process handle; writable owned-token output.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
            return Err(last(ErrorKind::Unreadable, "open process owner token"));
        }
        // SAFETY: OpenProcessToken transferred sole ownership of `raw` on success.
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut bytes = 0;
        // SAFETY: documented sizing call with a null buffer and writable length output.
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
            return Err(Error::new(ErrorKind::Unreadable, READ));
        }
        let capacity = bytes;
        let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        // SAFETY: retained token and aligned buffer of the exact queried capacity.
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
            return Err(last(ErrorKind::Unreadable, READ));
        }
        if bytes < size_of::<TOKEN_USER>() as u32 || bytes > capacity {
            return Err(Error::new(ErrorKind::Unreadable, READ));
        }
        let sid = Self { storage };
        // SAFETY: the SID lies inside `sid.storage`, retained for this check.
        if unsafe { IsValidSid(sid.sid()) } == 0 {
            return Err(Error::new(ErrorKind::Unreadable, READ));
        }
        Ok(sid)
    }

    /// This process's own user, which Windows fixes when the process starts.
    /// One successful read serves the process lifetime; a failure is not cached.
    pub(crate) fn current() -> Result<&'static Self> {
        static CURRENT: OnceLock<TokenSid> = OnceLock::new();
        if let Some(user) = CURRENT.get() {
            return Ok(user);
        }
        // SAFETY: the current-process pseudo handle is always query-capable.
        let user = unsafe { Self::of(windows_sys::Win32::System::Threading::GetCurrentProcess()) }?;
        Ok(CURRENT.get_or_init(|| user))
    }

    fn sid(&self) -> PSID {
        // SAFETY: the aligned successful TOKEN_USER output is retained by `self`.
        unsafe { (*self.storage.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn equals(&self, other: PSID) -> bool {
        // SAFETY: both SIDs are retained by their owners for this comparison.
        !other.is_null() && unsafe { EqualSid(self.sid(), other) } != 0
    }

    pub(crate) fn same_user(&self, other: &Self) -> bool {
        self.equals(other.sid())
    }

    pub(crate) fn text(&self) -> Result<String> {
        // SAFETY: `self` retains the buffer that owns this valid SID.
        unsafe { sid_text(self.sid()) }
    }
}

/// # Safety
/// `sid` must be a valid SID inside a buffer the caller retains for this call.
unsafe fn sid_text(sid: PSID) -> Result<String> {
    const ENCODE: &str = "encode SID";
    let mut raw = ptr::null_mut();
    // SAFETY: caller retains the valid SID; writable LocalFree-owned output.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        return Err(last(ErrorKind::Unreadable, ENCODE));
    }
    let _owned = Local(raw.cast());
    let mut length = 0;
    // SAFETY: the conversion supplied a terminated string, retained by `_owned`.
    while length < 256 && unsafe { *raw.add(length) } != 0 {
        length += 1;
    }
    if length == 256 {
        return Err(Error::new(ErrorKind::Unreadable, ENCODE));
    }
    // SAFETY: the measured extent lies inside the retained allocation.
    String::from_utf16(unsafe { std::slice::from_raw_parts(raw, length) })
        .map_err(|_| Error::new(ErrorKind::Unreadable, ENCODE))
}

/// The local system account SID (S-1-5-18).
fn system_sid() -> Result<Vec<usize>> {
    well_known(windows_sys::Win32::Security::WinLocalSystemSid)
}

fn well_known(kind: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> Result<Vec<usize>> {
    use windows_sys::Win32::Security::CreateWellKnownSid;
    const MAX_SID_BYTES: usize = 68;
    let mut storage = vec![0usize; MAX_SID_BYTES.div_ceil(size_of::<usize>())];
    let mut bytes = (storage.len() * size_of::<usize>()) as u32;
    // SAFETY: writable aligned buffer of the stated size; no domain SID needed.
    if unsafe {
        CreateWellKnownSid(
            kind,
            ptr::null_mut(),
            storage.as_mut_ptr().cast(),
            &mut bytes,
        )
    } == 0
    {
        return Err(last(ErrorKind::Unreadable, "construct well-known SID"));
    }
    Ok(storage)
}

/// The owner and DACL of one retained object.
struct Descriptor {
    _allocation: Local,
    owner: PSID,
    /// Null when the object has no valid DACL.
    dacl: *mut ACL,
    protected: bool,
}
impl Descriptor {
    fn query(handle: HANDLE, operation: &'static str) -> Result<Self> {
        let (mut owner, mut dacl, mut raw) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        // SAFETY: the caller retains `handle`; all outputs start null and the
        // descriptor they point into is LocalFree-owned below.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut raw,
            )
        };
        let allocation = Local(raw);
        if status != ERROR_SUCCESS {
            return Err(Error::with_source(
                ErrorKind::Unreadable,
                operation,
                io::Error::from_raw_os_error(status as i32),
            ));
        }
        let (mut control, mut revision) = (0, 0);
        // SAFETY: the successful descriptor is retained by `allocation`.
        if unsafe { GetSecurityDescriptorControl(allocation.0, &mut control, &mut revision) } == 0 {
            return Err(last(ErrorKind::Unreadable, operation));
        }
        // SAFETY: a non-null DACL lies inside the retained descriptor.
        let valid = !dacl.is_null() && unsafe { IsValidAcl(dacl) } != 0;
        Ok(Self {
            _allocation: allocation,
            owner,
            dacl: if valid { dacl } else { ptr::null_mut() },
            protected: control & SE_DACL_PROTECTED != 0,
        })
    }

    /// Each ACE as (flags, access mask, principal), refusing any that is not a
    /// plain allow.
    fn allowed(&self, operation: &'static str) -> Result<Vec<(u32, u32, PSID)>> {
        let acl = self.dacl;
        if acl.is_null() {
            return Err(refuse(operation, "a valid DACL is required"));
        }
        // SAFETY: the validated ACL is retained by this descriptor.
        let count = unsafe { (*acl).AceCount };
        let mut entries = Vec::with_capacity(usize::from(count));
        for index in 0..count {
            let mut raw = ptr::null_mut();
            // SAFETY: retained valid ACL, checked index and writable ACE output.
            if unsafe { GetAce(acl, u32::from(index), &mut raw) } == 0 {
                return Err(last(ErrorKind::Unreadable, operation));
            }
            // SAFETY: a successful GetAce supplies a header inside the retained ACL.
            let header = unsafe { &*raw.cast::<ACE_HEADER>() };
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
                return Err(refuse(operation, "only allow ACEs are accepted"));
            }
            let principal = embedded_sid(raw, usize::from(header.AceSize))
                .ok_or_else(|| refuse(operation, "an ACE is too short for its SID"))?;
            // SAFETY: the whole SID lies inside this retained ACE (checked above).
            if unsafe { IsValidSid(principal) } == 0 {
                return Err(refuse(operation, "an ACE names an invalid SID"));
            }
            // SAFETY: the ACE holds its mask before the SID (checked above).
            let mask = unsafe { (*raw.cast::<ACCESS_ALLOWED_ACE>()).Mask };
            entries.push((u32::from(header.AceFlags), mask, principal));
        }
        Ok(entries)
    }
}

/// The SID inside an allow ACE of `size` bytes at `ace`, only when its fixed
/// header and every sub-authority it declares lie within the ACE.
fn embedded_sid(ace: *mut c_void, size: usize) -> Option<PSID> {
    const SID_HEADER: usize = 8;
    const MAX_SUB_AUTHORITIES: u8 = 15;
    let offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    if size < offset + SID_HEADER {
        return None;
    }
    // SAFETY: the SID header lies inside the ACE (checked above), which a
    // successful GetAce placed inside the retained ACL.
    let sub_authorities = unsafe { *ace.cast::<u8>().add(offset + 1) };
    let length = SID_HEADER + 4 * usize::from(sub_authorities);
    if sub_authorities > MAX_SUB_AUTHORITIES || offset + length > size {
        return None;
    }
    // SAFETY: the offset is inside the ACE (checked above).
    Some(unsafe { ace.cast::<u8>().add(offset) }.cast())
}

/// A private state object: owned by the current user and granting access to
/// no one else but the local system account. A directory needs a protected
/// DACL with no inherited entry; a file may instead inherit every ACE from its
/// protected parent. Unlike the runtime, which also writes these objects, a
/// reader does not require full-control or inheritable grants: fewer grants
/// only narrow who has access.
pub(crate) fn verify_private(
    handle: HANDLE,
    inherits: bool,
    operation: &'static str,
) -> Result<()> {
    let user = TokenSid::current()?;
    let system = system_sid()?;
    let descriptor = Descriptor::query(handle, operation)?;
    if !user.equals(descriptor.owner) {
        return Err(refuse(operation, "the owner is not the current user"));
    }
    let protected = descriptor.protected;
    if !protected && !inherits {
        return Err(refuse(operation, "a protected DACL is required"));
    }
    let flags = INHERITED_ACE | OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    for (ace_flags, _, principal) in descriptor.allowed(operation)? {
        let inherited = ace_flags & INHERITED_ACE != 0;
        if ace_flags & !flags != 0 || (!protected && !inherited) || (inherited && !inherits) {
            return Err(refuse(operation, "an ACE has unexpected inheritance"));
        }
        // SAFETY: the system SID buffer is retained for this comparison.
        let is_system = unsafe { EqualSid(principal, system.as_ptr().cast_mut().cast()) } != 0;
        if !user.equals(principal) && !is_system {
            return Err(refuse(
                operation,
                "the DACL grants access to another principal",
            ));
        }
    }
    Ok(())
}

/// An owner-only pipe: owned by the current user, with a protected DACL whose
/// every explicit ACE grants the current user alone. The local system account
/// is never accepted here, as a grant or as the caller.
pub(crate) fn verify_owner_only_pipe(handle: HANDLE) -> Result<()> {
    const OPERATION: &str = "verify pipe protection";
    let user = TokenSid::current()?;
    let system = system_sid()?;
    // The local system account never shares an owner-only pipe, even when the
    // caller itself runs as that account.
    if user.equals(system.as_ptr().cast_mut().cast()) {
        return Err(refuse(
            OPERATION,
            "an owner-only pipe cannot be verified from the local system account; run the client under the same non-system user account as the server",
        ));
    }
    let descriptor = Descriptor::query(handle, OPERATION)?;
    if !user.equals(descriptor.owner) || !descriptor.protected {
        return Err(refuse(
            OPERATION,
            "a protected current-user pipe DACL is required",
        ));
    }
    let entries = descriptor.allowed(OPERATION)?;
    if entries.is_empty() {
        return Err(refuse(OPERATION, "the pipe DACL has no owner grant"));
    }
    for (flags, _, principal) in entries {
        // SAFETY: the system SID buffer is retained for this comparison.
        let is_system = unsafe { EqualSid(principal, system.as_ptr().cast_mut().cast()) } != 0;
        if flags & INHERITED_ACE != 0 || is_system || !user.equals(principal) {
            return Err(refuse(
                OPERATION,
                "the pipe DACL grants access to another principal",
            ));
        }
    }
    Ok(())
}

/// The principals trusted with a linked ancestor: the current user, the local
/// system account and the Administrators group.
struct Trusted {
    user: &'static TokenSid,
    others: [Vec<usize>; 2],
}
impl Trusted {
    fn new() -> Result<Self> {
        Ok(Self {
            user: TokenSid::current()?,
            others: [
                system_sid()?,
                well_known(windows_sys::Win32::Security::WinBuiltinAdministratorsSid)?,
            ],
        })
    }

    fn contains(&self, principal: PSID) -> bool {
        // SAFETY: each well-known SID buffer is retained for its comparison,
        // and `principal` by the descriptor it came from.
        self.user.equals(principal)
            || self.others.iter().any(|sid| unsafe {
                !principal.is_null() && EqualSid(principal, sid.as_ptr().cast_mut().cast()) != 0
            })
    }
}

/// An ancestor that is a link or junction may be followed only when the
/// current user, the local system account or the Administrators group owns
/// it. This is also checked on what the link resolves to.
pub(crate) fn verify_trusted_ancestor(handle: HANDLE) -> Result<()> {
    const OPERATION: &str = "verify linked ancestor directory";
    let trusted = Trusted::new()?;
    verify_trusted_owner(handle, &trusted, OPERATION).map(drop)
}

/// A link or junction ancestor itself: trusted as an ancestor, and with no
/// grant that would let any other principal rewrite its target in place,
/// replace it, or change its owner or DACL. A grant that applies only to
/// children is not a grant on the link.
pub(crate) fn verify_trusted_link(handle: HANDLE) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{GENERIC_ALL, GENERIC_WRITE},
        Storage::FileSystem::{
            DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
            FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
        },
        System::SystemServices::MAXIMUM_ALLOWED,
    };
    const OPERATION: &str = "verify linked ancestor link";
    const MODIFY: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | FILE_DELETE_CHILD
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL
        | MAXIMUM_ALLOWED;
    let trusted = Trusted::new()?;
    let descriptor = verify_trusted_owner(handle, &trusted, OPERATION)?;
    for (flags, mask, principal) in descriptor.allowed(OPERATION)? {
        if flags & INHERIT_ONLY_ACE == 0 && mask & MODIFY != 0 && !trusted.contains(principal) {
            return Err(refuse(
                OPERATION,
                "another account may change a linked ancestor directory; give the StateEngine home path without the link, or remove other accounts' write access to the link",
            ));
        }
    }
    Ok(())
}

fn verify_trusted_owner(
    handle: HANDLE,
    trusted: &Trusted,
    operation: &'static str,
) -> Result<Descriptor> {
    let descriptor = Descriptor::query(handle, operation)?;
    if !trusted.contains(descriptor.owner) {
        return Err(refuse(
            operation,
            "a linked ancestor directory is owned by another account; give the StateEngine home path without the link, or have your account, the local system account or Administrators own the link and its target",
        ));
    }
    Ok(descriptor)
}
