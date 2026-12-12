//! Current-user protected DACL creation and handle-based readback. All native
//! SID/ACE pointers come from retained aligned GetTokenInformation or
//! LocalFree-owned GetSecurityInfo buffers, never caller-supplied bytes.
use super::super::{Result, io_error, unsafe_path};
use super::last;
use se_native_path::windows::allocation::Allocation;
use std::{
    ffi::OsStr,
    fs::File,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Security::{Authorization::*, *},
    System::{
        SystemServices::{ACCESS_DENIED_ACE_TYPE, SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY},
        Threading::*,
    },
};

mod permission_repair;

struct User {
    storage: Vec<usize>,
    token: OwnedHandle,
}
impl User {
    fn current(path: &Path) -> Result<Self> {
        let mut raw = ptr::null_mut();
        // SAFETY: native current-process pseudo handle and writable token output.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
            return Err(last("read current user token", path));
        }
        // SAFETY: OpenProcessToken returned unique ownership of a valid handle.
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut length = 0;
        // SAFETY: documented sizing call uses a null buffer and writable size output.
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                ptr::null_mut(),
                0,
                &mut length,
            );
        }
        if length < size_of::<TOKEN_USER>() as u32 {
            return Err(last("size token user", path));
        }
        let mut user = Self {
            storage: vec![0; (length as usize).div_ceil(size_of::<usize>())],
            token,
        };
        // SAFETY: aligned owned buffer has exactly the capacity reported by the token API.
        if unsafe {
            GetTokenInformation(
                user.token.as_raw_handle(),
                TokenUser,
                user.storage.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        } == 0
        {
            return Err(last("read token user", path));
        }
        Ok(user)
    }
    fn sid(&self) -> PSID {
        // SAFETY: aligned successful TOKEN_USER buffer; its embedded SID remains
        // inside the heap allocation retained by this User through the native call.
        unsafe { (&*self.storage.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
    fn text(&self, path: &Path) -> Result<String> {
        // SAFETY: `self` retains the aligned TOKEN_USER buffer owning this SID.
        unsafe { se_native_path::windows::sid::text(self.sid()) }
            .map_err(|e| io_error("encode native SID", path, e))
    }
    fn enabled_group(&self, group: PSID, path: &Path) -> Result<bool> {
        let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
        let mut length = 0;
        // SAFETY: retained process token and documented null-buffer sizing call.
        unsafe {
            GetTokenInformation(
                self.token.as_raw_handle(),
                TokenGroups,
                ptr::null_mut(),
                0,
                &mut length,
            );
        }
        if (length as usize) < offset {
            return Err(last("size process token groups", path));
        }
        let mut storage = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
        let capacity = length;
        // SAFETY: aligned retained buffer has the capacity reported by the token API.
        if unsafe {
            GetTokenInformation(
                self.token.as_raw_handle(),
                TokenGroups,
                storage.as_mut_ptr().cast(),
                capacity,
                &mut length,
            )
        } == 0
        {
            return Err(last("read process token groups", path));
        }
        if length > capacity || (length as usize) < offset {
            return Err(unsafe_path("incomplete native process token groups", path));
        }
        // SAFETY: successful native output contains the TOKEN_GROUPS header.
        let count = unsafe { (*storage.as_ptr().cast::<TOKEN_GROUPS>()).GroupCount } as usize;
        let end = count
            .checked_mul(size_of::<SID_AND_ATTRIBUTES>())
            .and_then(|bytes| offset.checked_add(bytes));
        if end.is_none_or(|end| end > length as usize) {
            return Err(unsafe_path(
                "process token group array exceeds native output",
                path,
            ));
        }
        // SAFETY: checked native array extent and alignment; storage retains every SID.
        let groups = unsafe {
            std::slice::from_raw_parts(
                storage
                    .as_ptr()
                    .cast::<u8>()
                    .add(offset)
                    .cast::<SID_AND_ATTRIBUTES>(),
                count,
            )
        };
        Ok(groups.iter().any(|entry| {
            entry.Attributes & SE_GROUP_ENABLED as u32 != 0
                && entry.Attributes & SE_GROUP_USE_FOR_DENY_ONLY as u32 == 0
                && equal(entry.Sid, group)
        }))
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::state_files) enum Layout {
    State,
    UserPrivate,
}
pub(super) fn descriptor(path: &Path, directory: bool) -> Result<Allocation> {
    descriptor_for(path, directory, Layout::State)
}
pub(in crate::state_files) fn descriptor_for(
    path: &Path,
    directory: bool,
    layout: Layout,
) -> Result<Allocation> {
    let sid = User::current(path)?.text(path)?;
    let flags = if directory { "OICI" } else { "" };
    let system = if layout == Layout::State {
        format!("(A;{flags};FA;;;SY)")
    } else {
        String::new()
    };
    let sddl = format!("O:{sid}D:P{system}(A;{flags};FA;;;{sid})");
    descriptor_from_sddl(&sddl, path)
}

pub(super) fn descriptor_from_sddl(sddl: &str, path: &Path) -> Result<Allocation> {
    let data: Vec<_> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    // SAFETY: owned terminated SDDL input and writable LocalFree-owned output.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            data.as_ptr(),
            SDDL_REVISION_1,
            &mut raw,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(last("create protected owner DACL", path));
    }
    // SAFETY: the native API returned a unique LocalFree allocation.
    Ok(unsafe { Allocation::from_raw(raw) })
}
pub(in crate::state_files) fn current_owner_sid(path: &Path) -> Result<String> {
    User::current(path)?.text(path)
}

pub(in crate::state_files) fn tighten_owner_only(
    file: &File,
    path: &Path,
    directory: bool,
) -> Result<()> {
    permission_repair::require_existing_access(file, path, directory)?;
    let descriptor = descriptor(path, directory)?;
    set_protected_dacl(file, path, descriptor, "tighten pinned DACL")
}

/// Finish the fixed descriptor on a verified newly published private file.
/// The caller retains its identity/content/owner-checked WRITE_DAC handle;
/// this does not acquire or repair an incumbent or a profile directory.
pub(in crate::state_files) fn finish_private_replacement(file: &File, path: &Path) -> Result<()> {
    let descriptor = descriptor_for(path, false, Layout::UserPrivate)?;
    set_protected_dacl(file, path, descriptor, "finish private replacement DACL")
}

/// Strictly verify the pinned handle is owned by the exact current user SID
/// (never foreign accounts, SYSTEM, or Administrators).
pub(in crate::state_files) fn is_exact_current_user_owner(
    file: &File,
    path: &Path,
) -> Result<bool> {
    let user = User::current(path)?;
    let descriptor = security(file, path, false)?;
    Ok(equal(descriptor.owner, user.sid()))
}

/// Apply the protected directory DACL to an already-verified empty, non-reparse,
/// current-user-owned pre-created `--home` directory handle.
pub(in crate::state_files) fn apply_empty_home_dacl(
    file: &File,
    path: &Path,
    layout: Layout,
) -> Result<()> {
    let descriptor = descriptor_for(path, true, layout)?;
    set_protected_dacl(
        file,
        path,
        descriptor,
        "protect empty pre-created state directory",
    )
}

fn set_protected_dacl(
    file: &File,
    path: &Path,
    descriptor: Allocation,
    operation: &'static str,
) -> Result<()> {
    // SAFETY: retained WRITE_DAC handle and native self-relative descriptor.
    // NtSetSecurityObject changes this one pinned object; unlike SetSecurityInfo
    // it does not run Win32's recursive propagation of inheritable directory ACEs.
    let status = unsafe {
        windows_sys::Wdk::Storage::FileSystem::NtSetSecurityObject(
            file.as_raw_handle(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.as_ptr(),
        )
    };
    if status < 0 {
        // SAFETY: pure conversion of the native status returned above.
        let code = unsafe { windows_sys::Win32::Foundation::RtlNtStatusToDosError(status) };
        return Err(io_error(
            operation,
            path,
            std::io::Error::from_raw_os_error(code as i32),
        ));
    }
    Ok(())
}
fn sid(text: &str, path: &Path) -> Result<Allocation> {
    let text: Vec<_> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    // SAFETY: terminated constant SID text; the returned SID is LocalFree-owned.
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut raw) } == 0 {
        return Err(last("construct native SID", path));
    }
    // SAFETY: the native API returned a unique LocalFree allocation.
    Ok(unsafe { Allocation::from_raw(raw) })
}
fn equal(left: PSID, right: PSID) -> bool {
    // SAFETY: callers supply retained native descriptor/token/allocated SID pointers.
    !left.is_null() && !right.is_null() && unsafe { EqualSid(left, right) } != 0
}
fn security(
    file: &File,
    path: &Path,
    dacl: bool,
) -> Result<se_native_path::windows::acl::SecurityDescriptor> {
    // SAFETY: the caller retains the native handle throughout this query.
    unsafe {
        se_native_path::windows::acl::SecurityDescriptor::query(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | if dacl { DACL_SECURITY_INFORMATION } else { 0 },
        )
    }
    .map_err(|e| io_error("read file security", path, e))
}
pub(super) fn verify_system_ancestor(file: &File, path: &Path) -> Result<()> {
    verify_ancestor(file, path, true)
}

pub(super) fn verify_resolved_ancestor_owner(file: &File, path: &Path) -> Result<()> {
    verify_ancestor(file, path, false)
}

fn verify_ancestor(file: &File, path: &Path, reparse_point: bool) -> Result<()> {
    let user = User::current(path)?;
    let descriptor = security(file, path, reparse_point)?;
    let owner = descriptor.owner;
    let system = sid("S-1-5-18", path)?;
    let administrators = sid("S-1-5-32-544", path)?;
    if !equal(owner, user.sid())
        && !equal(owner, system.as_ptr())
        && !equal(owner, administrators.as_ptr())
    {
        return Err(unsafe_path(
            "reparse ancestor owner must be user or system administrator",
            path,
        ));
    }
    if reparse_point {
        let trusted = [user.sid(), system.as_ptr(), administrators.as_ptr()];
        verify_writer_aces(&descriptor, path, &trusted)?;
    }
    Ok(())
}
pub(in crate::state_files) fn verify_owner(file: &File, path: &Path) -> Result<()> {
    let user = User::current(path)?;
    let descriptor = security(file, path, false)?;
    let owner = descriptor.owner;
    if equal(owner, user.sid()) {
        return Ok(());
    }
    // Elevated applications can create files owned by Administrators. Membership
    // must be enabled in this process token; filtered/deny-only membership grants
    // no ownership authority. Other groups and SYSTEM never qualify here.
    let administrators = sid("S-1-5-32-544", path)?;
    if equal(owner, administrators.as_ptr()) && user.enabled_group(administrators.as_ptr(), path)? {
        return Ok(());
    }
    Err(unsafe_path(
        "file owner is not current user or enabled Administrators; have a Windows administrator assign ownership to your account, then retry",
        path,
    ))
}
pub(crate) fn verify(
    file: &File,
    path: &Path,
    inherited_from_protected_parent: bool,
) -> Result<()> {
    verify_for(file, path, inherited_from_protected_parent, Layout::State)
}
pub(in crate::state_files) fn verify_for(
    file: &File,
    path: &Path,
    inherited_from_protected_parent: bool,
    layout: Layout,
) -> Result<()> {
    let user = User::current(path)?;
    let descriptor = security(file, path, true)?;
    let control = descriptor
        .control()
        .map_err(|e| io_error("read DACL control", path, e))?;
    if !equal(descriptor.owner, user.sid()) {
        return Err(unsafe_path("owner-only valid DACL required", path));
    }
    let dacl = descriptor
        .dacl()
        .ok_or_else(|| unsafe_path("owner-only valid DACL required", path))?;
    let protected = control & SE_DACL_PROTECTED != 0;
    if !protected && !inherited_from_protected_parent {
        return Err(unsafe_path("protected directory DACL required", path));
    }
    let system = sid("S-1-5-18", path)?;
    let count = dacl.len();
    let mut has_user = false;
    let mut has_system = false;
    for index in 0..count {
        let entry = dacl
            .ace(index)
            .map_err(|e| io_error("read protection ACE", path, e))?;
        let header = entry.header();
        let inherited = u32::from(header.AceFlags) & INHERITED_ACE != 0;
        let allowed_flags = INHERITED_ACE | OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        if u32::from(header.AceFlags) & !allowed_flags != 0
            || (!protected && !inherited)
            || (inherited && !inherited_from_protected_parent)
        {
            return Err(unsafe_path("unexpected protection ACE", path));
        }
        let ace = entry
            .allowed()
            .ok_or_else(|| unsafe_path("unexpected protection ACE", path))?;
        let principal = ace.sid();
        // SAFETY: SID is embedded in this validated native allowed ACE.
        if unsafe { IsValidSid(principal) } == 0
            || ((layout == Layout::State || !inherited_from_protected_parent)
                && ace.mask() != windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS)
        {
            return Err(unsafe_path(
                match layout {
                    Layout::State => "full-control user or SYSTEM ACE required",
                    Layout::UserPrivate => "full-control current-user directory ACE required",
                },
                path,
            ));
        }
        let is_user = equal(principal, user.sid());
        let is_system = equal(principal, system.as_ptr());
        if !is_user && (layout == Layout::UserPrivate || !is_system) {
            return Err(unsafe_path("DACL grants another principal access", path));
        }
        if !inherited_from_protected_parent
            && u32::from(header.AceFlags) & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
                != OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        {
            return Err(unsafe_path(
                match layout {
                    Layout::State => "directory ACE must protect inherited SQLite side files",
                    Layout::UserPrivate => "directory ACE must protect inherited private files",
                },
                path,
            ));
        }
        has_user |= is_user;
        has_system |= is_system;
    }
    match layout {
        Layout::State if !has_user || !has_system => Err(unsafe_path(
            "user and SYSTEM full-control ACEs required",
            path,
        )),
        Layout::UserPrivate if !has_user || count != 1 => Err(unsafe_path(
            "exactly one current-user private ACE required",
            path,
        )),
        _ => Ok(()),
    }
}

/// Installation records and the permanent claim must not grant another native
/// user write/delete/security authority. Read-only grants do not confer control.
pub(in crate::state_files) fn verify_no_foreign_writer(file: &File, path: &Path) -> Result<()> {
    let user = User::current(path)?;
    let descriptor = security(file, path, true)?;
    if !equal(descriptor.owner, user.sid()) {
        return Err(unsafe_path(
            "current-user owned valid installation DACL required",
            path,
        ));
    }
    let system = sid("S-1-5-18", path)?;
    verify_writer_aces(&descriptor, path, &[user.sid(), system.as_ptr()])
}

fn verify_writer_aces(
    descriptor: &se_native_path::windows::acl::SecurityDescriptor,
    path: &Path,
    trusted: &[PSID],
) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{GENERIC_ALL, GENERIC_WRITE},
        Storage::FileSystem::*,
    };
    const MUTATE: u32 = GENERIC_ALL
        | GENERIC_WRITE
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | FILE_DELETE_CHILD;
    let dacl = descriptor
        .dacl()
        .ok_or_else(|| unsafe_path("valid DACL required to exclude other writers", path))?;
    for index in 0..dacl.len() {
        let entry = dacl
            .ace(index)
            .map_err(|e| io_error("read writer protection ACE", path, e))?;
        if entry.header().AceType == ACCESS_DENIED_ACE_TYPE as u8 {
            continue;
        }
        let ace = entry
            .allowed()
            .ok_or_else(|| unsafe_path("uninterpretable writer protection ACE", path))?;
        let principal = ace.sid();
        // SAFETY: native SID is embedded in the retained validated ACE.
        if unsafe { IsValidSid(principal) } == 0 {
            return Err(unsafe_path("invalid writer protection SID", path));
        }
        if ace.mask() & MUTATE != 0 && !trusted.iter().any(|&sid| equal(principal, sid)) {
            return Err(unsafe_path("DACL permits another native writer", path));
        }
    }
    Ok(())
}

/// Open an existing or freshly created final `--home` directory during explicit
/// initialization. If it already existed with inherited permissions and is
/// strictly empty, non-reparse, and owned by the exact current user, apply the
/// protected DACL on the pinned handle and re-verify both security and emptiness.
pub(super) fn open_or_protect_empty_root(path: &Path, layout: Layout) -> Result<File> {
    use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
    let file = super::open_with_layout(path, true, false, true, 0, layout)?;
    let identity = super::metadata(&file, path, true, false)?;
    let verify_err = match verify_for(&file, path, false, layout) {
        Ok(()) => return Ok(file),
        Err(error) => error,
    };
    if !is_exact_current_user_owner(&file, path)?
        || !is_pinned_directory_empty(&file, path, identity)?
    {
        return Err(verify_err);
    }
    let writable = super::open_with_layout(path, true, false, true, WRITE_DAC, layout)?;
    if super::metadata(&writable, path, true, false)? != identity {
        return Err(crate::state_files::effects::changed(
            "empty pre-created state directory changed before protection",
            path,
        ));
    }
    if !is_exact_current_user_owner(&writable, path)?
        || !is_pinned_directory_empty(&writable, path, identity)?
    {
        return Err(verify_err);
    }
    apply_empty_home_dacl(&writable, path, layout)?;
    let after = super::metadata_for(&writable, path, true, layout)?;
    if after != identity || !is_pinned_directory_empty(&writable, path, identity)? {
        return Err(unsafe_path(
            "pre-created state directory changed while applying protected DACL",
            path,
        ));
    }
    let readonly = super::open_with_layout(path, true, false, true, 0, layout)?;
    if super::metadata_for(&readonly, path, true, layout)? != identity {
        return Err(unsafe_path(
            "pre-created state directory changed after applying protected DACL",
            path,
        ));
    }
    Ok(readonly)
}

/// Read-only check used by `se init` pre-flight inspection: true only when
/// `path` is an existing non-reparse directory owned by the exact current user
/// with no entries at all. Never mutates permissions or follows links.
pub(crate) fn is_empty_unprotected_user_home(path: &Path) -> bool {
    let Ok(file) = super::open_with_layout(path, true, false, false, 0, Layout::State) else {
        return false;
    };
    let Ok(identity) = super::metadata(&file, path, true, false) else {
        return false;
    };
    if verify_for(&file, path, false, Layout::State).is_ok() {
        return false;
    }
    is_exact_current_user_owner(&file, path).unwrap_or(false)
        && is_pinned_directory_empty(&file, path, identity).unwrap_or(false)
}

struct FindCloseGuard(windows_sys::Win32::Foundation::HANDLE);
impl Drop for FindCloseGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE, Storage::FileSystem::FindClose,
        };
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: owns the live search handle returned by FindFirstFileW.
            unsafe {
                FindClose(self.0);
            }
        }
    }
}

fn is_pinned_directory_empty(file: &File, path: &Path, expected: super::Identity) -> Result<bool> {
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW},
    };
    let physical = super::final_local_path(file, path)?;
    if super::metadata(file, path, true, false)? != expected {
        return Err(crate::state_files::effects::changed(
            "state directory changed before emptiness check",
            path,
        ));
    }
    let mut pattern: Vec<u16> = physical.as_os_str().encode_wide().collect();
    if !pattern.ends_with(&[u16::from(b'\\')]) {
        pattern.push(u16::from(b'\\'));
    }
    pattern.push(u16::from(b'*'));
    pattern.push(0);
    // SAFETY: zero-initialized WIN32_FIND_DATAW and NUL-terminated UTF-16 pattern.
    let mut entry: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: pattern is NUL-terminated and entry is a valid writable WIN32_FIND_DATAW.
    let raw = unsafe { FindFirstFileW(pattern.as_ptr(), &mut entry) };
    if raw == INVALID_HANDLE_VALUE {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            return Ok(super::metadata(file, path, true, false)? == expected);
        }
        return Err(io_error("inspect pre-created state directory", path, error));
    }
    let _guard = FindCloseGuard(raw);
    loop {
        let len = entry
            .cFileName
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(entry.cFileName.len());
        let name = &entry.cFileName[..len];
        let is_dot = name == [u16::from(b'.')] || name == [u16::from(b'.'), u16::from(b'.')];
        if !is_dot {
            return Ok(false);
        }
        // SAFETY: live search handle and valid writable WIN32_FIND_DATAW.
        if unsafe { FindNextFileW(raw, &mut entry) } == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                break;
            }
            return Err(io_error(
                "enumerate pre-created state directory",
                path,
                error,
            ));
        }
    }
    Ok(super::metadata(file, path, true, false)? == expected)
}
