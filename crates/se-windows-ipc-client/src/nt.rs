//! Native calls without a Win32 equivalent: a single-name open relative to a
//! retained directory, and the kernel's executable-mapping comparison.
use crate::{Error, ErrorKind};
use std::{
    ffi::c_void,
    fs::File,
    io,
    mem::{size_of, zeroed},
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
    sync::OnceLock,
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, RtlNtStatusToDosError,
            UNICODE_STRING,
        },
        Storage::FileSystem::{
            FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, READ_CONTROL, SYNCHRONIZE,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
        },
    },
};

const OBJ_CASE_INSENSITIVE: u32 = 0x40;

/// How one validated name is opened relative to a retained directory.
#[derive(Clone, Copy)]
pub(crate) enum Relative {
    /// A regular file to read, never a reparse point. Writers are excluded
    /// for the life of the handle, so the file cannot be rewritten or
    /// truncated in place while it is read; a replacement by rename still
    /// may happen beside it.
    Leaf,
    /// An ancestor directory, queried only and never blocking other openers.
    /// `follow` resolves a link or junction instead of opening it.
    Ancestor { follow: bool },
    /// A link or junction ancestor itself, opened without delete sharing so
    /// it cannot be replaced while it is approved and followed.
    PinnedLink,
    /// The state directory itself, held so its name cannot be renamed away.
    Directory,
}

/// Open `name` (one validated literal component) relative to `parent`.
pub(crate) fn open_relative(
    parent: &File,
    name: &mut [u16],
    how: Relative,
    operation: &'static str,
) -> Result<File, Error> {
    let bytes = u16::try_from(name.len() * 2)
        .map_err(|_| Error::new(ErrorKind::InvalidInput, operation))?;
    let mut text = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &mut text,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null_mut(),
        SecurityQualityOfService: ptr::null_mut(),
    };
    let reading = GENERIC_READ | READ_CONTROL | SYNCHRONIZE;
    let (access, share, options) = match how {
        Relative::Leaf => (
            reading,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE,
        ),
        Relative::Ancestor { follow } => (
            FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_DIRECTORY_FILE | if follow { 0 } else { FILE_OPEN_REPARSE_POINT },
        ),
        // The pin withholds delete sharing. NT enforces a share mode only for
        // a handle with a data, execute or delete right (`IoCheckShareAccess`),
        // so it also requests `FILE_LIST_DIRECTORY`; attributes alone would
        // deny nothing. An ancestor walk shares everything and needs no pin.
        Relative::PinnedLink => (
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
        ),
        Relative::Directory => (
            reading,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN_REPARSE_POINT | FILE_DIRECTORY_FILE,
        ),
    };
    let mut raw = ptr::null_mut();
    // SAFETY: native completion output is initialized before the synchronous call.
    let mut status: IO_STATUS_BLOCK = unsafe { zeroed() };
    // SAFETY: one validated name, resolved relative to the retained parent;
    // `text` and `name` outlive this synchronous call.
    let code = unsafe {
        NtCreateFile(
            &mut raw,
            access,
            &attributes,
            &mut status,
            ptr::null(),
            0,
            share,
            FILE_OPEN,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    if code < 0 {
        return Err(open_error(code, operation));
    }
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(Error::new(ErrorKind::Unreadable, operation));
    }
    // SAFETY: a successful native open returned one owned handle.
    Ok(unsafe { File::from_raw_handle(raw) })
}

/// Classify a failed open from its status, before it is folded into a Win32
/// code that would merge distinct causes.
fn open_error(code: NTSTATUS, operation: &'static str) -> Error {
    const STATUS_OBJECT_NAME_INVALID: NTSTATUS = 0xC000_0033_u32 as NTSTATUS;
    const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034_u32 as NTSTATUS;
    const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = 0xC000_003A_u32 as NTSTATUS;
    const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = 0xC000_00BA_u32 as NTSTATUS;
    const STATUS_NOT_A_DIRECTORY: NTSTATUS = 0xC000_0103_u32 as NTSTATUS;
    let kind = match code {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => ErrorKind::Absent,
        STATUS_FILE_IS_A_DIRECTORY | STATUS_NOT_A_DIRECTORY => ErrorKind::SecurityRefusal,
        STATUS_OBJECT_NAME_INVALID => ErrorKind::InvalidInput,
        _ => ErrorKind::Unreadable,
    };
    // SAFETY: status conversion takes no pointers.
    let error = unsafe { RtlNtStatusToDosError(code) };
    Error::with_source(kind, operation, io::Error::from_raw_os_error(error as i32))
}

type Query = unsafe extern "system" fn(HANDLE, i32, *mut c_void, u32, *mut u32) -> NTSTATUS;

fn query() -> Option<Query> {
    static QUERY: OnceLock<Option<Query>> = OnceLock::new();
    *QUERY.get_or_init(|| {
        let name: Vec<u16> = "ntdll.dll".encode_utf16().chain(Some(0)).collect();
        // SAFETY: terminated module name; the native runtime lives for the process.
        let module = unsafe { GetModuleHandleW(name.as_ptr()) };
        if module.is_null() {
            return None;
        }
        // SAFETY: process-lifetime module and terminated ASCII export name.
        let export =
            unsafe { GetProcAddress(module, c"NtQueryInformationProcess".as_ptr().cast()) }?;
        // SAFETY: this named export has the documented Query signature.
        Some(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, Query>(export) })
    })
}

/// Whether `file` is the very file the kernel mapped to start `process`. A
/// different file is `Ok(false)`; a refused or unavailable query is an error.
///
/// # Safety
/// `process` must be a valid query-capable process handle, or the current
/// process pseudo handle, retained by the caller for this call.
pub(crate) unsafe fn maps_image(process: HANDLE, file: &File) -> Result<bool, Error> {
    const OPERATION: &str = "verify process image mapping";
    const PROCESS_IMAGE_FILE_MAPPING: i32 = 44;
    const STATUS_NOT_SAME_DEVICE: NTSTATUS = 0xC000_00D4_u32 as NTSTATUS;
    let Some(query) = query() else {
        return Err(Error::with_source(
            ErrorKind::Unreadable,
            OPERATION,
            io::Error::from(io::ErrorKind::Unsupported),
        ));
    };
    let mut handle = file.as_raw_handle();
    // SAFETY: the caller retains `process` and `file` stays open; this
    // information class reads one initialized HANDLE as input.
    let status = unsafe {
        query(
            process,
            PROCESS_IMAGE_FILE_MAPPING,
            (&raw mut handle).cast(),
            size_of::<HANDLE>() as u32,
            ptr::null_mut(),
        )
    };
    match status {
        0 => Ok(true),
        STATUS_NOT_SAME_DEVICE => Ok(false),
        // SAFETY: status conversion takes no pointers.
        other => Err(Error::with_source(
            ErrorKind::Unreadable,
            OPERATION,
            io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(other) } as i32),
        )),
    }
}

/// Fails on a link pin opened with attributes only: NT then grants the
/// `DELETE` open (the access a link replacement needs) the pin claims to deny.
#[cfg(test)]
#[test]
fn pinned_link_denies_deleting_its_entry() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_BACKUP_SEMANTICS};
    let open = |path: &std::path::Path, access| {
        std::fs::OpenOptions::new()
            .access_mode(access)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    };
    let leaf = format!("se-pinned-link-{}", std::process::id());
    let path = std::env::temp_dir().join(&leaf);
    std::fs::create_dir(&path)?;
    // `_pin` lives to the closure's end; the removal after it proves release.
    let denied = (|| -> std::result::Result<_, Box<dyn std::error::Error>> {
        let parent = open(&std::env::temp_dir(), GENERIC_READ)?;
        let mut name: Vec<u16> = leaf.encode_utf16().collect();
        let _pin = open_relative(&parent, &mut name, Relative::PinnedLink, "pin")?;
        Ok(open(&path, DELETE).err().and_then(|e| e.raw_os_error()))
    })();
    std::fs::remove_dir(&path)?;
    let sharing = windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32;
    assert_eq!(denied?, Some(sharing), "the link pin allowed DELETE");
    Ok(())
}
