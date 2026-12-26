//! Raw file metadata and stable native file identifiers.
use std::{
    fs::File,
    io,
    mem::{size_of, zeroed},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE},
    Storage::FileSystem::*,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileId {
    pub volume: u64,
    pub index: [u8; 16],
}
pub fn file_information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    // SAFETY: native POD is initialized before its exact writable query.
    let mut info = unsafe { zeroed() };
    // SAFETY: retained file and correctly typed writable metadata output.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}
pub fn file_id(file: &File) -> io::Result<FileId> {
    // SAFETY: native POD is initialized before its exact sized query.
    let mut id: FILE_ID_INFO = unsafe { zeroed() };
    // SAFETY: retained file and aligned writable FileIdInfo output of the documented size.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(FileId {
        volume: id.VolumeSerialNumber,
        index: id.FileId.Identifier,
    })
}

/// The attributes of a retained object and, for a reparse point, its tag.
pub fn attribute_tag(file: &File) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    // SAFETY: native POD is initialized before its exact sized query.
    let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
    // SAFETY: retained file and aligned writable output of the documented size.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut tag).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(tag)
}

/// Create an independent handle to a retained file object without pathname lookup.
pub fn reopen(file: &File, access: u32, share: u32, flags: u32) -> io::Result<File> {
    // SAFETY: the retained file supplies a live handle; only the successful
    // return value transfers ownership.
    let raw = unsafe { ReOpenFile(file.as_raw_handle(), access, share, flags) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ReOpenFile transferred one uniquely owned handle.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(raw) }))
}

/// Raw image open only: each adapter applies its own retained-file policy.
pub fn open_image_file(path: &[u16], delete: bool) -> io::Result<File> {
    let Some((&0, prefix)) = path.split_last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "wide path must be NUL-terminated",
        ));
    };
    if prefix.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "wide path must not contain interior NULs",
        ));
    }
    // SAFETY: `path` was just verified to end with a single trailing NUL and
    // contain no interior NULs, so `path.as_ptr()` is a valid LPCWSTR for the
    // duration of the CreateFileW call.
    let raw = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | READ_CONTROL | if delete { DELETE } else { 0 },
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful CreateFileW transferred one unique reference.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(raw) }))
}
