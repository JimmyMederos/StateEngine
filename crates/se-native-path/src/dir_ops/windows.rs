//! Windows `NtCreateFile` / `FileIdInfo` / `FileFullDirectoryInfo` /
//! `FileBasicInfo` / `FileDispositionInfo` handle-anchored directory ops.
use super::{ChildInfo, ChildKind, DeleteChildError, DirOpError, NodeId};
use crate::windows::{
    acl,
    allocation::Allocation,
    file::{file_id, file_information},
};
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
            FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_NO_MORE_FILES, GENERIC_READ, INVALID_HANDLE_VALUE, RtlNtStatusToDosError,
            UNICODE_STRING,
        },
        Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_INFO,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO,
            FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FileBasicInfo, FileDispositionInfo,
            FileFullDirectoryInfo, GetFileInformationByHandleEx, SYNCHRONIZE,
            SetFileInformationByHandle,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

pub(super) struct DirHandle {
    file: File,
}

fn wide_literal_name(name: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = name.encode_wide().collect();
    if units.is_empty()
        || units.len() > u16::MAX as usize / 2
        || units == [b'.' as u16]
        || units == [b'.' as u16, b'.' as u16]
        || units.iter().any(|&u| matches!(u, 0 | 0x2f | 0x5c))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "child entry must be a single literal name",
        ));
    }
    Ok(units)
}

fn nt_open_relative(
    parent: &File,
    name: Option<&OsStr>,
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
    security: Option<&Allocation>,
) -> io::Result<File> {
    let mut units = name.map(wide_literal_name).transpose()?.unwrap_or_default();
    let byte_len = u16::try_from(units.len().saturating_mul(2))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name too long"))?;
    let mut ustr = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: if name.is_some() {
            units.as_mut_ptr()
        } else {
            ptr::null_mut()
        },
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &mut ustr,
        Attributes: 0x40, // OBJ_CASE_INSENSITIVE
        SecurityDescriptor: security.map_or(ptr::null(), |held| held.as_ptr().cast_const().cast()),
        SecurityQualityOfService: ptr::null_mut(),
    };
    let mut raw = ptr::null_mut();
    // SAFETY: zeroed `IO_STATUS_BLOCK` is valid POD for `NtCreateFile`.
    let mut iosb: IO_STATUS_BLOCK = unsafe { zeroed() };
    // SAFETY: `attrs` references a live parent handle, a valid name descriptor and
    // either no security descriptor or one its borrowed owner keeps allocated.
    // A zero-length name with a null buffer opens the directory itself.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            access,
            &attrs,
            &mut iosb,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: `RtlNtStatusToDosError` takes an integer status with no pointers.
        let dos = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(dos as i32));
    }
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::other("relative open returned null handle"));
    }
    // SAFETY: `NtCreateFile` succeeded and transferred one uniquely owned handle.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(raw) }))
}

fn node_id_from_handle(file: &File) -> io::Result<NodeId> {
    let id = file_id(file)?;
    Ok(NodeId {
        volume: id.volume,
        index: id.index,
    })
}

fn classify_handle(file: &File) -> io::Result<ChildInfo> {
    let info = file_information(file)?;
    let attrs = info.dwFileAttributes;
    let kind = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        ChildKind::Link("reparse point / junction")
    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        ChildKind::Dir
    } else {
        ChildKind::File
    };
    let id = node_id_from_handle(file)?;
    Ok(ChildInfo {
        kind,
        id,
        is_mount_root: false,
    })
}

fn clear_readonly_on_handle(file: &File, current_attrs: u32) -> io::Result<()> {
    if current_attrs & FILE_ATTRIBUTE_READONLY == 0 {
        return Ok(());
    }
    let cleared = current_attrs & !FILE_ATTRIBUTE_READONLY;
    // SAFETY: zeroed `FILE_BASIC_INFO` tells Windows to leave timestamps unchanged
    // and update only `FileAttributes` when non-zero.
    let mut basic: FILE_BASIC_INFO = unsafe { zeroed() };
    basic.FileAttributes = if cleared == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        cleared
    };
    // SAFETY: `file` is a live handle opened with `FILE_WRITE_ATTRIBUTES` and
    // `&basic` has exact size `size_of::<FILE_BASIC_INFO>()`.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            (&basic as *const FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn delete_on_verified_handle(
    parent: &File,
    name: &OsStr,
    is_dir: bool,
    expected_id: Option<NodeId>,
) -> Result<(), DeleteChildError> {
    let type_opt = if is_dir {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let handle = nt_open_relative(
        parent,
        Some(name),
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        share,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | type_opt,
        None,
    )
    .map_err(DeleteChildError::Io)?;

    let info = file_information(&handle).map_err(DeleteChildError::Io)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(DeleteChildError::Link("reparse point / junction"));
    }
    if let Some(expected) = expected_id {
        let actual = node_id_from_handle(&handle).map_err(DeleteChildError::Io)?;
        if actual != expected {
            return Err(DeleteChildError::IdentityMismatch);
        }
    }

    let delete_handle = if info.dwFileAttributes & FILE_ATTRIBUTE_READONLY != 0 {
        drop(handle);
        let rw = nt_open_relative(
            parent,
            Some(name),
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            share,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | type_opt,
            None,
        )
        .map_err(DeleteChildError::ClearReadonlyFailed)?;
        let rw_info = file_information(&rw).map_err(DeleteChildError::Io)?;
        if rw_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(DeleteChildError::Link("reparse point / junction"));
        }
        if let Some(expected) = expected_id {
            let actual = node_id_from_handle(&rw).map_err(DeleteChildError::Io)?;
            if actual != expected {
                return Err(DeleteChildError::IdentityMismatch);
            }
        }
        clear_readonly_on_handle(&rw, rw_info.dwFileAttributes)
            .map_err(DeleteChildError::ClearReadonlyFailed)?;
        rw
    } else {
        handle
    };

    let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `delete_handle` is a verified live handle opened with `DELETE` access.
    let ok = unsafe {
        SetFileInformationByHandle(
            delete_handle.as_raw_handle(),
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(DeleteChildError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

/// Read a record's `u32` field from bytes, never via `&FILE_FULL_DIR_INFO`: its
/// flexible `FileName` array makes such a reference claim bytes it does not own.
fn record_u32(raw: &[u8], record: usize, field: usize) -> io::Result<u32> {
    record
        .checked_add(field)
        .and_then(|at| raw.get(at..at.checked_add(4)?))
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_ne_bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated directory record"))
}

/// Walk one `FILE_FULL_DIR_INFO` buffer by byte offsets, refusing a malformed
/// record rather than silently dropping the entry it names.
fn parse_full_dir_records(raw: &[u8], names: &mut Vec<OsString>) -> io::Result<()> {
    let name_field = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
    let next_field = std::mem::offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset);
    let length_field = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileNameLength);
    let mut offset = 0usize;
    loop {
        let next = record_u32(raw, offset, next_field)? as usize;
        let name_bytes = record_u32(raw, offset, length_field)? as usize;
        let start = offset.saturating_add(name_field);
        let name = raw
            .get(start..start.saturating_add(name_bytes))
            .filter(|name| name.len().is_multiple_of(2))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed directory name")
            })?;
        let units: Vec<u16> = name
            .chunks_exact(2)
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .collect();
        if units != [b'.' as u16] && units != [b'.' as u16, b'.' as u16] {
            names.push(OsString::from_wide(&units));
        }
        if next == 0 {
            return Ok(());
        }
        offset = offset.saturating_add(next);
    }
}

impl DirHandle {
    pub(super) fn open_root(path: &Path) -> Result<Self, DirOpError> {
        // std's native open handles long paths and keeps Win32 normalization.
        // Withhold delete sharing so a held directory cannot be displaced.
        let file = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|err| match err.kind() {
                io::ErrorKind::NotFound => DirOpError::NotFound,
                _ => DirOpError::Io(err),
            })?;
        let info = classify_handle(&file).map_err(DirOpError::Io)?;
        match info.kind {
            ChildKind::Dir => Ok(Self { file }),
            ChildKind::Link(kind) => Err(DirOpError::Link(kind)),
            _ => Err(DirOpError::NotDir),
        }
    }

    pub(super) fn open_child_dir(&self, name: &OsStr) -> Result<Self, DirOpError> {
        let file = nt_open_relative(
            &self.file,
            Some(name),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
        )
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => DirOpError::NotFound,
            _ => DirOpError::Io(err),
        })?;
        let info = classify_handle(&file).map_err(DirOpError::Io)?;
        match info.kind {
            ChildKind::Dir => Ok(Self { file }),
            ChildKind::Link(kind) => Err(DirOpError::Link(kind)),
            _ => Err(DirOpError::NotDir),
        }
    }

    pub(super) fn stat_self(&self) -> io::Result<(NodeId, bool)> {
        let id = node_id_from_handle(&self.file)?;
        Ok((id, false))
    }

    pub(super) fn read_entries(&self) -> io::Result<Vec<OsString>> {
        // An independently reopened file object has its own directory cursor.
        let directory = nt_open_relative(
            &self.file,
            None,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
        )?;
        let mut names = Vec::new();
        // 8-byte aligned buffer for `FILE_FULL_DIR_INFO` records.
        let mut buf = vec![0u64; 4096];
        loop {
            let byte_len = (buf.len() * size_of::<u64>()) as u32;
            // SAFETY: `directory` is a valid directory handle and `buf` is 8-byte aligned.
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    directory.as_raw_handle(),
                    FileFullDirectoryInfo,
                    buf.as_mut_ptr().cast(),
                    byte_len,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                    break;
                }
                return Err(err);
            }
            let raw_bytes: &[u8] =
                // SAFETY: `buf` is initialized `u64` backing `byte_len` readable bytes.
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), byte_len as usize) };
            parse_full_dir_records(raw_bytes, &mut names)?;
        }
        Ok(names)
    }

    pub(super) fn inspect_child(&self, name: &OsStr) -> Result<ChildInfo, DirOpError> {
        let file = nt_open_relative(
            &self.file,
            Some(name),
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
        )
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => DirOpError::NotFound,
            _ => DirOpError::Io(err),
        })?;
        classify_handle(&file).map_err(DirOpError::Io)
    }

    pub(super) fn read_child_file(
        &self,
        name: &OsStr,
        max_bytes: usize,
    ) -> Result<Vec<u8>, DirOpError> {
        let mut file = nt_open_relative(
            &self.file,
            Some(name),
            GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
        )
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => DirOpError::NotFound,
            _ => DirOpError::Io(err),
        })?;
        let info = classify_handle(&file).map_err(DirOpError::Io)?;
        match info.kind {
            ChildKind::File => {}
            ChildKind::Link(kind) => return Err(DirOpError::Link(kind)),
            _ => return Err(DirOpError::Io(io::Error::other("not a regular file"))),
        }
        let mut buf = Vec::new();
        Read::take(&mut file, (max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(DirOpError::Io)?;
        if buf.len() > max_bytes {
            return Err(DirOpError::Io(io::Error::other(
                "file exceeds maximum read limit",
            )));
        }
        Ok(buf)
    }

    pub(super) fn create_child_file_exclusive(
        &self,
        name: &OsStr,
        bytes: &[u8],
    ) -> io::Result<NodeId> {
        let private = acl::owner_only_descriptor()?;
        // Shared with nobody until the last byte is flushed.
        let mut file = nt_open_relative(
            &self.file,
            Some(name),
            FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            0,
            FILE_CREATE,
            FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            Some(&private),
        )?;
        let id = node_id_from_handle(&file)?;
        file.write_all(bytes)?;
        file.sync_data()?;
        Ok(id)
    }

    pub(super) fn unlink_child_file(
        &self,
        name: &OsStr,
        expected_id: Option<NodeId>,
    ) -> Result<(), DeleteChildError> {
        delete_on_verified_handle(&self.file, name, false, expected_id)
    }

    pub(super) fn remove_child_dir(
        &self,
        name: &OsStr,
        expected_id: Option<NodeId>,
    ) -> Result<(), DeleteChildError> {
        delete_on_verified_handle(&self.file, name, true, expected_id)
    }

    pub(super) fn can_modify_entries(&self) -> io::Result<bool> {
        Ok(true)
    }
}
