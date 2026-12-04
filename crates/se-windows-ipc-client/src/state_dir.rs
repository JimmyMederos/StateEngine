//! A pinned private state directory and bounded reads of its files.
use crate::{Error, ErrorKind, Zeroizing, nt, security, volume};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, Prefix},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType, OPEN_EXISTING, SYNCHRONIZE,
    },
};

/// A StateEngine private state directory, held open for its whole lifetime so
/// it cannot be renamed or replaced while files are read from it.
#[derive(Debug)]
pub struct PrivateStateDir {
    directory: File,
}

impl PrivateStateDir {
    /// Open the absolute local directory `path` and verify that it is a real
    /// directory on a local fixed or removable volume, not a reparse point,
    /// owned by the current user, with a protected DACL granting access only
    /// to the current user and the local system account. A link or junction
    /// among its ancestors is followed only when the current user, the local
    /// system account or the Administrators group owns both the link and what
    /// it resolves to, no other principal may modify the link, and what it
    /// resolves to is on a local volume. Further links that Windows meets
    /// while resolving one are not checked hop by hop; the checks on the
    /// directory finally held are what bound them.
    ///
    /// While this value is held the directory cannot be renamed or deleted,
    /// so hold it only for the reads at hand.
    pub fn open(path: &Path) -> Result<Self, Error> {
        const OPERATION: &str = "open private state directory";
        let (root, mut components) = split(path)?;
        let mut last = components
            .pop()
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, OPERATION))?;
        // Every step opens one name relative to the handle before it, so each
        // checked step is the one the next is resolved from.
        let mut parent = open_root(&root)?;
        volume::require_local(&parent, OPERATION)?;
        for mut name in components {
            parent = ancestor(&parent, &mut name)?;
        }
        let directory = nt::open_relative(&parent, &mut last, nt::Relative::Directory, OPERATION)?;
        let info = information(&directory, OPERATION)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || !on_disk(&directory)
        {
            return Err(Error::new(ErrorKind::SecurityRefusal, OPERATION));
        }
        volume::require_local(&directory, OPERATION)?;
        security::verify_private(directory.as_raw_handle(), false, OPERATION)?;
        Ok(Self { directory })
    }

    /// Read the file named `leaf` directly inside this directory, refusing
    /// with [`ErrorKind::Oversized`] when it holds more than `max_bytes`.
    ///
    /// `leaf` must be one plain name: no separators, wildcards, stream or
    /// drive colons, control characters, trailing dot or space, and not `.` or
    /// `..`. The file must be a regular
    /// file with a single hard link, not a reparse point, owned by the current
    /// user and granting access only to the current user and the local system
    /// account (inherited from this directory or protected itself). The bytes
    /// are wiped from memory when the returned buffer is dropped.
    pub fn read_leaf_bounded(
        &self,
        leaf: &str,
        max_bytes: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        const OPERATION: &str = "read private state file";
        let mut name = literal_leaf(leaf)?;
        let file = nt::open_relative(&self.directory, &mut name, nt::Relative::Leaf, OPERATION)?;
        let info = information(&file, OPERATION)?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || info.nNumberOfLinks != 1
            || !on_disk(&file)
        {
            return Err(Error::new(ErrorKind::SecurityRefusal, OPERATION));
        }
        security::verify_private(file.as_raw_handle(), true, OPERATION)?;
        let length = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if length > max_bytes as u64 {
            return Err(Error::new(ErrorKind::Oversized, OPERATION));
        }
        read_bounded(file, length as usize, max_bytes)
    }
}

/// Read into one buffer sized once, so no partial copy of the secret is ever
/// left behind by a reallocation. Writers are excluded while the file is open,
/// so a read that does not end at exactly the measured length is a changed
/// file, never a silently shortened one.
fn read_bounded(
    mut file: File,
    length: usize,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    const OPERATION: &str = "read private state file";
    // One byte past the measured length detects a file that kept growing.
    let capacity = length
        .checked_add(1)
        .ok_or_else(|| Error::new(ErrorKind::Oversized, OPERATION))?;
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(capacity)
        .map_err(|_| Error::new(ErrorKind::Unreadable, OPERATION))?;
    buffer.resize(capacity, 0);
    let mut filled = 0;
    while filled < capacity {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                return Err(Error::with_source(ErrorKind::Unreadable, OPERATION, error));
            }
        }
    }
    if filled > max_bytes {
        return Err(Error::new(ErrorKind::Oversized, OPERATION));
    }
    if filled != length {
        return Err(Error::new(ErrorKind::Changed, OPERATION));
    }
    buffer.truncate(filled);
    Ok(buffer)
}

fn information(file: &File, operation: &'static str) -> Result<BY_HANDLE_FILE_INFORMATION, Error> {
    // SAFETY: plain native output, fully written by the query below.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: retained handle and correctly typed writable output.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(security::last(ErrorKind::Unreadable, operation));
    }
    Ok(info)
}

fn on_disk(file: &File) -> bool {
    // SAFETY: immutable query of a retained handle.
    unsafe { GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK }
}

/// A component Windows would read differently from how it is written.
fn ambiguous(units: &[u16]) -> bool {
    units.contains(&u16::from(b':'))
        || units
            .last()
            .is_some_and(|unit| *unit == u16::from(b'.') || *unit == u16::from(b' '))
}

fn literal_leaf(leaf: &str) -> Result<Vec<u16>, Error> {
    let units: Vec<u16> = OsStr::new(leaf).encode_wide().collect();
    if units.is_empty()
        || units.len() > 255
        || units
            .iter()
            .any(|unit| *unit < 0x20 || br#"/\*?"<>|"#.iter().any(|b| u16::from(*b) == *unit))
        || ambiguous(&units)
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "one plain file name is required",
        ));
    }
    Ok(units)
}

/// An absolute local drive path as its terminated verbatim drive root and its
/// validated components, at least one.
fn split(path: &Path) -> Result<(Vec<u16>, Vec<Vec<u16>>), Error> {
    const INVALID: &str = "an absolute local directory path is required";
    let invalid = || Error::new(ErrorKind::InvalidInput, INVALID);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let mut root: Vec<u16> = r"\\?\".encode_utf16().collect();
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                    root.extend([u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0]);
                }
                _ => return Err(invalid()),
            },
            Component::RootDir => {}
            Component::Normal(value) => {
                let units: Vec<u16> = value.encode_wide().collect();
                if units.is_empty() || ambiguous(&units) || units.contains(&0) {
                    return Err(invalid());
                }
                components.push(units);
            }
            Component::CurDir | Component::ParentDir => return Err(invalid()),
        }
    }
    if root.last() != Some(&0) || components.is_empty() {
        return Err(invalid());
    }
    Ok((root, components))
}

fn open_root(root: &[u16]) -> Result<File, Error> {
    const OPERATION: &str = "open drive root";
    // SAFETY: terminated verbatim drive root, no security attributes or template.
    let raw = unsafe {
        CreateFileW(
            root.as_ptr(),
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        let cause = io::Error::last_os_error();
        let absent = matches!(
            cause.raw_os_error(),
            Some(code) if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32
        );
        let kind = if absent {
            ErrorKind::Absent
        } else {
            ErrorKind::Unreadable
        };
        return Err(Error::with_source(kind, OPERATION, cause));
    }
    // SAFETY: a successful CreateFileW returned one owned handle.
    Ok(unsafe { File::from_raw_handle(raw) })
}

/// The ancestor directory `name` under `parent`. A link or junction is
/// followed only when the current user, the local system account or the
/// Administrators group owns both the link and what it resolves to, and no
/// one else may modify the link. The link stays opened without delete sharing
/// until it has been followed, and no one else can rewrite it in place, so
/// its own target is the one approved. What it resolves to must be on a local
/// volume, which is checked before its owner is trusted.
///
/// Limitation: Windows resolves any further links inside that target in one
/// open, and those intermediate hops are not checked one by one. They are
/// bounded by the checks on the directory finally held: a local volume, not
/// a reparse point, owned by the current user, with a protected DACL for the
/// current user and the local system account only. So whatever a nested hop
/// reaches, the directory read from is never another account's directory or
/// on a network share; at most it is another private directory of the
/// current user.
fn ancestor(parent: &File, name: &mut [u16]) -> Result<File, Error> {
    const OPERATION: &str = "open ancestor directory";
    let entry = nt::open_relative(
        parent,
        name,
        nt::Relative::Ancestor { follow: false },
        OPERATION,
    )?;
    if information(&entry, OPERATION)?.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(entry);
    }
    let link = nt::open_relative(parent, name, nt::Relative::PinnedLink, OPERATION)?;
    if information(&link, OPERATION)?.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Err(Error::new(ErrorKind::Changed, OPERATION));
    }
    security::verify_trusted_link(link.as_raw_handle())?;
    let target = nt::open_relative(
        parent,
        name,
        nt::Relative::Ancestor { follow: true },
        OPERATION,
    )?;
    volume::require_local(&target, OPERATION)?;
    security::verify_trusted_ancestor(target.as_raw_handle())?;
    drop(link);
    Ok(target)
}
