//! Native access checks for installed executables and read-only package files.
use crate::{NativeRootFile, NativeSourceRoot};
use std::{io, io::Read, path::Path};

/// Open a retained regular file before reading it. Native source opens refuse
/// special files without waiting for another endpoint, including Unix FIFOs.
pub fn with_readable_regular_file<T>(
    path: &Path,
    read: impl FnOnce(&mut NativeRootFile<'_>) -> io::Result<T>,
) -> io::Result<T> {
    let physical = crate::canonicalize_path(path)?;
    let parent = physical
        .parent()
        .ok_or_else(|| io::Error::other("installed file has no parent directory"))?;
    let name = physical
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("installed file name is not UTF-8"))?;
    read_retained(&NativeSourceRoot::open(parent)?, name, read)
}

/// Like [`with_readable_regular_file`], for a file another principal may be
/// able to replace: every component below the filesystem root is opened
/// without following links, so a symbolic link (or reparse point) anywhere
/// on the path is refused rather than resolved to a file it was never named.
/// A file with a second hard link is refused too, since that link may sit in
/// a folder the other principal can write and name any file it can see.
pub fn with_readable_regular_file_without_links<T>(
    path: &Path,
    read: impl FnOnce(&mut NativeRootFile<'_>) -> io::Result<T>,
) -> io::Result<T> {
    use std::path::Component;
    let invalid = |reason| io::Error::new(io::ErrorKind::InvalidInput, reason);
    let mut root = std::path::PathBuf::new();
    let mut relative = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir if relative.is_empty() => {
                root.push(component.as_os_str());
            }
            Component::Normal(name) => relative.push(
                name.to_str()
                    .ok_or_else(|| invalid("file path is not UTF-8"))?,
            ),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                return Err(invalid("a normalized absolute file path is required"));
            }
        }
    }
    if !root.is_absolute() || relative.is_empty() {
        return Err(invalid("a normalized absolute file path is required"));
    }
    let root = NativeSourceRoot::open(&root)?;
    read_retained(&root, &relative.join("/"), |file| {
        if file.link_count() != 1 {
            return Err(invalid("a file with exactly one hard link is required"));
        }
        read(file)
    })
}

/// Whether the directory `root` is an ancestor of `path`, compared by
/// filesystem identity (volume and file ID) so a short-name, verbatim or UNC
/// spelling of the same folder still matches. A missing root contains nothing.
pub fn directory_contains(root: &Path, path: &Path) -> io::Result<bool> {
    let identity = |directory: &Path| NativeSourceRoot::open(directory)?.physical_identity();
    let root = match crate::canonicalize_path(root).and_then(|root| identity(&root)) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for ancestor in path.ancestors().skip(1).filter(|a| a.is_absolute()) {
        match identity(ancestor) {
            Ok(found) if found == root => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Read one no-follow open below `root`, returning `Ok(None)` when absent and
/// refusing a file replaced while being read.
pub fn read_retained_in_root<T>(
    root: &NativeSourceRoot,
    name: &str,
    read: impl FnOnce(&mut NativeRootFile<'_>) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let Some(mut file) = root.open_relative(name)? else {
        return Ok(None);
    };
    let before = file.opened_revision();
    let value = read(&mut file)?;
    if before != file.revision()? || !file.validate_name()? {
        return Err(io::Error::other("installed file changed while being read"));
    }
    Ok(Some(value))
}

/// Read one no-follow open below `root`, refusing absence or concurrent replacement.
fn read_retained<T>(
    root: &NativeSourceRoot,
    name: &str,
    read: impl FnOnce(&mut NativeRootFile<'_>) -> io::Result<T>,
) -> io::Result<T> {
    read_retained_in_root(root, name, read)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
}

/// Refuse oversized metadata rather than parsing a silently truncated prefix.
pub fn read_bounded_regular_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    with_readable_regular_file(path, |file| {
        if file.opened_revision().size > limit as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "installed file exceeds its read bound",
            ));
        }
        let mut bytes = Vec::new();
        file.take(limit.saturating_add(1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "installed file exceeds its read bound",
            ));
        }
        Ok(bytes)
    })
}

/// Query the caller's effective native execute access without launching code.
#[cfg(unix)]
pub fn require_executable_access(path: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: a terminated path and native permission query; no file mutation.
    let result =
        unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::X_OK, libc::AT_EACCESS) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub fn require_executable_access(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::{Foundation::*, Storage::FileSystem::*};
    let path = crate::state_files::windows::wide(path).map_err(io::Error::other)?;
    // SAFETY: validated terminated name; request execute access without executing
    // or writing. The successful handle is closed in this function.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            FILE_EXECUTE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful open transferred this live, uniquely owned handle.
    unsafe { CloseHandle(handle) };
    Ok(())
}
