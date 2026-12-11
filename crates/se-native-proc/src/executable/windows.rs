//! Short-lived pathname stability for native CreateProcess image selection.
use crate::state_files::{Result, io_error, unsafe_path, windows::wide};
use std::{fs::File, os::windows::io::FromRawHandle, path::Path, ptr};
use windows_sys::Win32::{Foundation::*, Storage::FileSystem::*};

pub(super) fn lock(path: &Path) -> Result<Vec<File>> {
    let parent = path
        .parent()
        .ok_or_else(|| unsafe_path("executable parent absent", path))?;
    let mut parents: Vec<_> = parent.ancestors().collect();
    parents.reverse();
    let mut files = Vec::with_capacity(parents.len() + 1);
    // Lock from the volume/share root down. Each subsequent open is reached
    // through already-held components, so a directory rename cannot redirect it.
    for directory in &parents {
        files.push(open(directory, true)?);
    }
    let image = open(path, false)?;
    // Until its child was pinned, an empty ancestor could still become a link.
    for (file, directory) in files.iter().zip(&parents) {
        verify_component(file, directory, true)?;
    }
    files.push(image);
    Ok(files)
}

/// Refuses a held component that is now a reparse point or another kind.
fn verify_component(file: &File, path: &Path, directory: bool) -> Result<()> {
    let info = crate::windows_native::file_information(file)
        .map_err(|error| io_error("inspect executable path component", path, error))?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
    {
        return Err(unsafe_path(
            "executable path component changed kind or is a reparse point",
            path,
        ));
    }
    Ok(())
}

fn open(path: &Path, directory: bool) -> Result<File> {
    let name = wide(path)?;
    let (access, share, flags) = if directory {
        (
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    } else {
        (GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, 0)
    };
    // SAFETY: terminated native path, no inherited handles. No handle shares
    // delete, so no rename or delete of a held component can open it; NT
    // enforces sharing only with a data, execute or delete right
    // (`IoCheckShareAccess`), hence `FILE_LIST_DIRECTORY` on directories.
    // Directories share writes: a rename into a directory opens it with
    // `FILE_WRITE_DATA`, so read-only sharing on ancestors like the temp folder
    // collided with unrelated renames. Each held directory contains the next
    // held component, and NTFS refuses link reparse points on non-empty
    // directories, so `lock` re-verifies each once its child is held; the
    // image shares reads only. Handles live through creation.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            share,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | flags,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io_error(
            "hold executable path through creation",
            path,
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: successful CreateFileW transferred one unique owned handle.
    let file = unsafe { File::from_raw_handle(raw) };
    verify_component(&file, path, directory)?;
    Ok(file)
}
