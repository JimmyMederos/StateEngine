//! Finite, held-parent directory enumeration. Reparse entries are names, not followed.
use super::*;
use crate::state_files::effects::InventoryKind;
use std::os::windows::ffi::{OsStrExt, OsStringExt};

pub(in crate::state_files) fn scan_recovery(path: &Path) -> Result<Vec<PathBuf>> {
    scan(path, InventoryKind::Recovery, false, None)
}
pub(in crate::state_files) fn scan_temporary(path: &Path) -> Result<Vec<PathBuf>> {
    scan(path, InventoryKind::Temporary, false, None)
}
/// Every name in `path`, scanned only while it is the exact object `held` pins.
pub(in crate::state_files) fn list_held(held: &File, path: &Path) -> Result<Vec<PathBuf>> {
    scan(path, InventoryKind::Owned, false, Some(held))
}
/// Refuse unless `scanned` is the very directory object `held` pins.
fn same_object(held: Option<&File>, scanned: &File, path: &Path) -> Result<()> {
    let Some(held) = held else {
        return Ok(());
    };
    let id = |file: &File| {
        se_native_path::windows::file::file_id(file)
            .map(|id| (id.volume, id.index))
            .map_err(|e| io_error("read held directory identity", path, e))
    };
    if id(held)? != id(scanned)? {
        return Err(changed("scanned directory is not the held directory", path));
    }
    Ok(())
}
// A preservation decision needs one observed child, not a complete inventory.
// Keep the same held-parent and outside identity checks as the full scans.
pub(super) fn has_entries(path: &Path) -> Result<bool> {
    Ok(!scan(path, InventoryKind::Owned, true, None)?.is_empty())
}
fn scan(
    path: &Path,
    kind: InventoryKind,
    first_only: bool,
    held: Option<&File>,
) -> Result<Vec<PathBuf>> {
    let parent = Parent::open_with_access(path, false)?;
    same_object(held, parent.file()?, path)?;
    let before = parent
        .file()?
        .metadata()
        .map_err(|e| io_error("inspect recovery directory", path, e))?;
    let mut found = search(&parent.path, path, kind, first_only)?;
    let outside = Parent::open_with_access(path, false)?;
    same_object(held, outside.file()?, path)?;
    let after = outside
        .file()?
        .metadata()
        .map_err(|e| io_error("recheck recovery directory", path, e))?;
    if outside.identity != parent.identity
        || before
            .modified()
            .map_err(|e| io_error("read recovery directory clock", path, e))?
            != after
                .modified()
                .map_err(|e| io_error("recheck recovery directory clock", path, e))?
    {
        return Err(changed("recovery directory changed while scanning", path));
    }
    found.sort();
    Ok(found)
}
/// The names under the held physical directory. An empty search is returned
/// like any other, so the caller's completion checks still run on it.
fn search(
    directory: &Path,
    path: &Path,
    kind: InventoryKind,
    first_only: bool,
) -> Result<Vec<PathBuf>> {
    let mut pattern: Vec<u16> = directory.as_os_str().encode_wide().collect();
    pattern.extend("\\*".encode_utf16());
    pattern.push(0);
    // SAFETY: initialized native result and retained terminated search pattern.
    let mut entry: WIN32_FIND_DATAW = unsafe { zeroed() };
    // SAFETY: finite native name search beneath the retained physical directory.
    let raw = unsafe { FindFirstFileW(pattern.as_ptr(), &mut entry) };
    if raw == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            Ok(Vec::new())
        } else {
            Err(io_error("open recovery inventory", path, error))
        };
    }
    struct Search(HANDLE);
    impl Drop for Search {
        fn drop(&mut self) {
            // SAFETY: exclusively owned successful search handle.
            unsafe {
                FindClose(self.0);
            }
        }
    }
    let search = Search(raw);
    let mut found = Vec::new();
    let mut count = 0;
    loop {
        let length = entry
            .cFileName
            .iter()
            .position(|unit| *unit == 0)
            .ok_or_else(|| unsafe_path("unterminated native recovery name", path))?;
        let name = std::ffi::OsString::from_wide(&entry.cFileName[..length]);
        let dot = name == "." || name == "..";
        if !dot {
            count += 1;
        }
        if count > 4096 {
            return Err(unsafe_path(
                "recovery scan exceeds 4096 directory entries",
                path,
            ));
        }
        if !dot && kind.includes(&name) {
            if found.len() == kind.limit() {
                return Err(unsafe_path(
                    "directory inventory exceeds its sibling bound",
                    path,
                ));
            }
            found.push(path.join(name));
            if first_only {
                break;
            }
        }
        // SAFETY: retained search handle and writable result with the native layout.
        if unsafe { FindNextFileW(search.0, &mut entry) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(io_error("read recovery directory", path, error));
            }
            break;
        }
    }
    Ok(found)
}
