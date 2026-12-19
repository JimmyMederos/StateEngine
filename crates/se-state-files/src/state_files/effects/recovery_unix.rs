//! Finite inventory only: a recovery filename never grants mutation authority.
use super::*;
use crate::state_files::effects::InventoryKind;
use std::{
    ffi::CStr,
    os::{fd::FromRawFd, unix::ffi::OsStringExt},
};

pub(in crate::state_files) fn scan_recovery(path: &Path) -> Result<Vec<PathBuf>> {
    scan(path, InventoryKind::Recovery)
}
pub(in crate::state_files) fn scan_temporary(path: &Path) -> Result<Vec<PathBuf>> {
    scan(path, InventoryKind::Temporary)
}
/// Every name in the exact directory `held` pins, read from that descriptor.
pub(in crate::state_files) fn list_held(held: &File, path: &Path) -> Result<Vec<PathBuf>> {
    let before = held
        .metadata()
        .map_err(|e| io_error("inspect held directory", path, e))?;
    let found = enumerate(held, path, InventoryKind::Owned)?;
    let after = held
        .metadata()
        .map_err(|e| io_error("recheck held directory", path, e))?;
    unchanged(&before, &after, path)?;
    Ok(found)
}
fn scan(path: &Path, kind: InventoryKind) -> Result<Vec<PathBuf>> {
    let parent = super::super::walk_effect_parent(path)?;
    let before = parent
        .metadata()
        .map_err(|e| io_error("inspect recovery directory", path, e))?;
    let found = enumerate(&parent, path, kind)?;
    let outside = super::super::walk_effect_parent(path)?;
    let after = outside
        .metadata()
        .map_err(|e| io_error("recheck recovery directory", path, e))?;
    unchanged(&before, &after, path)?;
    Ok(found)
}
fn unchanged(before: &std::fs::Metadata, after: &std::fs::Metadata, path: &Path) -> Result<()> {
    if (
        before.dev(),
        before.ino(),
        before.mtime(),
        before.mtime_nsec(),
        before.ctime(),
        before.ctime_nsec(),
    ) != (
        after.dev(),
        after.ino(),
        after.mtime(),
        after.mtime_nsec(),
        after.ctime(),
        after.ctime_nsec(),
    ) {
        return Err(changed("recovery directory changed while scanning", path));
    }
    Ok(())
}
fn enumerate(parent: &File, path: &Path, kind: InventoryKind) -> Result<Vec<PathBuf>> {
    // A fresh open of the held directory's own "." entry: the same inode with
    // its own directory cursor, so no other scan of the held descriptor can
    // move this one, and no pathname is walked again. fdopendir owns it alone.
    // SAFETY: retained directory descriptor and a terminated literal name.
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io_error(
            "reopen recovery directory",
            path,
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: uniquely owned fresh descriptor and native directory output.
    let stream = unsafe { libc::fdopendir(raw) };
    if stream.is_null() {
        // SAFETY: failed fdopendir did not consume this uniquely owned FD.
        drop(unsafe { File::from_raw_fd(raw) });
        return Err(io_error(
            "open recovery inventory",
            path,
            io::Error::last_os_error(),
        ));
    }
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: exclusively owned native directory stream.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = Stream(stream);
    let mut found = Vec::new();
    let mut count = 0;
    loop {
        // SAFETY: native thread-local errno, cleared to distinguish EOF/error.
        unsafe {
            #[cfg(target_os = "linux")]
            {
                *libc::__errno_location() = 0;
            }
            #[cfg(target_os = "macos")]
            {
                *libc::__error() = 0;
            }
        }
        // SAFETY: live exclusively owned stream; returned record copied before next call.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(io_error("read recovery directory", path, error));
            }
            break;
        }
        // `dirent` records are variable length, so neither the struct nor its
        // declared `d_name` array is borrowed; only a raw field address.
        // SAFETY: `entry` is non-null and live until the next readdir on this
        // stream; `addr_of!` forms no reference, and readdir guarantees a
        // NUL-terminated `d_name` inside the record.
        let name = unsafe { CStr::from_ptr(std::ptr::addr_of!((*entry).d_name).cast()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let name = std::ffi::OsString::from_vec(name.to_vec());
        count += 1;
        if count > 4096 {
            return Err(unsafe_path(
                "recovery scan exceeds 4096 directory entries",
                path,
            ));
        }
        if kind.includes(&name) {
            if found.len() == kind.limit() {
                return Err(unsafe_path(
                    "directory inventory exceeds its sibling bound",
                    path,
                ));
            }
            found.push(path.join(name));
        }
    }
    found.sort();
    Ok(found)
}
