//! Pins that withhold delete sharing actually deny it.
//!
//! NT records and enforces a handle's share mode only when its desired access
//! includes a data, execute or delete right (`IoCheckShareAccess`). A pin
//! opened for attributes alone denies nothing, however little it shares. Each
//! case holds a production pin and asks the kernel for a `DELETE` open of the
//! pinned directory, the access a rename or delete needs; it must fail with a
//! sharing violation while the pin is held and succeed once it is dropped.
//! Native Windows execution is required; a cross-check supplies no runtime grade.
#![cfg(windows)]
#[path = "../../test-support/directory.rs"]
mod cleanup_directory;
use std::{
    fs,
    os::windows::{ffi::OsStrExt, io::FromRawHandle},
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_SHARING_VIOLATION, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileW, DELETE, FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    },
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Open `path` with `access`, sharing everything, and hold it.
fn open_shared(path: &Path, access: u32) -> std::io::Result<fs::File> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: terminated path, null security attributes and template.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            access | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the successful open transferred one owned handle; dropping closes it.
    Ok(unsafe { fs::File::from_raw_handle(raw) })
}

/// Open `path` with `DELETE`, sharing everything, as a rename would.
fn delete_open(path: &Path) -> std::io::Result<()> {
    open_shared(path, DELETE).map(drop)
}

fn assert_denied(path: &Path, pin: &str) {
    let result = delete_open(path);
    assert_eq!(
        result.as_ref().err().and_then(std::io::Error::raw_os_error),
        Some(ERROR_SHARING_VIOLATION as i32),
        "{pin} did not deny delete sharing on {}: {result:?}",
        path.display()
    );
}

/// Fails on a directory pin opened with attributes only: the kernel then
/// grants the `DELETE` open the pin claims to deny.
#[test]
fn executable_creation_pin_denies_deleting_its_directories() -> Check {
    let root = cleanup_directory::private_case_directory()?.cleanup_on_drop();
    let directory = root.join("tools");
    fs::create_dir(&directory)?;
    let image = directory.join("pinned-image.bin");
    fs::write(&image, b"pinned image bytes")?;
    let invocation = se_native_proc::NativeExecutablePin::open(&image)?
        .ok_or("pinned image missing")?
        .prepare()?;
    let (_command, creation) = invocation.command()?;
    assert_denied(&directory, "the executable creation pin");
    drop(creation);
    delete_open(&directory)?;
    Ok(())
}

/// Fails on ancestor pins that withhold write sharing. Renaming an entry into
/// a directory opens that directory with `FILE_ADD_FILE` (`FILE_WRITE_DATA`),
/// so such pins could not be taken while another process renamed into a
/// shared ancestor like the temp folder, and refused its renames while held.
/// Deleting a held directory must still be denied.
#[test]
fn executable_creation_pin_admits_renames_into_its_directories() -> Check {
    let root = cleanup_directory::private_case_directory()?.cleanup_on_drop();
    let directory = root.join("tools");
    fs::create_dir(&directory)?;
    let image = directory.join("pinned-image.bin");
    fs::write(&image, b"pinned image bytes")?;
    let staged = root.join("staged.bin");
    fs::write(&staged, b"unrelated rename")?;
    // An in-flight rename target open on every pinned directory.
    let targets = [
        open_shared(&root, FILE_ADD_FILE)?,
        open_shared(&directory, FILE_ADD_FILE)?,
    ];
    let invocation = se_native_proc::NativeExecutablePin::open(&image)?
        .ok_or("pinned image missing")?
        .prepare()?;
    let (_command, creation) = invocation.command()?;
    drop(targets);
    fs::rename(&staged, directory.join("renamed.bin"))?;
    fs::rename(directory.join("renamed.bin"), &staged)?;
    assert_denied(&directory, "the executable creation pin");
    assert_denied(&image, "the executable creation pin");
    drop(creation);
    delete_open(&directory)?;
    Ok(())
}

/// Fails on a permission-repair pin or parent walk opened with attributes
/// only: neither the object nor its pinned parent would deny `DELETE`.
#[test]
fn permission_repair_pin_denies_deleting_the_object_and_its_parent() -> Check {
    let root = cleanup_directory::private_case_directory()?.cleanup_on_drop();
    let parent = root.join("parent");
    let object = parent.join("object");
    fs::create_dir_all(&object)?;
    let pin = se_state_files::PermissionRepairPin::open(&object)?.ok_or("repair object missing")?;
    assert_denied(&object, "the permission repair pin");
    assert_denied(&parent, "the permission repair parent walk");
    drop(pin);
    delete_open(&object)?;
    delete_open(&parent)?;
    Ok(())
}
