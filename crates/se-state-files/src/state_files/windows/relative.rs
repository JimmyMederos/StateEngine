//! Handle-relative reads beneath a retained, recently verified directory.
use super::*;
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    },
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

/// A file that was just removed may have a successor under the same name.
pub(super) fn retry_by_name(error: &StateFileError) -> bool {
    error.is_unlinked()
        || failed_as(error, io::ErrorKind::PermissionDenied)
        || failed_as(error, io::ErrorKind::Unsupported)
}

fn failed_as(error: &StateFileError, kind: io::ErrorKind) -> bool {
    error
        .source
        .as_ref()
        .is_some_and(|source| source.kind() == kind)
}

/// Open the file `name`, or nothing when it is absent. `parent` is its held and
/// verified directory, and `path` what the caller calls it.
pub(super) fn open_by_name(parent: &File, name: &Path, path: &Path) -> Result<Option<File>> {
    let refusal = match super::open(name, false, false, false) {
        Ok(file) => return Ok(Some(file)),
        Err(error) if failed_as(&error, io::ErrorKind::NotFound) => return Ok(None),
        Err(error) => error,
    };
    if !failed_as(&refusal, io::ErrorKind::PermissionDenied) {
        return Err(refusal);
    }
    // Win32 calls a name whose removal is still under way denied, too. Only the
    // native status tells the two apart, so look once more.
    let leaf = name
        .file_name()
        .ok_or_else(|| unsafe_path("state file name missing", path))?;
    match open(parent, leaf, path, false) {
        Ok(file) => Ok(Some(file)),
        Err(error) if failed_as(&error, io::ErrorKind::NotFound) => Ok(None),
        Err(error) if error.is_unlinked() => Err(error),
        Err(_) => Err(refusal),
    }
}

pub(super) fn open(
    parent: &File,
    leaf: &std::ffi::OsStr,
    path: &Path,
    directory: bool,
) -> Result<File> {
    let mut units = literal_leaf(leaf, path)?;
    let mut name = UNICODE_STRING {
        Length: (units.len() * 2) as u16,
        MaximumLength: (units.len() * 2) as u16,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &mut name,
        Attributes: 0x40,
        SecurityDescriptor: ptr::null_mut(),
        SecurityQualityOfService: ptr::null_mut(),
    };
    let mut raw = ptr::null_mut();
    // SAFETY: native completion output is initialized for the synchronous call.
    let mut status: IO_STATUS_BLOCK = unsafe { zeroed() };
    // SAFETY: a single validated name is resolved relative to the retained parent.
    let code = unsafe {
        NtCreateFile(
            &mut raw,
            GENERIC_READ | READ_CONTROL | SYNCHRONIZE | if directory { GENERIC_WRITE } else { 0 },
            &attributes,
            &mut status,
            ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | if directory { 0 } else { FILE_SHARE_DELETE },
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | if directory {
                    FILE_DIRECTORY_FILE
                } else {
                    FILE_NON_DIRECTORY_FILE
                },
            ptr::null(),
            0,
        )
    };
    if code == STATUS_DELETE_PENDING {
        return Err(unlinked(
            "state file is being removed",
            path,
            "STATUS_DELETE_PENDING",
        ));
    }
    if code < 0 {
        // SAFETY: native status conversion takes no pointers.
        return Err(io_error(
            "open relative protected name",
            path,
            io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(code) } as i32),
        ));
    }
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(unsafe_path("relative open returned no handle", path));
    }
    // SAFETY: successful native open returned one owned handle.
    Ok(unsafe { File::from_raw_handle(raw) })
}

impl Directory {
    pub(super) fn readback_relative(&self, path: &Path) -> Result<Option<File>> {
        let leaf = path
            .file_name()
            .ok_or_else(|| unsafe_path("state file name missing", path))?;
        let file = match open(&self.file, leaf, path, false) {
            Ok(file) => file,
            Err(error) if failed_as(&error, io::ErrorKind::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        metadata_for(&file, path, false, self.layout)?;
        Ok(Some(file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use security::{current_owner_sid, descriptor_from_sddl, verify_for};
    use std::fs;

    struct Home(PathBuf);
    impl Home {
        fn new() -> Result<Self> {
            let temp = std::env::temp_dir();
            let name = se_types::hex_lower(&random(&temp)?);
            let home = Self(temp.join(format!("se-removed-{name}")));
            NativeStateFiles::create(&home.0)?;
            Ok(home)
        }
    }
    impl Drop for Home {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                eprintln!("test home cleanup failed: {error}");
            }
        }
    }

    fn create(path: &Path, dacl: &str) -> Result<File> {
        let owner = current_owner_sid(path)?;
        let descriptor = descriptor_from_sddl(&format!("O:{owner}D:{dacl}"), path)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        let name = wide(path)?;
        // SAFETY: the terminated name and the descriptor outlive this creation.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(last("create test file", path));
        }
        // SAFETY: creation transferred this unique native handle.
        Ok(unsafe { File::from_raw_handle(raw) })
    }

    #[test]
    fn only_a_sound_file_that_was_removed_counts_as_unlinked() -> Result<()> {
        let home = Home::new()?;
        let path = home.0.join("record");
        let me = current_owner_sid(&path)?;
        let sound = format!("(A;;FA;;;SY)(A;;FA;;;{me})");
        for (dacl, accepted, unlinked) in [
            (sound.clone(), true, true),
            (format!("P{sound}"), true, true),
            // One more ACE than its parent hands down.
            (format!("{sound}(A;OI;FA;;;{me})"), false, true),
            (format!("{sound}(A;;FR;;;WD)"), false, false),
            (format!("{sound}(A;;FA;;;WD)"), false, false),
            (format!("P{sound}(A;;FR;;;WD)"), false, false),
            (format!("(D;;FW;;;BG){sound}"), false, false),
        ] {
            let file = create(&path, &dacl)?;
            match verify_for(&file, &path, true, Layout::State) {
                Ok(()) => assert!(accepted, "{dacl} was accepted"),
                Err(error) => {
                    assert!(!accepted, "{dacl}: {error}");
                    assert_eq!(error.code, StateFileErrorCode::LocationUnsafe, "{dacl}");
                    assert!(!error.is_unlinked(), "{dacl}: {error}");
                }
            }
            fs::remove_file(&path).map_err(|e| io_error("remove test file", &path, e))?;
            let error = metadata_for(&file, &path, false, Layout::State).err();
            let error = error.ok_or_else(|| unsafe_path("a removed file was accepted", &path))?;
            assert_eq!(error.code, StateFileErrorCode::LocationUnsafe, "{dacl}");
            assert_eq!(error.is_unlinked(), unlinked, "{dacl}: {error}");
            // Removed between the link count and the DACL, which is read last.
            // Only a protected DACL proves itself without the lost parent.
            let late = verify_for(&file, &path, true, Layout::State).err();
            let proved = accepted && dacl.starts_with('P');
            assert_eq!(late.is_none(), proved, "{dacl}: {late:?}");
            if let Some(error) = late {
                assert_eq!(error.is_unlinked(), unlinked, "{dacl}: {error}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_removal_under_way_is_not_denied_access() -> Result<()> {
        let home = Home::new()?;
        let path = home.0.join("record");
        let me = current_owner_sid(&path)?;
        let sound = format!("(A;;FA;;;SY)(A;;FA;;;{me})");
        for files in [
            NativeStateFiles::open(&home.0)?,
            NativeStateFiles::open_retained(&home.0)?,
        ] {
            // The owner may not read this one, and nobody is removing it.
            drop(create(&path, &format!("P(D;;CC;;;{me}){sound}"))?);
            let error = files.readback(&path).err();
            let error = error.ok_or_else(|| unsafe_path("a denied file was opened", &path))?;
            assert!(
                failed_as(&error, io::ErrorKind::PermissionDenied),
                "{error}"
            );
            assert!(!error.is_unlinked(), "{error}");
            fs::remove_file(&path).map_err(|e| io_error("remove test file", &path, e))?;

            drop(create(&path, &sound)?);
            let removing = open_access(&path, false, false, false, DELETE)?;
            let info = FILE_DISPOSITION_INFO_EX {
                Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            };
            // SAFETY: this handle may delete, and the input has its exact layout.
            let marked = unsafe {
                SetFileInformationByHandle(
                    removing.as_raw_handle(),
                    FileDispositionInfoEx,
                    (&raw const info).cast(),
                    size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
                )
            };
            if marked == 0 {
                return Err(last("start removing test file", &path));
            }
            let error = files.readback(&path).err();
            let error = error.ok_or_else(|| unsafe_path("a removed file was opened", &path))?;
            assert!(error.is_unlinked(), "{error}");
            assert!(error.to_string().contains("DELETE_PENDING"), "{error}");
            assert_eq!(error.path, path);
            drop(removing);
            assert!(files.readback(&path)?.is_none());
        }
        Ok(())
    }
}
