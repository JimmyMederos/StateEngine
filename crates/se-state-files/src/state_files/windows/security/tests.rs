use super::super::{metadata_for, random, wide};
use super::*;
use crate::state_files::{NativeStateFiles, StateFileErrorCode};
use std::{fs, path::PathBuf};
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE},
    Storage::FileSystem::*,
};

struct Home(PathBuf);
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
    let temp = std::env::temp_dir();
    let home = Home(temp.join(format!(
        "se-removed-{}",
        se_types::hex_lower(&random(&temp)?)
    )));
    NativeStateFiles::create(&home.0)?;
    let path = home.0.join("record");
    let me = current_owner_sid(&path)?;
    let sound = format!("(A;;FA;;;SY)(A;;FA;;;{me})");
    for (dacl, accepted, unlinked) in [
        (sound.clone(), true, true),
        (format!("P{sound}"), true, true),
        // Not the ACE its parent hands down.
        (format!("(A;;FA;;;SY)(A;OI;FA;;;{me})"), false, true),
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
        if let Err(error) = verify_for(&file, &path, true, Layout::State) {
            assert_eq!(error.is_unlinked(), unlinked, "{dacl}: {error}");
        }
    }
    Ok(())
}
