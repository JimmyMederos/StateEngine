//! Proof that a retained handle lies on a local volume, read from the handle
//! itself rather than from the path text that reached it.
use crate::{Error, ErrorKind, security};
use std::{fs::File, io, os::windows::io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetFinalPathNameByHandleW, VOLUME_NAME_GUID,
};

// Documented `GetDriveTypeW` results for a local volume.
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

const NOT_LOCAL: &str = "StateEngine state must be on a local fixed or removable drive, not a network share or mapped drive; move the StateEngine home to a local disk";

/// Refuse unless `file` lies on a local fixed or removable volume. A handle
/// on a network share or mapped drive has no volume GUID path, so asking for
/// one fails; a volume that has one must still report a local drive type.
pub(crate) fn require_local(file: &File, operation: &'static str) -> Result<(), Error> {
    const MAX_PATH_UNITS: usize = 32_768;
    let mut path = vec![0u16; MAX_PATH_UNITS];
    // SAFETY: retained handle, writable buffer and its exact capacity.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            path.as_mut_ptr(),
            MAX_PATH_UNITS as u32,
            VOLUME_NAME_GUID,
        )
    } as usize;
    if length == 0 {
        let cause = io::Error::last_os_error();
        return Err(Error::with_source(
            ErrorKind::SecurityRefusal,
            operation,
            io::Error::new(cause.kind(), format!("{NOT_LOCAL} ({cause})")),
        ));
    }
    if length >= MAX_PATH_UNITS {
        return Err(Error::new(ErrorKind::Unreadable, operation));
    }
    let root =
        volume_root(&path[..length]).ok_or_else(|| security::refuse(operation, NOT_LOCAL))?;
    // SAFETY: `root` is a terminated volume GUID root retained for the call.
    if !local_drive(unsafe { GetDriveTypeW(root.as_ptr()) }) {
        return Err(security::refuse(operation, NOT_LOCAL));
    }
    Ok(())
}

/// The terminated root `\\?\Volume{...}\` of a volume GUID path, or `None`
/// for any other form.
fn volume_root(path: &[u16]) -> Option<Vec<u16>> {
    let prefix: Vec<u16> = r"\\?\Volume{".encode_utf16().collect();
    if !path.starts_with(&prefix) {
        return None;
    }
    let close = path.iter().position(|unit| *unit == u16::from(b'}'))?;
    if path.get(close + 1) != Some(&u16::from(b'\\')) {
        return None;
    }
    let mut root = path[..close + 2].to_vec();
    root.push(0);
    Some(root)
}

fn local_drive(kind: u32) -> bool {
    matches!(kind, DRIVE_FIXED | DRIVE_REMOVABLE)
}

#[cfg(test)]
mod tests {
    use super::{local_drive, volume_root};

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn only_a_volume_guid_path_yields_a_root() {
        let guid = r"\\?\Volume{0a1b2c3d-0000-1111-2222-333344445555}\";
        let mut expected = wide(guid);
        expected.push(0);
        assert_eq!(
            volume_root(&wide(&format!("{guid}state\\home"))),
            Some(expected)
        );
        for other in [
            r"\\?\UNC\server\share\state",
            r"\\?\C:\state",
            r"\Device\Mup\server\share",
            r"\\?\Volume{unterminated",
            r"\\?\Volume{0a1b}state",
        ] {
            assert_eq!(volume_root(&wide(other)), None, "{other}");
        }
    }

    #[test]
    fn only_fixed_and_removable_drives_are_local() {
        // Unknown, no root, removable, fixed, remote, CD-ROM, RAM disk.
        let verdicts: Vec<bool> = (0..=6).map(local_drive).collect();
        assert_eq!(verdicts, [false, false, true, true, false, false, false]);
    }
}
