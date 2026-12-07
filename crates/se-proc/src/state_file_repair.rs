//! Native read admission for diagnosing loose permissions.
use crate::{PermissionProtection, PermissionRepairPin};
use std::io;

pub fn verify_repair_read(pin: &PermissionRepairPin) -> io::Result<()> {
    let current = pin.reopen_unchanged().map_err(io::Error::other)?;
    let protected = match &current.snapshot().protection {
        PermissionProtection::UnixMode { mode, .. } => mode & 0o022 == 0,
        #[cfg(target_os = "macos")]
        PermissionProtection::MacOsAcl { mode, acl, .. } => mode & 0o022 == 0 && acl.is_empty(),
        #[cfg(windows)]
        PermissionProtection::WindowsDacl { .. } => {
            return current.verify_no_foreign_writer().map_err(io::Error::other);
        }
        #[cfg(not(windows))]
        PermissionProtection::WindowsDacl { .. } => false,
    };
    if protected {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "inventory requires protection from foreign native writers",
        ))
    }
}
