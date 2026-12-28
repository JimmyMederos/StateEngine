use super::super::acl;
use super::{id, open_repair_at, parent, repair_snapshot, tighten_only_mode};
use crate::state_files::{
    Result,
    effects::{absent, changed},
    io_error,
    permissions::{PermissionKind, PermissionProtection, PermissionSnapshot},
    unsafe_path,
};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

pub(in crate::state_files) struct Pin {
    path: PathBuf,
    parent: File,
    name: CString,
    file: File,
    object: [u8; 32],
}
fn snapshot(file: &File, path: &Path) -> Result<PermissionSnapshot> {
    repair_snapshot(file, path, |meta| {
        Ok(PermissionProtection::MacOsAcl {
            mode: meta.mode() & 0o7777,
            group: meta.gid(),
            acl: acl::snapshot(file, path)?,
        })
    })
}

impl Pin {
    pub(in crate::state_files) fn open(path: &Path) -> Result<Option<Self>> {
        let (parent, name) = match parent(path) {
            Ok(value) => value,
            Err(e) if absent(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let file = match open_repair_at(&parent, &name, path) {
            Ok(value) => value,
            Err(e) if absent(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let object = snapshot(&file, path)?.object;
        let pin = Self {
            path: path.into(),
            parent,
            name,
            file,
            object,
        };
        pin.check()?;
        Ok(Some(pin))
    }
    pub(in crate::state_files) fn snapshot(&self) -> Result<PermissionSnapshot> {
        snapshot(&self.file, &self.path)
    }
    pub(in crate::state_files) fn check(&self) -> Result<()> {
        let (current, _) = parent(&self.path)?;
        if id(&current, &self.path, true, false)? != id(&self.parent, &self.path, true, false)? {
            return Err(changed("permission repair parent changed", &self.path));
        }
        let named = open_repair_at(&self.parent, &self.name, &self.path)?;
        if snapshot(&named, &self.path)?.object != self.object
            || self.snapshot()?.object != self.object
        {
            return Err(changed("permission repair path changed", &self.path));
        }
        Ok(())
    }
    pub(in crate::state_files) fn tighten(&self, expected: &PermissionSnapshot) -> Result<()> {
        if self.snapshot()? != *expected {
            return Err(changed(
                "permission or owner changed before native tightening",
                &self.path,
            ));
        }
        let PermissionProtection::MacOsAcl { mode, .. } = &expected.protection else {
            return Err(unsafe_path(
                "native Unix permission mode required",
                &self.path,
            ));
        };
        let target = tighten_only_mode(expected.kind, *mode, &self.path)?;
        // Remove non-owner mode bits before clearing all ACL entries: even a
        // former deny ACE cannot expose group/other access when removed.
        if *mode != target {
            // SAFETY: retained event-only FD; target only removes existing bits.
            if unsafe { libc::fchmod(self.file.as_raw_fd(), target as libc::mode_t) } < 0 {
                return Err(io_error(
                    "tighten pinned Darwin mode",
                    &self.path,
                    io::Error::last_os_error(),
                ));
            }
        }
        acl::clear(&self.file, &self.path)?;
        Ok(())
    }
    pub(in crate::state_files) fn verify_private(&self) -> Result<()> {
        let snapshot = self.snapshot()?;
        let directory = snapshot.kind == PermissionKind::Directory;
        if !self.is_owner_only()? {
            return Err(changed(
                "exact documented owner-only mode was not retained",
                &self.path,
            ));
        }
        super::super::metadata(&self.file, &self.path, directory).map(|_| ())
    }
    pub(in crate::state_files) fn is_owner_only(&self) -> Result<bool> {
        let snapshot = self.snapshot()?;
        let PermissionProtection::MacOsAcl { mode, .. } = snapshot.protection else {
            return Err(unsafe_path(
                "Darwin permission snapshot required",
                &self.path,
            ));
        };
        let meta = self
            .file
            .metadata()
            .map_err(|e| io_error("read Darwin ACL owner", &self.path, e))?;
        Ok(
            (mode == 0o700 || (snapshot.kind == PermissionKind::File && mode == 0o600))
                && acl::is_owner_only(&self.file, meta.uid(), &self.path)?,
        )
    }
    pub(in crate::state_files) fn has_blocking_directory_acl(&self) -> Result<bool> {
        let snapshot = self.snapshot()?;
        if snapshot.kind != PermissionKind::Directory {
            return Ok(false);
        }
        let meta = self
            .file
            .metadata()
            .map_err(|e| io_error("read Darwin ACL owner", &self.path, e))?;
        Ok(!acl::is_owner_only(&self.file, meta.uid(), &self.path)?)
    }
}
