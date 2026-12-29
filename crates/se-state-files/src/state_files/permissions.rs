//! Metadata-only repair custody. A permission snapshot is data, never authority
//! to open another object or to mutate its contents or ownership.
use super::Result;
use super::effects::changed;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::unix::effects::permissions as os;
#[cfg(windows)]
use super::windows::effects::permissions as os;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use super::{StateFileErrorCode, failure};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum PermissionKind {
    File,
    Directory,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum PermissionProtection {
    UnixMode {
        mode: u32,
        group: u32,
    },
    #[cfg(target_os = "macos")]
    MacOsAcl {
        mode: u32,
        group: u32,
        acl: String,
    },
    WindowsDacl {
        sddl: String,
        control: u16,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PermissionSnapshot {
    pub object: [u8; 32],
    pub owner: String,
    pub kind: PermissionKind,
    pub protection: PermissionProtection,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PermissionRepairWitness {
    pub before: PermissionSnapshot,
    pub after: PermissionSnapshot,
}
pub struct PermissionRepairPin {
    path: PathBuf,
    observed: PermissionSnapshot,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pin: os::Pin,
}
impl PermissionRepairPin {
    /// Absent is None. Links, unreadability and foreign ownership refuse.
    /// No content is read, and NativeStateFiles' protection policy is unchanged.
    pub fn open(path: &Path) -> Result<Option<Self>> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let Some(pin) = os::Pin::open(path)? else {
                return Ok(None);
            };
            let observed = pin.snapshot()?;
            Ok(Some(Self {
                path: path.into(),
                observed,
                pin,
            }))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        Err(failure(
            StateFileErrorCode::Unsupported,
            "permission repair requires Linux, macOS or Windows",
            path,
        ))
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn snapshot(&self) -> &PermissionSnapshot {
        &self.observed
    }

    pub fn reopen_unchanged(&self) -> Result<Self> {
        Self::open(&self.path)?
            .filter(|current| current.snapshot() == self.snapshot())
            .ok_or_else(|| {
                changed(
                    "named permission repair target disappeared or changed",
                    &self.path,
                )
            })
    }

    /// Read-only native policy observation. Unreadable metadata and changed
    /// ownership remain errors; a readable loose mode/DACL is false.
    pub fn is_owner_only(&self) -> Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.pin.check()?;
            let before = self.pin.snapshot()?;
            let private = self.pin.is_owner_only()?;
            self.pin.check()?;
            if before != self.observed || before != self.pin.snapshot()? {
                return Err(changed(
                    "permission metadata changed during observation",
                    &self.path,
                ));
            }
            Ok(private)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        Err(failure(
            StateFileErrorCode::Unsupported,
            "permission observation requires Linux, macOS or Windows",
            &self.path,
        ))
    }

    /// True when this pinned directory has a platform ACL (such as a Linux
    /// default ACL or Darwin extended ACL) that survives `chmod 0700`.
    pub fn has_blocking_directory_acl(&self) -> Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            self.pin.check()?;
            let blocked = self.pin.has_blocking_directory_acl()?;
            self.pin.check()?;
            Ok(blocked)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        Err(failure(
            StateFileErrorCode::Unsupported,
            "permission observation requires Linux, macOS or Windows",
            &self.path,
        ))
    }

    #[cfg(windows)]
    pub fn verify_no_foreign_writer(&self) -> Result<()> {
        self.pin.verify_no_foreign_writer()
    }

    /// Compare on the held object and an independently reopened name before
    /// changing only permissions. A post-effect replacement is SourceChanged,
    /// not success: the original pinned object may already have been tightened.
    pub fn tighten_owner_only(
        &mut self,
        expected: &PermissionSnapshot,
    ) -> Result<PermissionRepairWitness> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            if &self.observed != expected || self.pin.snapshot()? != *expected {
                return Err(changed(
                    "expected permission or owner changed before repair",
                    &self.path,
                ));
            }
            self.pin.check()?;
            self.reopen_unchanged()?;
            let already_private = self.pin.is_owner_only()?;
            if self.pin.snapshot()? != *expected {
                return Err(changed(
                    "permission metadata changed before native repair",
                    &self.path,
                ));
            }
            if !already_private {
                self.pin.tighten(expected)?;
            }
            self.pin.check()?;
            let after = Self::open(&self.path)?.ok_or_else(|| {
                changed(
                    "permission repair target disappeared after tightening",
                    &self.path,
                )
            })?;
            let actual = after.snapshot();
            if already_private && actual != expected {
                return Err(changed(
                    "permission metadata changed during no-op repair",
                    &self.path,
                ));
            }
            if actual.object != expected.object
                || actual.owner != expected.owner
                || actual.kind != expected.kind
            {
                return Err(changed(
                    "permission repair name or owner changed after tightening",
                    &self.path,
                ));
            }
            after.pin.verify_private()?;
            self.observed = actual.clone();
            Ok(PermissionRepairWitness {
                before: expected.clone(),
                after: self.observed.clone(),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = expected;
            Err(failure(
                StateFileErrorCode::Unsupported,
                "permission repair requires Linux, macOS or Windows",
                &self.path,
            ))
        }
    }
}
