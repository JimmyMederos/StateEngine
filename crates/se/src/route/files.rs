//! Direct-client runtime lease. Native store file mechanics are shared with the host.
pub use se_host::state_files::Files;
use se_store::{
    LeaseIdentity, RuntimeLease, StateFiles, StoreDetail, StoreError, StoreErrorCode, StoreResult,
};
use se_types::{Read, Remedy, Retry};
use sha2::{Digest, Sha256};
use std::{
    borrow::Borrow,
    fs::File,
    path::Path,
    time::{Duration, Instant},
};

/// Persistent home-local exclusion for setup and uninstall. Never replace a
/// published lock: every cooperating operation must retain the same inode.
pub fn setup_lock(files: &Files) -> StoreResult<Option<File>> {
    let path = files.0.root().join("runtime.lock");
    match files.readback(&path)? {
        Read::Present { .. } => (),
        Read::Unreadable { reason, .. } => return Err(fail(StoreErrorCode::Unreadable, &reason)),
        Read::Unknown { what } => return Err(fail(StoreErrorCode::Unreadable, &what)),
        Read::Absent { .. } => {
            let staged = files.create_staging(files.0.root())?;
            drop(staged.file);
            match files.publish_no_replace(&staged.path, &path) {
                Ok(()) => (),
                Err(error) if error.code == StoreErrorCode::AlreadyExists => {
                    files.retire_staging(&staged.path, Sha256::digest([]).into())?;
                }
                Err(error) => return Err(error),
            }
        }
    }
    let file = match files.readback(&path)? {
        Read::Present { value } => value,
        Read::Absent { .. } => {
            return Err(fail(
                StoreErrorCode::Absent,
                "setup runtime lock disappeared",
            ));
        }
        Read::Unreadable { reason, .. } => return Err(fail(StoreErrorCode::Unreadable, &reason)),
        Read::Unknown { what } => return Err(fail(StoreErrorCode::Unreadable, &what)),
    };
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(fail(StoreErrorCode::Unreadable, &error.to_string()))
        }
    }
}

/// Ordinary transactions share the OS lock; setup holds it exclusively before
/// credential mutation through registration and close. Existence is no lease.
/// Callers may borrow an existing protected root for the lifetime of the lease.
pub struct DirectLease<F = Files> {
    pub files: F,
    pub identity: LeaseIdentity,
    _locked: File,
}
impl DirectLease<Files> {
    /// Nonblocking exclusive lock on `runtime.lock` when present and uncontended.
    /// Holding the returned file proves no host and no concurrent direct writer
    /// holds `runtime.lock`, so stopped-home read-only status queries can safely
    /// use SQLite `immutable=1` without creating `-wal` or `-shm` sidecars.
    pub fn try_exclusive_lock_if_present(files: &Files, lock_file: &Path) -> Option<File> {
        let Ok(Read::Present { value: file }) = files.readback(lock_file) else {
            return None;
        };
        file.try_lock().ok().map(|()| file)
    }
}
impl<F: Borrow<Files>> DirectLease<F> {
    pub fn acquire_setup(files: F, identity: LeaseIdentity) -> StoreResult<Option<Self>> {
        if identity.mode != se_store::LeaseMode::DirectClient {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "setup lease requires DirectClient mode",
            ));
        }
        // Status/hooks may briefly hold shared reads. Each acquisition stays
        // nonblocking, and contention never extends this original short bound.
        let deadline = Instant::now() + Duration::from_millis(50);
        let file = loop {
            if let Some(file) = setup_lock(files.borrow())? {
                break file;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            std::thread::sleep(remaining.min(Duration::from_millis(2)));
        };
        Ok(Some(Self {
            files,
            identity,
            _locked: file,
        }))
    }
    /// Restore replaces the database as the only writer: the exclusive lock
    /// that setup takes, held in host mode for the store it restores into.
    pub fn acquire_restore(files: F, store: se_store::StoreId) -> StoreResult<Option<Self>> {
        let Some(file) = setup_lock(files.borrow())? else {
            return Ok(None);
        };
        let identity = LeaseIdentity {
            store: Some(store),
            generation: 1,
            mode: se_store::LeaseMode::Host,
        };
        Ok(Some(Self {
            files,
            identity,
            _locked: file,
        }))
    }
    pub fn acquire(
        files: F,
        lock_file: &Path,
        identity: LeaseIdentity,
    ) -> StoreResult<Option<Self>> {
        if identity.mode != se_store::LeaseMode::DirectClient {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "direct lease requires DirectClient mode",
            ));
        }
        let file = match files.borrow().readback(lock_file)? {
            Read::Present { value } => value,
            Read::Absent { .. } => {
                return Err(fail(
                    StoreErrorCode::Absent,
                    "runtime lock is absent; explicit init must create it",
                ));
            }
            Read::Unreadable { reason, .. } => {
                return Err(fail(StoreErrorCode::Unreadable, &reason));
            }
            Read::Unknown { what } => return Err(fail(StoreErrorCode::Unreadable, &what)),
        };
        // A stopped-home `se status` briefly holds an exclusive lock on
        // `runtime.lock`. When no live host endpoint is present, retry with
        // short bounded backoff so concurrent direct writers do not spuriously
        // fail against a millisecond status read.
        let endpoint = files.borrow().0.root().join("endpoint.json");
        let deadline = Instant::now() + Duration::from_millis(750);
        let mut pause = Duration::from_millis(2);
        loop {
            match file.try_lock_shared() {
                Ok(()) => {
                    return Ok(Some(Self {
                        files,
                        identity,
                        _locked: file,
                    }));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    let endpoint_absent = matches!(
                        std::fs::symlink_metadata(&endpoint),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    );
                    if !endpoint_absent {
                        return Ok(None);
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Ok(None);
                    }
                    std::thread::sleep(remaining.min(pause));
                    pause = (pause * 2).min(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(fail(
                        StoreErrorCode::Unreadable,
                        &format!("shared runtime lock failed: {error}"),
                    ));
                }
            }
        }
    }
}
impl<F: Borrow<Files> + Send + Sync> RuntimeLease for DirectLease<F> {
    fn identity(&self) -> StoreResult<LeaseIdentity> {
        Ok(self.identity.clone())
    }
    fn files(&self) -> &dyn StateFiles {
        self.files.borrow()
    }
}
fn fail(code: StoreErrorCode, cause: &str) -> Box<StoreError> {
    Box::new(StoreError {code,cause:cause.into(),detail:StoreDetail::None,remedy:Remedy {text:"Use explicit init for missing state; otherwise restore access or use the authenticated live-host route.".into(),command:None},retry:Retry::AfterReread})
}
