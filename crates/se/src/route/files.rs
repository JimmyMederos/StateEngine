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

const STOPPED_LEASE_WAIT: Duration = Duration::from_secs(5);
const LIVE_SETUP_WAIT: Duration = Duration::from_millis(50);

fn endpoint_absent(files: &Files) -> bool {
    matches!(
        std::fs::symlink_metadata(files.0.root().join("endpoint.json")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

/// Persistent home-local exclusion for setup and uninstall. Never replace a
/// published lock: every cooperating operation must retain the same inode.
pub fn setup_lock(files: &Files) -> StoreResult<Option<File>> {
    let file = lock_file(files, "runtime.lock")?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(fail(StoreErrorCode::Unreadable, &error.to_string()))
        }
    }
}

pub(super) fn lock_file(files: &Files, name: &str) -> StoreResult<File> {
    let path = files.0.root().join(name);
    match files.readback(&path)? {
        Read::Present { value } => return Ok(value),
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
    match files.readback(&path)? {
        Read::Present { value } => Ok(value),
        Read::Absent { .. } => Err(fail(StoreErrorCode::Absent, "protected lock disappeared")),
        Read::Unreadable { reason, .. } => Err(fail(StoreErrorCode::Unreadable, &reason)),
        Read::Unknown { what } => Err(fail(StoreErrorCode::Unreadable, &what)),
    }
}

/// Acquire the exclusive setup/uninstall `runtime.lock`, waiting with bounded
/// backoff when `endpoint.json` is absent. When `endpoint.json` is present or
/// appears mid-wait, returns `Ok(None)` promptly (at most `live_wait` if
/// already present, immediately if it appears mid-wait).
pub fn setup_lock_waiting(files: &Files, live_wait: Duration) -> StoreResult<Option<File>> {
    let started = Instant::now();
    let stopped_deadline = started + STOPPED_LEASE_WAIT;
    let live_deadline = started + live_wait;
    let mut saw_absent = false;
    let mut pause = Duration::from_millis(2);
    loop {
        if let Some(file) = setup_lock(files)? {
            return Ok(Some(file));
        }
        if !endpoint_absent(files) {
            if saw_absent {
                return Ok(None);
            }
            let remaining = live_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            std::thread::sleep(remaining.min(Duration::from_millis(2)));
            continue;
        }
        saw_absent = true;
        let remaining = stopped_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(remaining.min(pause));
        pause = (pause * 2).min(Duration::from_millis(20));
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
    /// Holding the returned value proves no host and no concurrent direct writer
    /// holds `runtime.lock`, so stopped-home read-only status queries can safely
    /// use SQLite `immutable=1` without creating `-wal` or `-shm` sidecars.
    pub fn try_exclusive_lock_if_present(
        files: &Files,
        lock_file: &Path,
    ) -> Option<se_store::IdleHome> {
        let Ok(Read::Present { value: file }) = files.readback(lock_file) else {
            return None;
        };
        file.try_lock()
            .ok()
            .map(|()| se_store::IdleHome::new(std::sync::Arc::new(file)))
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
        let Some(file) = setup_lock_waiting(files.borrow(), LIVE_SETUP_WAIT)? else {
            return Ok(None);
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
        Self::acquire_within(files, lock_file, identity, STOPPED_LEASE_WAIT)
    }
    pub fn acquire_within(
        files: F,
        lock_file: &Path,
        identity: LeaseIdentity,
        stopped_wait: Duration,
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
        // bounded backoff up to `stopped_wait`.
        let deadline = Instant::now() + stopped_wait;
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
                    if !endpoint_absent(files.borrow()) {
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
