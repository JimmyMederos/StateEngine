//! Fresh repository facts, with one working-tree scan in flight per worktree.
//! The answer deadline does not cancel a blocking library call. Its thread owns
//! the reservation until it finishes, including after its receiver times out.
#[path = "git2.rs"]
mod backend;
mod fast_scan;
mod index_format;
mod registered_root;
pub mod worktree;
mod worktree_guard;
mod worktree_types;
pub use registered_root::registered_worktree;
#[cfg(any(windows, target_os = "macos"))]
mod watch_inventory;
#[cfg(any(windows, target_os = "macos"))]
mod watch_repository;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, mpsc},
    time::Instant,
};
#[cfg(any(windows, target_os = "macos"))]
pub use watch_repository::{RepositoryWatch, WatchedFacts};

/// Check whether the local caller shares the watch owner's Git environment.
#[cfg(any(windows, target_os = "macos"))]
pub fn watch_environment() -> Result<(), String> {
    backend::watch_environment().map(|_| ())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Facts {
    pub head: Option<String>,
    pub branch: Option<String>,
    pub dirty: Option<bool>,
}

pub enum Read {
    Known(Facts),
    Fallback(String),
    Unreadable(String),
}

enum ScanError {
    Fallback(String),
    Unreadable(&'static str),
}

impl From<String> for ScanError {
    fn from(reason: String) -> Self {
        Self::Fallback(reason)
    }
}

static SCANS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

struct Flight(PathBuf);
impl Flight {
    fn reserve(key: PathBuf) -> Result<Self, String> {
        let mut scans = SCANS
            .get_or_init(Mutex::default)
            .lock()
            .map_err(|_| "repository scan reservations are unreadable".to_owned())?;
        if !scans.insert(key.clone()) {
            return Err("a previous working-tree scan is still running".to_owned());
        }
        Ok(Self(key))
    }
}
impl Drop for Flight {
    fn drop(&mut self) {
        if let Some(scans) = SCANS.get()
            && let Ok(mut scans) = scans.lock()
        {
            scans.remove(&self.0);
        }
    }
}

pub fn observe(root: &Path, deadline: Instant) -> Read {
    match read(root, deadline) {
        Ok(facts) => Read::Known(facts),
        Err(ScanError::Fallback(reason)) => {
            // The command-line observer must pass the same v4 guard. Failure
            // to finish that check cannot authorize an unbounded fallback.
            let root = root.to_owned();
            match scan(deadline, move || backend::check_fallback_index(&root)) {
                Ok(Some(())) => Read::Fallback(reason),
                Ok(None) => Read::Unreadable("deadline expired checking the Git index".into()),
                Err(ScanError::Fallback(reason)) => Read::Unreadable(reason),
                Err(ScanError::Unreadable(reason)) => Read::Unreadable(reason.into()),
            }
        }
        Err(ScanError::Unreadable(reason)) => Read::Unreadable(reason.into()),
    }
}

/// Paths a working tree changed against a revision, relative to its root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChangedPaths {
    /// Staged, unstaged and untracked paths, UTF-8 only, at most the cap.
    pub paths: Vec<String>,
    /// More changed paths exist than were listed, or some were not UTF-8.
    pub more: bool,
}

/// What `root`'s working tree changed against `base` (a branch, tag, commit
/// or ancestor spelling), read by the library under the same configuration
/// guard as status; Git itself never runs. `None` once `deadline` passes.
pub fn changed_paths(
    root: &Path,
    base: &str,
    max: usize,
    deadline: Instant,
) -> Result<Option<ChangedPaths>, String> {
    let (root, base) = (root.to_owned(), base.to_owned());
    match scan(deadline, move || {
        backend::changed_paths(&root, &base, max).map_err(ScanError::Fallback)
    }) {
        Ok(found) => Ok(found),
        Err(ScanError::Fallback(reason)) => Err(reason),
        Err(ScanError::Unreadable(reason)) => Err(reason.into()),
    }
}

fn read(root: &Path, deadline: Instant) -> Result<Facts, ScanError> {
    // Reopen metadata/configuration on every call. No cached dirtiness or
    // repository handle can conceal a global configuration change.
    let prepared = backend::Prepared::open(root)?;
    let mut facts = prepared.facts().clone();
    if facts.head.is_some() && Instant::now() < deadline {
        facts.dirty = scan(deadline, move || {
            let _flight = Flight::reserve(prepared.key().to_owned())?;
            prepared.scan()
        })?;
    }
    Ok(facts)
}

fn scan<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> Result<T, ScanError> + Send + 'static,
) -> Result<Option<T>, ScanError> {
    if Instant::now() >= deadline {
        return Ok(None);
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("repository-status".into())
        .spawn(move || {
            let _ = sender.send(work());
        })
        .map_err(|error| format!("cannot start working-tree scan: {error}"))?;
    match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Err(error @ ScanError::Unreadable(_))) => Err(error),
        Ok(result) if Instant::now() < deadline => result.map(Some),
        Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err("working-tree scan ended without a result".to_owned().into())
        }
    }
}
