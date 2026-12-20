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

type Reservations = OnceLock<Mutex<HashSet<PathBuf>>>;
/// Status scans in flight, by working tree.
static SCANS: Reservations = OnceLock::new();
/// Diff reads in flight, by registered root, apart from status scans.
static DIFFS: Reservations = OnceLock::new();

struct Flight(&'static Reservations, PathBuf);
impl Flight {
    fn reserve(key: PathBuf) -> Result<Self, String> {
        Self::hold(&SCANS, key, "a previous working-tree scan is still running")
    }
    fn hold(set: &'static Reservations, key: PathBuf, busy: &str) -> Result<Self, String> {
        let mut held = set
            .get_or_init(Mutex::default)
            .lock()
            .map_err(|_| "repository scan reservations are unreadable".to_owned())?;
        if !held.insert(key.clone()) {
            return Err(busy.to_owned());
        }
        Ok(Self(set, key))
    }
}
impl Drop for Flight {
    fn drop(&mut self) {
        if let Some(held) = self.0.get()
            && let Ok(mut held) = held.lock()
        {
            held.remove(&self.1);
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
/// One read per root runs at a time: the deadline ends the wait, not the
/// read, so a call made while an earlier read still runs is refused.
pub fn changed_paths(
    root: &Path,
    base: &str,
    max: usize,
    deadline: Instant,
) -> Result<Option<ChangedPaths>, String> {
    let busy = "a previous working-tree diff of this root is still running; retry when it ends";
    let flight = Flight::hold(&DIFFS, root.to_owned(), busy)?;
    let (root, base) = (root.to_owned(), base.to_owned());
    match scan(deadline, move || {
        let _flight = flight;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A diff read past its deadline keeps its root reserved until the read
    /// itself ends, so repeated calls cannot pile up worker threads.
    #[test]
    fn a_timed_out_diff_holds_its_root_until_the_read_ends() -> Result<(), String> {
        let root = std::env::temp_dir().join("se-repository-diff-flight");
        let held = Flight::hold(&DIFFS, root.clone(), "busy")?;
        let (release, wait) = mpsc::channel::<()>();
        let waited = scan(Instant::now() + Duration::from_millis(50), move || {
            let _held = held;
            let _ = wait.recv_timeout(Duration::from_secs(30));
            Ok(())
        });
        assert!(matches!(waited, Ok(None)), "the wait must time out");
        let again = changed_paths(&root, "HEAD", 8, Instant::now() + Duration::from_secs(5));
        assert!(
            again
                .as_ref()
                .is_err_and(|reason| reason.contains("still running")),
            "an overlapping diff must be refused: {again:?}"
        );
        release.send(()).map_err(|error| error.to_string())?;
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match Flight::hold(&DIFFS, root.clone(), "busy") {
                Ok(_) => return Ok(()),
                Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
                Err(reason) => return Err(format!("the reservation was never released: {reason}")),
            }
        }
    }

    /// On Unix a backslash is part of a file's name: rewriting it to a slash
    /// would name a different path.
    #[cfg(unix)]
    #[test]
    fn a_unix_backslash_stays_in_the_changed_name() -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let root = std::env::temp_dir().join(format!(
            "se-repository-backslash-{}-{}",
            std::process::id(),
            nanos.as_nanos()
        ));
        std::fs::create_dir_all(&root)?;
        let found = (|| -> Result<_, Box<dyn std::error::Error>> {
            let repository = git2::Repository::init(&root)?;
            let tree = repository.find_tree(repository.index()?.write_tree()?)?;
            let who = git2::Signature::now("Test", "test@example.invalid")?;
            repository.commit(Some("HEAD"), &who, &who, "empty", &tree, &[])?;
            std::fs::write(root.join("a\\b.rs"), "fn main() {}\n")?;
            let deadline = Instant::now() + Duration::from_secs(10);
            Ok(changed_paths(&root, "HEAD", 8, deadline)?)
        })();
        std::fs::remove_dir_all(&root)?;
        let found = found?.ok_or("the diff read passed its deadline")?;
        assert_eq!(found.paths, vec!["a\\b.rs".to_owned()]);
        Ok(())
    }
}
