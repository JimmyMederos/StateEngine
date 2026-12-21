//! Fresh repository facts, with one working-tree scan in flight per worktree.
//! The answer deadline does not cancel a blocking library call. Its thread owns
//! the reservation until it finishes, including after its receiver times out.
#[path = "git2.rs"]
mod backend;
mod cli_diff;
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

enum DiffError {
    Fallback(String),
    Fatal(String),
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
/// or ancestor spelling), read by libgit2 first under the same configuration
/// guard as status, falling back to a bounded non-interactive CLI Git diff
/// when libgit2 cannot inspect the repository configuration or worktree.
/// Returns `None` once `deadline` passes. One read per root runs at a time:
/// the deadline ends the wait, not the read, so a call made while an earlier
/// read still runs is refused.
enum DiffOutcome {
    Found(ChangedPaths),
    CliFallback(String),
}

pub fn changed_paths(
    root: &Path,
    base: &str,
    max: usize,
    deadline: Instant,
) -> Result<Option<ChangedPaths>, String> {
    let busy = "a previous working-tree diff of this root is still running; retry when it ends";
    let flight = Flight::hold(&DIFFS, root.to_owned(), busy)?;
    let (worker_root, worker_base) = (root.to_owned(), base.to_owned());
    let outcome = match scan(deadline, move || {
        match backend::changed_paths(&worker_root, &worker_base, max) {
            Ok(found) => Ok((flight, DiffOutcome::Found(found))),
            Err(DiffError::Fatal(reason)) => Err(ScanError::Fallback(reason)),
            Err(DiffError::Fallback(reason)) => {
                backend::check_fallback_index(&worker_root)?;
                Ok((flight, DiffOutcome::CliFallback(reason)))
            }
        }
    }) {
        Ok(Some(outcome)) => outcome,
        Ok(None) => return Ok(None),
        Err(ScanError::Fallback(reason)) => return Err(reason),
        Err(ScanError::Unreadable(reason)) => return Err(reason.into()),
    };
    let (_flight, outcome) = outcome;
    match outcome {
        DiffOutcome::Found(found) => Ok(Some(found)),
        DiffOutcome::CliFallback(reason) => cli_diff::changed_paths(root, base, max, deadline)
            .map_err(|cli_err| format!("{reason}; {cli_err}")),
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
        Ok(Err(error)) => Err(error),
        Ok(Ok(value)) if Instant::now() < deadline => Ok(Some(value)),
        Ok(Ok(_)) | Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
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

    #[test]
    fn cli_diff_lists_modified_and_untracked_and_rejects_option_base()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let root = std::env::temp_dir().join(format!(
            "se-repository-clidiff-{}-{}",
            std::process::id(),
            nanos.as_nanos()
        ));
        std::fs::create_dir_all(&root)?;
        let res = (|| -> Result<_, Box<dyn std::error::Error>> {
            let repo = git2::Repository::init(&root)?;
            std::fs::write(
                root.join("tracked.rs"),
                "pub fn a() {}
",
            )?;
            let mut idx = repo.index()?;
            idx.add_path(Path::new("tracked.rs"))?;
            let tree = repo.find_tree(idx.write_tree()?)?;
            let who = git2::Signature::now("Test", "test@example.invalid")?;
            repo.commit(Some("HEAD"), &who, &who, "init", &tree, &[])?;
            std::fs::write(
                root.join("tracked.rs"),
                "pub fn a() { 1; }
",
            )?;
            std::fs::write(
                root.join("untracked.rs"),
                "pub fn b() {}
",
            )?;
            let deadline = Instant::now() + Duration::from_secs(10);
            assert!(cli_diff::changed_paths(&root, "--exec=bad", 8, deadline).is_err());
            Ok(cli_diff::changed_paths(&root, "HEAD", 8, deadline)?)
        })();
        std::fs::remove_dir_all(&root)?;
        let found = res?.ok_or("cli diff timed out")?;
        assert!(!found.more);
        assert!(found.paths.contains(&"tracked.rs".to_owned()), "{found:?}");
        assert!(
            found.paths.contains(&"untracked.rs".to_owned()),
            "{found:?}"
        );
        Ok(())
    }

    #[test]
    fn cli_diff_staged_rename_emits_both_old_and_new_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let root = std::env::temp_dir().join(format!(
            "se-repository-rename-{}-{}",
            std::process::id(),
            nanos.as_nanos()
        ));
        std::fs::create_dir_all(&root)?;
        let res = (|| -> Result<_, Box<dyn std::error::Error>> {
            let repo = git2::Repository::init(&root)?;
            std::fs::write(
                root.join("old_name.rs"),
                "pub fn stable() -> u32 { 42 }
",
            )?;
            let mut idx = repo.index()?;
            idx.add_path(Path::new("old_name.rs"))?;
            idx.write()?;
            let tree = repo.find_tree(idx.write_tree()?)?;
            let who = git2::Signature::now("Test", "test@example.invalid")?;
            repo.commit(Some("HEAD"), &who, &who, "init", &tree, &[])?;

            std::fs::rename(root.join("old_name.rs"), root.join("new_name.rs"))?;
            idx.remove_path(Path::new("old_name.rs"))?;
            idx.add_path(Path::new("new_name.rs"))?;
            idx.write()?;

            let deadline = Instant::now() + Duration::from_secs(10);
            Ok(cli_diff::changed_paths(&root, "HEAD", 8, deadline)?)
        })();
        std::fs::remove_dir_all(&root)?;
        let found = res?.ok_or("cli diff timed out")?;
        assert!(
            found.paths.contains(&"old_name.rs".to_owned())
                && found.paths.contains(&"new_name.rs".to_owned()),
            "staged rename must emit both old and new paths with --no-renames: {found:?}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cli_diff_contained_timeout_kills_grandchild_holding_stdout()
    -> Result<(), Box<dyn std::error::Error>> {
        let spec = se_proc::ContainedChildSpec {
            command: std::ffi::OsString::from("sh"),
            args: vec![
                std::ffi::OsString::from("-c"),
                std::ffi::OsString::from("sleep 30 & exit 0"),
            ],
            cwd: std::env::temp_dir(),
            env: Vec::new(),
        };
        let started = Instant::now();
        let res = cli_diff::run_contained(spec, started + Duration::from_millis(200))?;
        assert!(
            res.is_none(),
            "pipe-holding grandchild must time out cleanly"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "grandchild cleanup must not hang past deadline"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    struct DetachedPipeGuard {
        dir: std::path::PathBuf,
        ctrl_fifo: std::path::PathBuf,
        done_fifo: std::path::PathBuf,
        ctrl_writer: Option<std::fs::File>,
        done_rx: Option<std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
        done_thread: Option<std::thread::JoinHandle<()>>,
        cleaned: bool,
    }

    #[cfg(target_os = "linux")]
    impl DetachedPipeGuard {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
            let dir = std::env::temp_dir().join(format!(
                "se-repository-setsid-{}-{}",
                std::process::id(),
                nanos.as_nanos()
            ));
            std::fs::create_dir(&dir)?;
            let ctrl_fifo = dir.join("ctrl.fifo");
            let done_fifo = dir.join("done.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&ctrl_fifo)
                .arg(&done_fifo)
                .status()?;
            if !status.success() {
                std::fs::remove_dir_all(&dir)?;
                return Err(format!("mkfifo failed with status {status}").into());
            }
            let ctrl_writer = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&ctrl_fifo)?;
            let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
            let done_path = done_fifo.clone();
            let done_thread = std::thread::Builder::new()
                .name("se-repo-setsid-done".into())
                .spawn(move || {
                    let res = std::fs::read(&done_path);
                    if done_tx.send(res).is_err() {
                        // Receiver was already dropped during unwind.
                    }
                })?;
            Ok(Self {
                dir,
                ctrl_fifo,
                done_fifo,
                ctrl_writer: Some(ctrl_writer),
                done_rx: Some(done_rx),
                done_thread: Some(done_thread),
                cleaned: false,
            })
        }

        fn close_and_verify(mut self) -> Result<(), Box<dyn std::error::Error>> {
            drop(self.ctrl_writer.take());
            let rx = self
                .done_rx
                .take()
                .ok_or("detached control done receiver missing")?;
            let bytes = rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|err| format!("detached grandchild did not exit on pipe EOF: {err}"))??;
            let handle = self
                .done_thread
                .take()
                .ok_or("detached control done thread missing")?;
            handle
                .join()
                .map_err(|_| "detached control done thread panicked")?;
            if bytes != b"ready" {
                return Err(format!(
                    "detached grandchild did not signal readiness before EOF: {bytes:?}"
                )
                .into());
            }
            std::fs::remove_file(&self.ctrl_fifo)?;
            std::fs::remove_file(&self.done_fifo)?;
            std::fs::remove_dir(&self.dir)?;
            self.cleaned = true;
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for DetachedPipeGuard {
        fn drop(&mut self) {
            drop(self.ctrl_writer.take());
            if !self.cleaned {
                if let Some(rx) = self.done_rx.take()
                    && rx.recv_timeout(Duration::from_secs(2)).is_err()
                {
                    if let Ok(unblocker) = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&self.done_fifo)
                    {
                        drop(unblocker);
                    }
                    if rx.recv_timeout(Duration::from_secs(1)).is_err() {
                        eprintln!("detached control done reader timed out during drop");
                    }
                }
                if let Some(handle) = self.done_thread.take()
                    && handle.join().is_err()
                {
                    eprintln!("detached control done thread panicked during drop");
                }
                for path in [&self.ctrl_fifo, &self.done_fifo] {
                    if let Err(err) = std::fs::remove_file(path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        eprintln!("failed to remove {}: {err}", path.display());
                    }
                }
                if let Err(err) = std::fs::remove_dir(&self.dir)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    eprintln!("failed to remove {}: {err}", self.dir.display());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cli_diff_detached_setsid_grandchild_returns_error_promptly_without_hanging()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = DetachedPipeGuard::new()?;
        let spec = se_proc::ContainedChildSpec {
            command: std::ffi::OsString::from("sh"),
            args: vec![
                std::ffi::OsString::from("-c"),
                std::ffi::OsString::from(
                    r#"setsid sh -c 'exec 3>"$2"; printf ready >&3; exec cat "$1"' _ "$1" "$2" </dev/null & exit 0"#,
                ),
                std::ffi::OsString::from("_"),
                guard.ctrl_fifo.as_os_str().to_os_string(),
                guard.done_fifo.as_os_str().to_os_string(),
            ],
            cwd: std::env::temp_dir(),
            env: Vec::new(),
        };
        let started = Instant::now();
        let res = cli_diff::run_contained(spec, started + Duration::from_millis(200));
        let elapsed = started.elapsed();
        guard.close_and_verify()?;
        let err = match res {
            Err(err) => err,
            Ok(other) => {
                return Err(format!(
                    "detached pipe-holding grandchild must surface cleanup error, got {other:?}"
                )
                .into());
            }
        };
        assert!(
            err.contains("cleanup grace"),
            "error must report reader cleanup grace timeout: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "detached grandchild must not hang worker past deadline + grace (took {elapsed:?})"
        );
        Ok(())
    }

    #[test]
    fn scan_preserves_error_returned_at_deadline_boundary() -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_millis(30);
        let res: Result<Option<()>, ScanError> = scan(deadline, move || {
            let wait = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(wait.saturating_sub(Duration::from_millis(2)));
            Err(ScanError::Fallback("cleanup error preserved".into()))
        });
        match res {
            Err(ScanError::Fallback(msg)) => {
                assert_eq!(msg, "cleanup error preserved");
                Ok(())
            }
            Ok(other) => Err(format!("expected preserved error, got Ok({other:?})")),
            Err(ScanError::Unreadable(msg)) => {
                Err(format!("expected Fallback error, got Unreadable({msg})"))
            }
        }
    }
}
