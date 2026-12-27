//! Fresh repository facts, with one working-tree scan in flight per worktree.
//! The answer deadline does not cancel a blocking library call. Its thread owns
//! the reservation until it finishes, including after its receiver times out.
#[path = "git2.rs"]
mod backend;
mod diff;
mod fast_scan;
mod history;
mod index_format;
pub mod managed_worktree;
mod registered_root;
pub mod worktree;
mod worktree_guard;
mod worktree_types;
pub use backend::user_ignore_list;
pub use diff::hunks::{FileHunks, Hunks};
pub use history::{CommitFiles, History, HistoryLimits, recent_history};
pub use managed_worktree::linked::{linked, linked_at, nearness};
pub use registered_root::registered_worktree;
#[cfg(any(windows, target_os = "macos"))]
mod watch_inventory;
#[cfg(any(windows, target_os = "macos"))]
mod watch_repository;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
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
    /// The changed lines of modified text files among the first listed paths.
    /// A path without them is new, deleted, binary, large or past the bound.
    pub hunks: Hunks,
    /// The base text of deleted files among the first listed paths, but for a
    /// large one.
    pub deleted: BTreeMap<String, Vec<u8>>,
    /// Listed paths known not to exist at the base.
    pub added: BTreeSet<String>,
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

/// Whether `root` or a folder above it has Git's own entry. One that cannot
/// be looked at counts, so that a failed read is never taken for its absence.
pub fn has_git(root: &Path) -> bool {
    root.ancestors().any(|folder| {
        let found = std::fs::symlink_metadata(folder.join(".git"));
        found.map_or_else(
            |error| error.kind() != std::io::ErrorKind::NotFound,
            |_| true,
        )
    })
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
        DiffOutcome::CliFallback(reason) => diff::cli::changed_paths(root, base, max, deadline)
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
    let received = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    finish_scan_result(received, Instant::now() >= deadline)
}

fn finish_scan_result<T>(
    received: Result<Result<T, ScanError>, mpsc::RecvTimeoutError>,
    expired: bool,
) -> Result<Option<T>, ScanError> {
    match received {
        Ok(Err(error)) => Err(error),
        Ok(Ok(value)) if !expired => Ok(Some(value)),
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
            assert!(diff::cli::changed_paths(&root, "--exec=bad", 8, deadline).is_err());
            Ok(diff::cli::changed_paths(&root, "HEAD", 8, deadline)?)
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
            Ok(diff::cli::changed_paths(&root, "HEAD", 8, deadline)?)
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
        let res = diff::cli::run_contained(spec, started + Duration::from_millis(200))?;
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
        done_rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
        done_thread: Option<std::thread::JoinHandle<()>>,
        reader_done: bool,
        cleaned: bool,
    }

    #[cfg(target_os = "linux")]
    impl DetachedPipeGuard {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
            let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "se-repository-setsid-{}-{}-{}",
                std::process::id(),
                nanos.as_nanos(),
                seq,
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
                done_rx,
                done_thread: Some(done_thread),
                reader_done: false,
                cleaned: false,
            })
        }

        fn unblock_reader(&mut self, timeout: Duration) -> Result<(), String> {
            if self.reader_done {
                return Ok(());
            }
            let unblocker = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.done_fifo)
                .map_err(|err| {
                    format!(
                        "failed to open unblocker FIFO {}: {err}",
                        self.done_fifo.display()
                    )
                })?;
            drop(unblocker);
            match self.done_rx.recv_timeout(timeout) {
                Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    self.reader_done = true;
                    Ok(())
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(
                    "detached control done reader did not terminate after unblocking FIFO"
                        .to_owned(),
                ),
            }
        }

        fn join_done_thread(&mut self) -> Result<(), String> {
            if !self.reader_done {
                return Err(
                    "skipped join because detached control done reader did not terminate"
                        .to_owned(),
                );
            }
            if let Some(handle) = self.done_thread.take() {
                handle
                    .join()
                    .map_err(|_| "detached control done thread panicked".to_owned())?;
            }
            Ok(())
        }

        fn remove_paths(&self) -> Result<(), String> {
            let mut errs = Vec::new();
            for path in [&self.ctrl_fifo, &self.done_fifo] {
                if let Err(err) = std::fs::remove_file(path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    errs.push(format!("failed to remove {}: {err}", path.display()));
                }
            }
            if let Err(err) = std::fs::remove_dir(&self.dir)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                errs.push(format!("failed to remove {}: {err}", self.dir.display()));
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(errs.join("; "))
            }
        }

        fn finish(mut self, wait_timeout: Duration) -> Result<(), Box<dyn std::error::Error>> {
            drop(self.ctrl_writer.take());
            let outcome: Result<(), Box<dyn std::error::Error>> =
                match self.done_rx.recv_timeout(wait_timeout) {
                    Ok(res) => {
                        self.reader_done = true;
                        self.join_done_thread()?;
                        let bytes = res?;
                        if bytes != b"ready" {
                            Err(format!(
                                "detached grandchild did not signal readiness before EOF: {bytes:?}"
                            )
                            .into())
                        } else {
                            Ok(())
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        self.reader_done = true;
                        self.join_done_thread()?;
                        Err("detached control done reader disconnected before reporting".into())
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let unblock = self.unblock_reader(Duration::from_secs(1));
                        let join_err = if self.reader_done {
                            self.join_done_thread().err()
                        } else {
                            None
                        };
                        let mut msg =
                            "detached grandchild did not exit on pipe EOF: timed out".to_owned();
                        if let Err(err) = unblock {
                            msg.push_str(&format!("; {err}"));
                        }
                        if let Some(err) = join_err {
                            msg.push_str(&format!("; {err}"));
                        }
                        Err(msg.into())
                    }
                };
            let cleanup = self.remove_paths();
            self.cleaned = true;
            match (outcome, cleanup) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(err), Ok(())) => Err(err),
                (Ok(()), Err(err)) => Err(err.into()),
                (Err(err), Err(cleanup_err)) => Err(format!("{err}; {cleanup_err}").into()),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for DetachedPipeGuard {
        fn drop(&mut self) {
            drop(self.ctrl_writer.take());
            if self.cleaned {
                return;
            }
            if !self.reader_done {
                match self.done_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        self.reader_done = true;
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if let Err(err) = self.unblock_reader(Duration::from_secs(1)) {
                            eprintln!("{err}");
                        }
                    }
                }
            }
            if self.reader_done
                && let Err(err) = self.join_done_thread()
            {
                eprintln!("{err}");
            }
            if let Err(err) = self.remove_paths() {
                eprintln!("{err}");
            }
            self.cleaned = true;
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detached_pipe_guard_finish_returns_promptly_when_no_writer_connects()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = DetachedPipeGuard::new()?;
        let started = Instant::now();
        let res = guard.finish(Duration::from_millis(100));
        let elapsed = started.elapsed();
        assert!(
            res.is_err(),
            "finish must report timeout error when no writer ever connects to FIFO"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "finish must unblock reader and return promptly without hanging (took {elapsed:?})"
        );
        // Dropping without calling finish must also unblock and return promptly.
        let guard = DetachedPipeGuard::new()?;
        let started = Instant::now();
        drop(guard);
        let drop_elapsed = started.elapsed();
        assert!(
            drop_elapsed < Duration::from_secs(2),
            "drop must unblock reader and return promptly without hanging (took {drop_elapsed:?})"
        );
        Ok(())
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
        let res = diff::cli::run_contained(spec, started + Duration::from_millis(200));
        let elapsed = started.elapsed();
        guard.finish(Duration::from_secs(5))?;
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
        let at_deadline: Result<Option<()>, ScanError> = finish_scan_result(
            Ok(Err(ScanError::Fallback("cleanup error preserved".into()))),
            true,
        );
        match at_deadline {
            Err(ScanError::Fallback(msg)) => assert_eq!(msg, "cleanup error preserved"),
            Ok(other) => return Err(format!("expected preserved error, got Ok({other:?})")),
            Err(ScanError::Unreadable(msg)) => {
                return Err(format!("expected Fallback error, got Unreadable({msg})"));
            }
        }
        assert!(matches!(finish_scan_result(Ok(Ok(())), true), Ok(None)));
        let live: Result<Option<()>, ScanError> =
            scan(Instant::now() + Duration::from_secs(5), || {
                Err(ScanError::Fallback("cleanup error preserved".into()))
            });
        match live {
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
